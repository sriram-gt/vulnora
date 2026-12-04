"""Local scanner-result cache — Phase 3.

A repeated scan with identical inputs must not re-run a scanner whose
results cannot have changed. The cache lives under the scanned project's
own `.vulnora/cache/` directory (never a cloud cache, never shared
between projects), and stores only validated, successful, already-redacted
normalized findings — never raw scanner output, never secrets.

Safety rules (the cache must never make a scan LESS correct):
- Only a ScannerResult with status `ok` is ever written.
- A cache miss is never zero findings: the scanner runs normally.
- An entry is used only when its stored cache key equals the freshly
  computed key, its format version matches, its findings re-validate as
  Finding models, and (for OSV) it is younger than the TTL.
- A cache failure (corrupt entry, unreadable dir, lock failure) never
  prevents a normal scan: the scanner just runs.
- Writes are atomic (temp file in the same directory + os.replace) and
  guarded by a per-cache-directory flock, so concurrent scans cannot
  leave a partially written entry.

Cache keys are content hashes, never mtimes alone: every input that can
materially change a scanner's results is hashed (source tree contents,
lockfiles, rules, scanner version, scanner arguments, Trivy DB
UpdatedAt). A key change means the old entry is simply not found — the
scanner runs and the new result is stored under the new key.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .discovery import Discovery, _iter_files
from .integrity import verify_scanner_tool  # Phase 9: hash-verify before ANY exec
from .normalize import Finding
from .privacy import redact_finding_dict, redact_text
from .scanners import STATUS_OK, ScannerResult, resolve_tool

CACHE_FORMAT_VERSION = 4  # Phase 7: Finding gained parse-time CVSS provenance
# fields (cvss_vector / cvss_version / cvss_by_authority / cve_aliases /
# cwes) that a stale v2 entry cannot recompute — a v2 entry served warm
# would report "no CVSS vector" while a fresh parse reports one, so v2
# entries are invalidated and re-parsed once. Risk itself needs no bump:
# it is computed post-merge (Phase 6 precedent) and never enters the
# cache, so warm and --no-cache scans agree on risk either way.
# PR #10 round 4: Semgrep rule_ids are now normalized to the
# repo-relative `rules.<rule-id>` form at parse time, so a stale v3
# entry written by a scan invoked outside the repo root carries
# cwd-dependent long-form ids (e.g.
# `home.hatch.workspace.vulnora.rules.vulnora-...`) — serving it warm
# would reintroduce the exact cwd-dependence the parser fix removes.
# v3 entries are invalidated once; the next scan re-parses and stores
# the normalized form.
CACHE_DIRNAME = "cache"

# OSV is network-backed: an unchanged lockfile does NOT mean the
# vulnerability intelligence is unchanged. OSV entries therefore expire
# after a conservative TTL (default 24 h, configurable via
# VULNORA_OSV_CACHE_TTL_HOURS). Trivy is different: its DB metadata
# (UpdatedAt) is part of the key, so a DB update invalidates the entry
# exactly, with no TTL needed.
DEFAULT_OSV_CACHE_TTL_HOURS = 24

CACHE_HIT = "hit"
CACHE_MISS = "miss"
CACHE_INVALIDATED = "invalidated"
CACHE_DISABLED = "disabled"

# Files a dependency scanner reads. The list is part of the hash input:
# adding a new lockfile type changes the key.
LOCKFILE_NAMES = (
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "package.json",
    "requirements.txt", "Pipfile.lock", "poetry.lock",
    "go.mod", "go.sum", "Cargo.lock", "composer.lock", "Gemfile.lock",
)

# How a scanner's version is queried. Semgrep's --version is slow
# (interpreter startup), so versions are cached in versions.json keyed by
# the binary's path+size+mtime — re-queried only when the binary changes.
_VERSION_ARGV = {
    "gitleaks": ["version"],
    "semgrep": ["--version"],
    "trivy": ["--version"],
    "osv-scanner": ["--version"],
}
_VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


def resolve_osv_cache_ttl_hours(explicit: float | None = None) -> float:
    """OSV cache TTL in hours. Precedence: explicit > env > default."""
    if explicit is not None:
        try:
            return max(0.0, float(explicit))
        except (TypeError, ValueError):
            pass
    raw = os.environ.get("VULNORA_OSV_CACHE_TTL_HOURS")
    if raw:
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
    return float(DEFAULT_OSV_CACHE_TTL_HOURS)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: Path) -> str:
    """SHA-256 of a file's bytes, streamed. Missing file -> hash of ''."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return _sha256_hex(b"")
    return h.hexdigest()


def hash_tree(root: Path) -> str:
    """Content hash of the scanned source tree.

    Every file discovery walks (SKIP_DIRS honoured, symlinks skipped),
    in sorted order: relative path + size + content hash. The cache
    directory itself is inside .vulnora, which discovery skips, so cache
    files can never affect the tree hash. Hashes, not contents, are kept.
    """
    h = hashlib.sha256()
    for p in sorted(_iter_files(root), key=lambda x: str(x.relative_to(root))):
        rel = str(p.relative_to(root))
        try:
            size = p.stat().st_size
        except OSError:
            continue
        h.update(rel.encode())
        h.update(b"\0")
        h.update(str(size).encode())
        h.update(b"\0")
        h.update(hash_file(p).encode())
        h.update(b"\0")
    return h.hexdigest()


def hash_named_files(root: Path, names: tuple[str, ...]) -> str:
    """Content hash of the named files that exist under root.

    The sorted list of files actually present is part of the input, so
    adding or deleting a lockfile changes the hash.
    """
    h = hashlib.sha256()
    present = sorted(n for n in names if (root / n).is_file())
    for n in present:
        h.update(n.encode())
        h.update(b"\0")
        h.update(hash_file(root / n).encode())
        h.update(b"\0")
    h.update(b"|present:" + ",".join(present).encode())
    return h.hexdigest()


def hash_dir_files(d: Path, suffixes: tuple[str, ...] = (".yaml", ".yml")) -> str:
    """Content hash of all matching files under a directory, sorted."""
    h = hashlib.sha256()
    if not d.is_dir():
        h.update(b"|missing-dir")
        return h.hexdigest()
    files = sorted(p for p in d.rglob("*")
                   if p.is_file() and p.suffix in suffixes and not p.is_symlink())
    for p in files:
        h.update(str(p.relative_to(d)).encode())
        h.update(b"\0")
        h.update(hash_file(p).encode())
        h.update(b"\0")
    return h.hexdigest()


def _canonical_key_material(scanner: str, components: dict[str, str],
                            identity_key_id: str | None = None) -> str:
    """The cache key: SHA-256 of the canonical JSON of every input that
    can materially change this scanner's results.

    Phase 5 Stage 2 (PD-11): `identity_key_id` (16 hex, sha256 of the
    identity-key bytes) is part of the key material, so re-keying
    invalidates all cache entries — a stale-key cached finding would
    otherwise correlate against the wrong key. It is a public
    fingerprint, never logged or printed."""
    payload = {"format": CACHE_FORMAT_VERSION, "scanner": scanner,
               "identity_key_id": identity_key_id or "",
               "components": dict(sorted(components.items()))}
    return _sha256_hex(json.dumps(payload, sort_keys=True).encode())


@dataclass(frozen=True)
class CacheKey:
    """A scanner's cache identity: the key plus its named components.

    Components are kept so an invalidation can be explained ('lockfile
    changed', 'rule changed', ...) by diffing against the previous
    scan's recorded components in index.json.
    """
    scanner: str
    key: str
    components: dict[str, str] = field(default_factory=dict)


@dataclass
class CacheLookup:
    """Result of a cache lookup. `result` is set only on a hit."""
    status: str  # hit | miss | invalidated | disabled
    result: ScannerResult | None = None
    reason: str = ""


# --- Scanner versions ------------------------------------------------------
def _query_binary_version(tool_path: str, argv: list[str]) -> str | None:
    """Run a scanner's version command and extract X.Y.Z. None on failure.

    SECURITY: this EXECUTES the binary. Call it only on a file whose
    SHA-256 has already matched the manifest (see _VersionCache.get,
    which verifies first) — never on a merely-resolved path. An
    unverified binary must never reach this function.
    """
    try:
        r = subprocess.run([tool_path, *argv], capture_output=True, text=True,
                           timeout=30)
    except Exception:
        return None
    m = _VERSION_RE.search((r.stdout or "") + "\n" + (r.stderr or ""))
    return m.group(1) if m else None


def _semgrep_version_fast() -> str | None:
    """Semgrep is installed via pip into the venv, so its version comes
    from package metadata in-process — `semgrep --version` costs ~1.3 s
    of interpreter startup on every cold cache, which would eat most of
    the caching win. The metadata version is the same string the binary
    reports; the versions cache still re-checks when the binary changes.
    """
    try:
        import importlib.metadata
        return importlib.metadata.version("semgrep")
    except Exception:
        return None


class _VersionCache:
    """Versions of the scanner binaries, cached in versions.json keyed by
    (path, size, mtime_ns): re-queried only when the binary file changes.
    A version change must invalidate the cache, and the version string is
    part of every key — so a stale version here would be a correctness
    bug, not just a performance miss. size+mtime is the change detector;
    the version string itself is what goes into the key.

    SECURITY (H1, Phase 9): no binary is executed here until its
    SHA-256 has matched the manifest. On a cache miss the binary is
    verified first (verify_scanner_tool, which hashes before it probes
    anything); only a verified binary is version-probed, and the
    version the verification itself confirmed is reused so a good
    binary is not executed twice. An unverified or missing binary
    yields version None ("unknown" in the key) without being run.
    The size+mtime fast path is deliberately kept first: a binary
    substituted with matching size+mtime returns the cached version
    without being re-executed — the runner's own integrity gate still
    refuses to run it, so this can only ever serve a stale key, never
    execute a substituted binary."""

    def __init__(self, cache_dir: Path):
        self._path = cache_dir / "versions.json"
        self._data: dict[str, dict] = {}
        try:
            if self._path.is_file():
                self._data = json.loads(self._path.read_text())
        except Exception:
            self._data = {}

    def get(self, name: str) -> str | None:
        tool = resolve_tool(name)
        if not tool:
            return None
        try:
            st = Path(tool).stat()
        except OSError:
            return None
        entry = self._data.get(tool)
        if entry and entry.get("size") == st.st_size and entry.get("mtime_ns") == st.st_mtime_ns:
            return entry.get("version")
        # Hash-verify BEFORE executing anything: an unverified binary
        # is never version-probed (H1). verify_scanner_tool hashes
        # first and only probes after the hash matches; its result
        # carries the version it confirmed, so a verified binary is
        # executed once, not twice.
        verified = verify_scanner_tool(name, tool)
        if verified.ok:
            version = verified.version
            if version is None:
                # Hash verified but no pinned version was recorded to
                # report: probing is safe now — the binary is trusted.
                if name == "semgrep":
                    version = _semgrep_version_fast()
                else:
                    version = _query_binary_version(tool, _VERSION_ARGV[name])
        else:
            version = None
        self._data[tool] = {"size": st.st_size, "mtime_ns": st.st_mtime_ns,
                            "version": version}
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            # Per-thread temp name: version queries run concurrently
            # (see build_cache_keys), and a shared temp path would let
            # two writers interleave into one corrupt file.
            import threading
            tmp = self._path.with_name(
                f".versions-{os.getpid()}-{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(self._data, sort_keys=True))
            os.replace(tmp, self._path)
        except OSError:
            pass
        return version


# --- Trivy DB metadata -----------------------------------------------------
def get_trivy_db_metadata() -> dict | None:
    """Trivy vulnerability-DB metadata: {"version", "updated_at"}.

    Read from the DB's own metadata.json (TRIVY_CACHE_DIR or
    ~/.cache/trivy/db/metadata.json); fall back to parsing `trivy
    version`. None when neither works — the caller then refuses to cache
    Trivy results rather than risk reusing a stale DB.

    The FIRST metadata file that exists is authoritative for the DB
    Trivy will actually use (TRIVY_CACHE_DIR wins over ~/.cache), so a
    present-but-unusable file refuses caching outright instead of
    falling through to a different location's metadata or to a
    possibly-stale `trivy version` line. The fallback below runs only
    when no metadata file exists anywhere.
    """
    candidates = []
    base = os.environ.get("TRIVY_CACHE_DIR")
    if base:
        candidates.append(Path(base) / "db" / "metadata.json")
    candidates.append(Path.home() / ".cache" / "trivy" / "db" / "metadata.json")
    for p in candidates:
        if not p.is_file():
            continue
        try:
            meta = json.loads(p.read_text())
        except Exception:
            return None  # present but unparseable: refuse to cache
        if not meta.get("UpdatedAt"):
            return None  # present but no UpdatedAt: refuse to cache
        return {"version": str(meta.get("Version", "")),
                "updated_at": str(meta["UpdatedAt"])}
    tool = resolve_tool("trivy")
    if tool and verify_scanner_tool("trivy", tool).ok:
        # The binary is hash-verified (H1): running `trivy version`
        # for its DB UpdatedAt is safe. An unverified binary is never
        # executed — the fallback simply yields no metadata and the
        # caller refuses to cache Trivy results.
        try:
            r = subprocess.run([tool, "version"], capture_output=True,
                               text=True, timeout=30)
            m = re.search(r"UpdatedAt:\s*(\S+)", r.stdout or "")
            if m:
                return {"version": "", "updated_at": m.group(1)}
        except Exception:
            pass
    return None


# --- Cache -----------------------------------------------------------------
class Cache:
    """Per-project scanner-result cache under <root>/.vulnora/cache/."""

    def __init__(self, root: Path, osv_ttl_hours: float | None = None,
                 enabled: bool = True):
        self.root = Path(root).resolve()
        self.dir = self.root / ".vulnora" / CACHE_DIRNAME
        self.enabled = enabled
        self.osv_ttl_hours = resolve_osv_cache_ttl_hours(osv_ttl_hours)
        self._versions = _VersionCache(self.dir)
        self._index_path = self.dir / "index.json"

    # -- locking ------------------------------------------------------------
    @contextmanager
    def _locked(self, exclusive: bool):
        """flock on <cache>/.lock. Best-effort: if locking is unavailable
        (non-POSIX), proceed unguarded — atomic renames still protect
        readers from partial entries."""
        lock_path = self.dir / ".lock"
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            f = open(lock_path, "a+b")
        except OSError:
            yield
            return
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        except OSError:
            yield
        finally:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            f.close()

    def _entry_path(self, key: CacheKey) -> Path:
        return self.dir / f"{key.scanner}-{key.key[:24]}.json"

    # -- index (last-used keys, for invalidation reasons) -------------------
    def _read_index(self) -> dict:
        try:
            if self._index_path.is_file():
                data = json.loads(self._index_path.read_text())
                return data if isinstance(data, dict) else {}
        except Exception:
            pass
        return {}

    def _write_index(self, index: dict) -> None:
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = self._index_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(index, sort_keys=True))
            os.replace(tmp, self._index_path)
        except OSError:
            pass

    def _invalidation_reason(self, key: CacheKey, index: dict) -> str:
        """Diff this scan's key components against the previous scan's
        recorded components for the same scanner. Returns "" when there
        is no previous record (a plain miss, not an invalidation)."""
        prev = index.get(key.scanner)
        if not isinstance(prev, dict) or prev.get("key") == key.key:
            return ""
        prev_comp = prev.get("components") or {}
        changed = sorted(c for c in key.components
                         if key.components.get(c) != prev_comp.get(c))
        if not changed:
            return "cache key changed"
        labels = {"tree": "source tree changed", "lockfiles": "dependency lockfile changed",
                  "rules": "scanner rules changed", "version": "scanner version changed",
                  "db": "vulnerability database updated", "module": "Vulnora check changed",
                  "discovery": "project discovery changed", "files": "checked files changed",
                  "config": "scanner configuration changed"}
        return "; ".join(labels.get(c, f"{c} changed") for c in changed)

    # -- lookup / store ------------------------------------------------------
    def lookup(self, key: CacheKey) -> CacheLookup:
        if not self.enabled:
            return CacheLookup(status=CACHE_DISABLED, reason="caching disabled")
        path = self._entry_path(key)
        with self._locked(exclusive=False):
            index = self._read_index()
            if not path.is_file():
                reason = self._invalidation_reason(key, index)
                if reason:
                    return CacheLookup(status=CACHE_INVALIDATED, reason=reason)
                return CacheLookup(status=CACHE_MISS, reason="no cache entry")
            try:
                entry = json.loads(path.read_text())
            except Exception as e:
                return CacheLookup(status=CACHE_INVALIDATED,
                                   reason=f"corrupted cache entry: {e}")
            err = self._validate_entry(entry, key)
            if err:
                return CacheLookup(status=CACHE_INVALIDATED, reason=err)
            if key.scanner == "osv-scanner":
                age_h = (time.time() - entry["_cache_created_epoch"]) / 3600
                if age_h > self.osv_ttl_hours:
                    return CacheLookup(
                        status=CACHE_INVALIDATED,
                        reason=f"OSV entry expired ({age_h:.1f}h old, TTL {self.osv_ttl_hours:g}h)")
            try:
                findings = [Finding.model_validate(f) for f in entry["findings"]]
            except Exception as e:
                return CacheLookup(status=CACHE_INVALIDATED,
                                   reason=f"cached findings do not validate: {e}")
            result = ScannerResult(
                findings=findings, status=STATUS_OK,
                # Phase 9 §7: the detail string is re-redacted on read
                # as well as on write, so an entry stored before this
                # change (or by a hand-crafted cache file) cannot
                # return a raw secret to a caller.
                detail=redact_text(entry.get("detail", "") or ""),
                duration_s=0.0,  # replaced by the lookup time by the caller
                report_bytes=int(entry.get("report_bytes", 0)),
                retries=int(entry.get("retries", 0)))
            result.cached = True
            result.cache_status = CACHE_HIT
            result.cache_key = key.key
            return CacheLookup(status=CACHE_HIT, result=result)

    def _validate_entry(self, entry: dict, key: CacheKey) -> str | None:
        """Return None when the entry is trustworthy, else a reason."""
        if not isinstance(entry, dict):
            return "entry is not a JSON object"
        if entry.get("format_version") != CACHE_FORMAT_VERSION:
            return (f"cache format version {entry.get('format_version')} "
                    f"!= {CACHE_FORMAT_VERSION}")
        if entry.get("scanner") != key.scanner:
            return "entry scanner does not match"
        if entry.get("cache_key") != key.key:
            return "entry cache key does not match"
        if entry.get("status") != STATUS_OK:
            return f"entry status is {entry.get('status')!r}, not 'ok'"
        if not isinstance(entry.get("findings"), list):
            return "entry has no findings list"
        if "_cache_created_epoch" not in entry:
            return "entry has no creation timestamp"
        return None

    def store(self, key: CacheKey, result: ScannerResult) -> bool:
        """Persist a successful result. Returns False when nothing was
        stored (disabled, or the result is not `ok` — failed/timeout/
        unavailable/invalid_output results are NEVER cached)."""
        if not self.enabled:
            return False
        if result.status != STATUS_OK:
            return False
        entry = {
            "format_version": CACHE_FORMAT_VERSION,
            "scanner": key.scanner,
            "cache_key": key.key,
            "components": key.components,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "_cache_created_epoch": time.time(),
            "status": result.status,
            # Phase 9 §7: the detail string can carry scanner stderr /
            # exception text (see scanners._result_from_error), so it is
            # redacted before it enters the cache, like the findings.
            "detail": redact_text(result.detail or ""),
            "duration_s": result.duration_s,
            "report_bytes": result.report_bytes,
            "retries": result.retries,
            # Findings are already redacted by the runners; re-redact
            # defence-in-depth so a secret can never enter the cache.
            "findings": [redact_finding_dict(f.model_dump(mode="json"))
                         for f in result.findings],
        }
        with self._locked(exclusive=True):
            try:
                self.dir.mkdir(parents=True, exist_ok=True)
                tmp = self.dir / f".tmp-{key.scanner}-{os.getpid()}-{key.key[:8]}"
                tmp.write_text(json.dumps(entry, sort_keys=True))
                os.replace(tmp, self._entry_path(key))
            except OSError:
                return False
            index = self._read_index()
            index[key.scanner] = {"key": key.key, "components": key.components,
                                  "updated_at": entry["created_at"]}
            self._write_index(index)
        return True

    # -- inspection / cleanup -------------------------------------------------
    def clear(self) -> int:
        """Remove every cache entry (and the index/versions). Returns the
        number of entry files removed. The directory itself is kept."""
        removed = 0
        with self._locked(exclusive=True):
            if self.dir.is_dir():
                for p in self.dir.glob("*.json"):
                    is_entry = p.name not in ("index.json", "versions.json")
                    try:
                        p.unlink()
                        if is_entry:
                            removed += 1
                    except OSError:
                        pass
                for p in self.dir.glob(".tmp-*"):
                    try:
                        p.unlink()
                    except OSError:
                        pass
        return removed

    def cleanup(self) -> int:
        """Remove entries that would fail validation (corrupt, wrong
        format, non-ok status) and expired OSV entries. Returns the count
        removed. A normal scan never needs this — lookup already discards
        bad entries — but it reclaims space from orphaned keys."""
        removed = 0
        if not self.dir.is_dir():
            return 0
        with self._locked(exclusive=True):
            for p in sorted(self.dir.glob("*.json")):
                name = p.name
                if name in ("index.json", "versions.json"):
                    continue
                scanner = name.split("-", 1)[0]
                try:
                    entry = json.loads(p.read_text())
                except Exception:
                    p.unlink(missing_ok=True)
                    removed += 1
                    continue
                key = CacheKey(scanner=scanner, key=entry.get("cache_key", ""),
                               components=entry.get("components", {}))
                err = self._validate_entry(entry, key)
                if err is None and scanner == "osv-scanner":
                    age_h = (time.time() - entry["_cache_created_epoch"]) / 3600
                    if age_h > self.osv_ttl_hours:
                        err = "expired"
                if err is not None:
                    try:
                        p.unlink()
                        removed += 1
                    except OSError:
                        pass
        return removed

    def info(self) -> dict:
        """Cache statistics for --cache-info."""
        entries: list[dict] = []
        total_bytes = 0
        last_activity: str | None = None
        if self.dir.is_dir():
            for p in sorted(self.dir.glob("*.json")):
                if p.name in ("index.json", "versions.json"):
                    continue
                try:
                    st = p.stat()
                    entry = json.loads(p.read_text())
                    scanner = entry.get("scanner", p.name.split("-", 1)[0])
                except Exception:
                    continue
                total_bytes += st.st_size
                created = entry.get("created_at")
                if created and (last_activity is None or created > last_activity):
                    last_activity = created
                entries.append({"scanner": scanner,
                                "key": (entry.get("cache_key") or "")[:16],
                                "created_at": created,
                                "findings": len(entry.get("findings", [])),
                                "bytes": st.st_size})
        by_scanner: dict[str, int] = {}
        for e in entries:
            by_scanner[e["scanner"]] = by_scanner.get(e["scanner"], 0) + 1
        return {"enabled": self.enabled,
                "directory": str(self.dir),
                "format_version": CACHE_FORMAT_VERSION,
                "entry_count": len(entries),
                "total_bytes": total_bytes,
                "by_scanner": by_scanner,
                "last_activity": last_activity,
                "osv_ttl_hours": self.osv_ttl_hours,
                "entries": entries}


# --- Key construction --------------------------------------------------------
def build_cache_keys(root: Path, rules_dir: Path, discovery: Discovery,
                     cache: Cache, identity_key_id: str | None = None) -> dict[str, CacheKey | None]:
    """Compute the cache key for every scanner, sharing the expensive
    inputs (one tree hash, one version lookup per binary, one DB read).

    Returns {scanner: CacheKey} — a None value means "do not cache this
    scanner": currently only Trivy when its DB metadata is unavailable
    (a stale DB must never be reused silently).

    `identity_key_id` (Phase 5 Stage 2, PD-11): the 16-hex fingerprint
    of the project's identity key; re-keying invalidates every entry.
    None (e.g. callers that predate Phase 5) behaves as a fixed empty
    marker, so keys stay stable across builds for the same input.
    """
    root = Path(root)
    tree = hash_tree(root)
    locks = hash_named_files(root, LOCKFILE_NAMES)
    rules = hash_dir_files(rules_dir)
    # Version queries are subprocess spawns (~0.5 s for gitleaks alone),
    # so resolve them concurrently; threads only wait on subprocesses
    # (the Phase 1 pattern). The versions cache means this cost is paid
    # only when a binary actually changes.
    from concurrent.futures import ThreadPoolExecutor
    names = ("gitleaks", "semgrep", "trivy", "osv-scanner")
    with ThreadPoolExecutor(max_workers=4) as pool:
        versions = dict(zip(names, pool.map(cache._versions.get, names)))
    db = get_trivy_db_metadata()

    def key(scanner: str, components: dict[str, str]) -> CacheKey:
        return CacheKey(scanner=scanner,
                        key=_canonical_key_material(scanner, components,
                                                    identity_key_id),
                        components=components)

    keys: dict[str, CacheKey | None] = {}
    # Gitleaks scans the whole tree. Its config (if any) is part of the key.
    gitleaks_cfg = hash_file(root / ".gitleaks.toml") \
        if (root / ".gitleaks.toml").is_file() else "default"
    keys["gitleaks"] = key("gitleaks", {
        "tree": tree, "config": gitleaks_cfg,
        "version": versions["gitleaks"] or "unknown",
        "args": "detect --no-git --report-format json --redact"})
    # Semgrep: tree + the Vulnora-owned rules it runs with.
    keys["semgrep"] = key("semgrep", {
        "tree": tree, "rules": rules,
        "version": versions["semgrep"] or "unknown",
        "args": "--config <rules> --json --metrics off --disable-version-check"})
    # Trivy: tree (misconfig + secret scanning read the tree), lockfiles
    # (vuln scanning), DB metadata (UpdatedAt — a DB update must
    # invalidate dependency results), version, args.
    if db is None:
        keys["trivy"] = None
    else:
        keys["trivy"] = key("trivy", {
            "tree": tree, "lockfiles": locks,
            "db": f"{db.get('version', '')}@{db.get('updated_at', '')}",
            "version": versions["trivy"] or "unknown",
            "args": "fs --scanners vuln,misconfig,secret"})
    # OSV only reads lockfiles/manifests. Freshness is enforced by the
    # TTL at lookup time, not by the key (the intelligence can change
    # while the lockfile does not).
    keys["osv-scanner"] = key("osv-scanner", {
        "lockfiles": locks,
        "version": versions["osv-scanner"] or "unknown",
        "args": "scan --format json --recursive"})
    # Vulnora checks: the files discovery found, the discovery result
    # itself, and the check implementation (module content hash).
    checks_module = Path(__file__).parent / "checks_nextjs_supabase.py"
    disc_files = sorted(set(discovery.routes + discovery.server_actions
                            + discovery.middleware + discovery.migration_files
                            + discovery.supabase_client_files))
    files_hash = hash_named_files(root, tuple(disc_files)) if disc_files else "none"
    disc_fp = _sha256_hex(json.dumps(
        {k: v for k, v in discovery.to_dict().items() if k != "root"},
        sort_keys=True, default=str).encode())
    keys["vulnora-check"] = key("vulnora-check", {
        "files": files_hash, "discovery": disc_fp,
        "module": hash_file(checks_module),
        "config": "checks-v1"})
    return keys
