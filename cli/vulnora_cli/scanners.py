"""Scanner runners — subprocess only, JSON/SARIF parsing, timeouts.

If a scanner binary is missing, the run records scanner-unavailable in the
assessment (status Not Verified). It NEVER invents findings for that scanner.

Phase 2 (reliability): every runner returns a structured ScannerResult
(findings, status, detail, duration, report size, retry count) instead of a
bare (findings, status-string) tuple. Reports are validated (exists,
non-empty, valid JSON, expected structure) before parsing; a bad report is
`invalid_output`, never a silent zero-finding success. Transient network
failures (OSV API, Trivy DB download) are retried with bounded backoff.
A cumulative scan deadline is enforced by terminating the actual scanner
process trees — a Future timing out does not stop a thread or subprocess,
so the deadline path kills the tracked process groups (see
terminate_tracked_processes).
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit, urlunsplit
from concurrent.futures import ThreadPoolExecutor
import concurrent.futures
import functools
from dataclasses import dataclass, field, replace as _dc_replace
from pathlib import Path
from typing import Callable

from .identity import credential_token, extract_env_var_name, resolve_env_credential
from .integrity import verify_scanner_tool  # Phase 9: hash-verify scanners before exec
from .normalize import (
    CANONICAL_SCANNER_ORDER, Confidence, Evidence, Finding, Provenance,
    Severity, canonical_rule_for,
)
from .privacy import redact_secret_value, redact_text
from .sandbox import (
    Sandbox, SandboxUnavailable, osv_cache_root, osv_offline_db_present,
    trivy_cache_dir, trivy_db_present, unsafe_mode_enabled,
)

# Report-size cap (§9): a scanner must not be able to exhaust memory by
# emitting an unbounded report file. Reports are validated before they
# are read; anything over this is `invalid_output`, never parsed.
REPORT_MAX_BYTES = 20_000_000

# Scanner stdout/stderr capture caps (Phase 9, M2): _run reads output
# incrementally and kills the process once a cap is passed, so a
# spewing scanner cannot OOM the CLI by buffering unbounded output
# before any check runs. Deliberately module-level (not literals
# inside _run) so tests can lower them and exercise the kill-at-cap
# path quickly. The values match the old post-hoc check (20 MB
# stdout / 5 MB stderr) and the -3 return contract is unchanged.
STDOUT_CAP = 20_000_000
STDERR_CAP = 5_000_000

# --- Sandbox context (Phase 9 §4) -------------------------------------------
# The sandbox a scan runs under is carried in a thread-local, set ONLY
# by the real scanner runners (via @_sandboxed_runner below) or by an
# explicit sandbox_scope (tests / direct calls). It is deliberately NOT
# set by run_all_scanners' task wrapper: test fakes replace the runners
# and call _run with commands that reference files outside any sandbox
# bind (e.g. a sleeper script in a temp dir) — wrapping those would
# break them, and a fake is not a scanner binary. The real runners
# pick the sandbox up from the ambient slot (set by run_all_scanners
# for the pool) or from an explicit thread-local scope, whichever is
# set; _run then confines the scanner binary. A direct runner call
# with neither set runs unsandboxed (legacy behaviour, preserved for
# existing callers/tests); the CLI and the server always go through
# run_all_scanners with sandbox="auto".
_SANDBOX_CTX = threading.local()
_AMBIENT_SANDBOX: Sandbox | None = None
_AMBIENT_LOCK = threading.Lock()


def _set_sandbox_context(sandbox: Sandbox | None,
                         writable_dirs: list[Path] | None = None) -> None:
    _SANDBOX_CTX.sandbox = sandbox
    _SANDBOX_CTX.writable_dirs = list(writable_dirs or [])


def _get_sandbox_context() -> tuple[Sandbox | None, list[Path]]:
    return (getattr(_SANDBOX_CTX, "sandbox", None),
            list(getattr(_SANDBOX_CTX, "writable_dirs", None) or []))


def _set_writable_dirs(dirs: list[Path]) -> None:
    """Record this thread's writable report dir(s) for _run."""
    _SANDBOX_CTX.writable_dirs = list(dirs)


def _set_ambient_sandbox(sandbox: Sandbox | None) -> Sandbox | None:
    """Set the process-wide ambient sandbox for a scan; returns the
    previous value. Only run_all_scanners touches this."""
    global _AMBIENT_SANDBOX
    with _AMBIENT_LOCK:
        prev = _AMBIENT_SANDBOX
        _AMBIENT_SANDBOX = sandbox
        return prev


def _resolve_effective_sandbox() -> Sandbox | None:
    """The sandbox for this thread: an explicit scope wins, else the
    ambient sandbox set by run_all_scanners, else None."""
    sb, _ = _get_sandbox_context()
    if sb is not None:
        return sb
    with _AMBIENT_LOCK:
        return _AMBIENT_SANDBOX


def _sandboxed_runner(fn):
    """Decorator for the real scanner runners: activate the effective
    sandbox for the call (explicit scope > ambient > none) and restore
    the previous thread-local context on exit. The gate check and the
    sandboxed _run calls inside the runner then see it; a monkeypatched
    fake runner has no decorator, so its _run calls stay unsandboxed.
    """
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        prev = _get_sandbox_context()
        _set_sandbox_context(_resolve_effective_sandbox(), prev[1])
        try:
            return fn(*args, **kwargs)
        finally:
            _set_sandbox_context(prev[0], prev[1])

    return wrapped


class sandbox_scope:
    """Context manager: run the enclosed code with `sandbox` active.

    Used by tests and direct runner calls. Restores the previous
    context on exit. Does NOT change the unsafe-mode flag.
    """

    def __init__(self, sandbox: Sandbox | None):
        self.sandbox = sandbox
        self._prev: tuple[Sandbox | None, list[Path]] | None = None

    def __enter__(self) -> Sandbox | None:
        self._prev = _get_sandbox_context()
        _set_sandbox_context(self.sandbox, self._prev[1])
        return self.sandbox

    def __exit__(self, *exc) -> None:
        assert self._prev is not None
        _set_sandbox_context(self._prev[0], self._prev[1])


def _resolve_run_sandbox(sandbox: Sandbox | str | None,
                         root: Path) -> Sandbox | None:
    """Resolve run_all_scanners' `sandbox` argument.

    "auto" (default) builds a sandbox for `root` (the probe runs lazily
    on first use and is cached per process); a Sandbox instance is used
    as-is; None means no sandboxing (legacy callers/tests only).
    """
    if sandbox is None:
        return None
    if isinstance(sandbox, Sandbox):
        return sandbox
    if sandbox == "auto":
        return Sandbox.for_root(root)
    raise ValueError(f"unknown sandbox argument: {sandbox!r}")


def _sandbox_gate(scanner: str, t0: float) -> ScannerResult | None:
    """Fail-closed gate for one runner: return an `unavailable`
    ScannerResult when the active sandbox is required but unusable,
    else None (proceed with the run).

    No active sandbox (direct call / legacy path) means no gate. The
    dev-only unsafe mode (VULNORA_UNSAFE_NO_SANDBOX=1) bypasses the
    gate and runs unsandboxed — loudly warned about by the CLI.
    """
    sb, _ = _get_sandbox_context()
    if sb is None or sb.available:
        return None
    if unsafe_mode_enabled():
        return None
    return ScannerResult(
        status=STATUS_UNAVAILABLE,
        detail=(f"sandbox unavailable: {sb.reason}. Scanner not run; "
                "assessment is partial, never clean."),
        duration_s=time.monotonic() - t0)


def _sandboxed() -> bool:
    """True when the current thread runs scanners inside a live sandbox."""
    sb, _ = _get_sandbox_context()
    return sb is not None and sb.available and not unsafe_mode_enabled()


TIMEOUT = 180

# Concurrency: one worker per scanner by default (4 scanners), plus the
# Vulnora checks task when applicable. Bounded — never unbounded.
# Precedence: explicit argument > VULNORA_MAX_WORKERS env var > default.
DEFAULT_MAX_WORKERS = 4
MAX_WORKERS_LIMIT = 8

# Cumulative scan budget (Phase 2): the whole scan — all scanners, retries
# included — must finish within this, or the still-running scanner
# processes are terminated and marked timeout. Precedence: explicit
# argument > VULNORA_SCAN_TIMEOUT env var > default. The server caps a
# scan at 900 s, so a CLI value above that only matters for direct CLI use.
DEFAULT_SCAN_TIMEOUT = 600
MAX_SCAN_TIMEOUT = 3600

# Pre-flight temp-dir requirement (Phase 2): how much free space the temp
# directory must have. Precedence: VULNORA_MIN_TMP_MB env var > default.
DEFAULT_MIN_TMP_MB = 500

# --- Structured scanner results (Phase 2) -------------------------------
STATUS_OK = "ok"
STATUS_UNAVAILABLE = "unavailable"
STATUS_TIMEOUT = "timeout"
STATUS_FAILED = "failed"
STATUS_INVALID_OUTPUT = "invalid_output"
STATUS_NOT_APPLICABLE = "not_applicable"

# Statuses that mean the assessment has incomplete scanner coverage:
# the scanner did not produce a trustworthy result. "not_applicable"
# (e.g. OSV with no lockfile) is expected, not incomplete.
INCOMPLETE_STATUSES = frozenset({
    STATUS_UNAVAILABLE, STATUS_TIMEOUT, STATUS_FAILED, STATUS_INVALID_OUTPUT,
})


@dataclass
class ScannerResult:
    """One scanner's outcome. Findings are NEVER discarded because of a
    non-zero exit code or a partial failure — they are preserved here and
    the status says how complete they are."""
    findings: list[Finding] = field(default_factory=list)
    status: str = STATUS_OK
    detail: str = ""
    duration_s: float = 0.0
    report_bytes: int = 0
    retries: int = 0
    # Phase 3 (caching): whether these findings came from the cache, the
    # cache outcome for this scanner (hit | miss | invalidated |
    # disabled), and the cache key used. A cached result is a complete,
    # validated ScannerResult, never a partial or failed one.
    cached: bool = False
    cache_status: str = "miss"
    cache_key: str = ""
    # Phase 4 (D6): True when this result came from a scoped Semgrep run
    # (targets != full tree). Scoped results are never cached.
    scoped: bool = False

    def status_string(self) -> str:
        """Backward-compatible scanner_status string (the old convention:
        "ok", "unavailable: ...", "not-applicable: ...", "error: ...").
        Assessment JSON keeps scanner_status as dict[str, str]; the
        structured fields live in scanner_details."""
        if self.status == STATUS_OK:
            return "ok"
        if self.status == STATUS_UNAVAILABLE:
            return f"unavailable: {self.detail}" if self.detail else "unavailable"
        if self.status == STATUS_NOT_APPLICABLE:
            return f"not-applicable: {self.detail}" if self.detail else "not-applicable"
        if self.status == STATUS_TIMEOUT:
            return f"timeout: {self.detail}" if self.detail else "timeout"
        return f"error: {self.detail}" if self.detail else "error"

    def to_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail,
                "duration_s": round(self.duration_s, 3),
                "report_bytes": self.report_bytes, "retries": self.retries,
                "findings": len(self.findings),
                "cached": self.cached, "cache_status": self.cache_status,
                "cache_key": self.cache_key[:16], "scoped": self.scoped}


@dataclass
class _Attempt:
    """One try inside the retry loop: the parsed data (or None), the
    error that stopped the try (None = the report was valid), stderr,
    the report size, and the scanner's exit code. `data` may hold valid
    partial findings even when `error` is set — they are preserved."""
    data: object | None = None
    error: str | None = None
    stderr: str = ""
    report_bytes: int = 0
    returncode: int = 0


def resolve_max_workers(explicit: int | None = None) -> int:
    """Resolve the scanner concurrency limit, clamped to [1, MAX_WORKERS_LIMIT]."""
    n = DEFAULT_MAX_WORKERS
    if explicit is not None:
        try:
            n = int(explicit)
        except (TypeError, ValueError):
            n = DEFAULT_MAX_WORKERS
    elif os.environ.get("VULNORA_MAX_WORKERS"):
        try:
            n = int(os.environ["VULNORA_MAX_WORKERS"])
        except ValueError:
            n = DEFAULT_MAX_WORKERS
    return max(1, min(MAX_WORKERS_LIMIT, n))


def resolve_scan_timeout(explicit: int | None = None) -> int:
    """Cumulative scan timeout in seconds, clamped to [1, MAX_SCAN_TIMEOUT]."""
    n = DEFAULT_SCAN_TIMEOUT
    if explicit is not None:
        try:
            n = int(explicit)
        except (TypeError, ValueError):
            n = DEFAULT_SCAN_TIMEOUT
    elif os.environ.get("VULNORA_SCAN_TIMEOUT"):
        try:
            n = int(os.environ["VULNORA_SCAN_TIMEOUT"])
        except ValueError:
            n = DEFAULT_SCAN_TIMEOUT
    return max(1, min(MAX_SCAN_TIMEOUT, n))


def resolve_min_tmp_mb(explicit: int | None = None) -> int:
    """Minimum free space (MB) the temp directory must have."""
    n = DEFAULT_MIN_TMP_MB
    if explicit is not None:
        try:
            n = int(explicit)
        except (TypeError, ValueError):
            n = DEFAULT_MIN_TMP_MB
    elif os.environ.get("VULNORA_MIN_TMP_MB"):
        try:
            n = int(os.environ["VULNORA_MIN_TMP_MB"])
        except ValueError:
            n = DEFAULT_MIN_TMP_MB
    return max(0, n)


@dataclass(frozen=True)
class ScannerSpec:
    """Per-scanner config (Phase 1): name, runner, timeout.

    Replaces the scattered `if "x" in wanted` blocks and the old
    SCANNERS dict, which omitted Semgrep (PLAN-PHASES.md A1).
    Runners take (root, rules_dir, tmpdir, deadline) and return a
    ScannerResult. `tmpdir` is the pre-flight-chosen temp directory
    (None = system default); `deadline` is the cumulative scan deadline
    as a monotonic timestamp (None = no cumulative deadline).
    """
    name: str
    runner: Callable[[Path, Path, Path | None, float | None], ScannerResult]
    timeout: int = TIMEOUT


# Canonical scanner order. Parallel results are ALWAYS re-assembled in this
# order before dedupe — never in completion order — or merged findings
# would vary run to run. (Defined in normalize.py so dedupe()'s
# deterministic tie-breaks can use it without an import cycle.)
CANONICAL_ORDER = CANONICAL_SCANNER_ORDER


def _is_vulnora_managed(rel: str) -> bool:
    """True when a scanner-reported path is inside Vulnora's own output
    directory (.vulnora/ — assessments, reports, cache, tmp).

    Phase 3: the cache stores 64-hex cache keys and content hashes under
    .vulnora/cache/, and Gitleaks' generic secret rules match those
    strings — a cold scan with a warm cache directory reported 4 spurious
    'generic-api-key' findings from its own cache files (57 instead of
    54). Findings in .vulnora/ are Vulnora's own output, not project
    source: discovery already skips the directory (SKIP_DIRS), so the
    scanners must scope it out too. This is scoping, not suppression —
    no project file is affected, and the baseline counts are unchanged
    (verified: 54 before and after)."""
    return rel == ".vulnora" or rel.startswith(".vulnora/")


def _rel(root: Path, path: str) -> str:
    """Normalise a scanner-reported path to repo-relative form.

    Gitleaks/Semgrep report absolute paths when run with an absolute root;
    absolute paths leak the operator's home directory into findings, reports
    and the API, and they make fingerprints unstable across machines.
    """
    if not path:
        return path
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except Exception:
        # Already relative, or on another drive — keep as-is, never crash.
        return path


def _version_pair(vendor: dict) -> tuple[float | None, str | None]:
    """(score, vector) from ONE CVSS version of one vendor's record.

    REVIEW FIX (Phase 7 review, D4): the old code paired scores and
    vectors independently (`V3Score or V40Score` with `V3Vector or
    V40Vector`), so a V3 score could be labelled with a V4 vector and
    version (and vice versa) — a V4 version stamped on a V3 score.
    A score is now paired only with its own version's vector: the V3
    pair when a V3 score was reported, else the V4 pair. A vector with
    no score from that vendor is kept as a vector-only record (there
    is no score it could mismatch); a vector from the OTHER vendor is
    never borrowed for this vendor's score. Explicit None checks (not
    `or`) so a 0.0 score is not silently dropped.
    """
    score = vendor.get("V3Score")
    if score is not None:
        return float(score), vendor.get("V3Vector")
    score = vendor.get("V40Score")
    if score is not None:
        return float(score), vendor.get("V40Vector")
    return None, vendor.get("V3Vector") or vendor.get("V40Vector")


def _cvss(cvss: dict) -> tuple[float | None, str | None, float | None,
                              str | None, str | None, dict]:
    """Return (score, source, nvd_score, vector, version, by_authority)
    from a Trivy CVSS dict.

    Trivy reports per-vendor scores; `severity` follows the GHSA score.
    Returning the NVD score alongside it makes GHSA-vs-NVD disagreements
    visible instead of silently picking one vendor. Phase 7: the vector
    strings and their versions are preserved too (previously discarded)
    in `by_authority` — {"ghsa": {score, version, vector, authority},
    "nvd": {...}} — so a V4 score is never stored indistinguishably
    from a V3 score. The version is parsed from the vector prefix
    (risk.parse_cvss_vector); a score with no vector carries
    version None — never invented.

    REVIEW FIX (Phase 7 review, D5): `by_authority` used to always
    carry ghsa+nvd entries even when a vendor reported nothing, so
    every Trivy finding looked as if it had CVSS provenance (23 empty
    entries on the live fixture) and the report rendered a provenance
    block for findings with no CVSS at all. An authority is now listed
    only when it reported a score or a vector.
    """
    from .risk import cvss_detail_entry, parse_cvss_vector
    gh = (cvss or {}).get("ghsa") or {}
    nv = (cvss or {}).get("nvd") or {}
    gh_score, gh_vector = _version_pair(gh)
    nv_score, nv_vector = _version_pair(nv)
    score = gh_score
    nvd = nv_score
    by_authority = {}
    if gh_score is not None or gh_vector is not None:
        by_authority["ghsa"] = cvss_detail_entry(score, gh_vector, "ghsa")
    if nv_score is not None or nv_vector is not None:
        by_authority["nvd"] = cvss_detail_entry(nvd, nv_vector, "nvd")
    # Display vector/version: the vector behind the DISPLAY (GHSA)
    # score only. The old `gh_vector or nv_vector` fallback stamped
    # the NVD vector/version onto a GHSA score whenever GHSA reported
    # no vector (D4) — the NVD vector stays in by_authority["nvd"],
    # where it belongs, and the display vector is None when GHSA
    # reported no vector for its score.
    _version, vector = parse_cvss_vector(gh_vector)
    return (score, "ghsa" if score is not None else None, nvd,
            vector, _version, by_authority)


def resolve_tool(name: str) -> str | None:
    # Only bundled tools/ and the current venv are trusted. The old
    # shutil.which(PATH) fallback let anyone controlling PATH point a
    # scanner name at a malicious binary executed as the CLI user.
    candidates = []
    if os.environ.get("VULNORA_TOOLS"):
        candidates.append(Path(os.environ["VULNORA_TOOLS"]) / name)
    candidates.append(Path(__file__).resolve().parents[2] / "tools" / name)
    candidates.append(Path(__file__).resolve().parents[2] / "tools" / (name + ".exe"))
    # the venv running this CLI (semgrep is installed via pip into the venv)
    candidates.append(Path(sys.executable).parent / name)
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            # Canonicalise: the caller may have been invoked via a path
            # containing ".." (e.g. ../.venv/bin/python from cli/), which
            # sys.executable preserves verbatim. The host kernel resolves
            # ".." fine, but inside the bubblewrap sandbox only the REAL
            # paths are bound (tools/, .venv/) — a ".." path that traverses
            # an unbound directory fails to exec with "No such file or
            # directory". Resolving here makes the sandbox argv, the
            # integrity hash, and the exec all use the same real path.
            return str(c.resolve())
    return None


def _limit_prefix() -> list[str]:
    """Thread-safe resource limits for scanner children, via prlimit(1).

    WHY prlimit instead of preexec_fn (PLAN-PHASES.md B5): preexec_fn runs
    Python code in the child between fork() and exec(), which CPython
    documents as unsafe in a multi-threaded process — fork() in a threaded
    parent can deadlock on a lock held by another thread. Phase 1 runs
    scanners from a ThreadPoolExecutor, so preexec_fn had to go. prlimit
    is a separate exec'd binary that applies the same rlimits to the
    scanner process, and subprocess.run without preexec_fn uses
    posix_spawn on Linux, which is thread-safe. Same limits as the old
    _limits(): CPU 600/660 s, file size 100 MB (+1 MB hard), 256 fds.
    Fallback: if prlimit is absent, scanners run without rlimits;
    per-scanner timeouts and the output caps in _run still bound the run.
    """
    prlimit = shutil.which("prlimit")
    if not prlimit:
        return []
    return [prlimit,
            "--cpu=600:660",
            f"--fsize={100 * 1024**2}:{100 * 1024**2 + 1024**2}",
            "--nofile=256:256",
            "--"]


# Resolved once at import; prlimit is a fixed system binary.
_PRLIMIT_PREFIX = _limit_prefix()


# --- Live scanner process tracking (Phase 2, requirement E) --------------
# A Future timing out does not terminate the thread running it or the
# subprocess that thread started. So every scanner subprocess is
# registered here while it runs, and the cumulative-deadline path kills
# the registered process GROUPS (see terminate_tracked_processes).
_LIVE_PROCS: set[subprocess.Popen] = set()
_LIVE_LOCK = threading.Lock()


def _register_proc(proc: subprocess.Popen) -> None:
    with _LIVE_LOCK:
        _LIVE_PROCS.add(proc)


def _unregister_proc(proc: subprocess.Popen) -> None:
    with _LIVE_LOCK:
        _LIVE_PROCS.discard(proc)


def _child_pids(pid: int) -> list[int]:
    """Direct children of `pid`, read from /proc (best-effort)."""
    kids: list[int] = []
    try:
        for task in Path(f"/proc/{pid}/task").iterdir():
            try:
                kids += [int(x) for x in (task / "children").read_text().split()]
            except (OSError, ValueError):
                pass
    except OSError:
        pass
    return kids


def _kill_process_group(proc: subprocess.Popen, force: bool = False) -> None:
    """SIGTERM (or SIGKILL) the scanner process AND its children.

    Scanners run with start_new_session=True, so each is a session leader
    and its process group id equals its pid; killpg therefore reaches the
    scanner, its prlimit parent, and any children the scanner spawned
    (e.g. Trivy's helpers, a scanner's own subprocesses).

    Phase 9: a SANDBOXED scanner runs under bwrap with --new-session, so
    it is a session leader in its OWN process group — killing bwrap's
    group does not reach it. The scanner is bwrap's direct child, so
    its process group is killed too (its descendants inherit that
    group). --die-with-parent is a backstop: the scanner is SIGKILLed
    when bwrap dies even if the /proc lookup races.
    """
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        if os.name == "posix":
            try:
                pgid = os.getpgid(proc.pid)
            except (ProcessLookupError, OSError):
                pgid = proc.pid
            os.killpg(pgid, sig)
        elif force:
            proc.kill()
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        pass
    if os.name == "posix":
        for child in _child_pids(proc.pid):
            try:
                pgid = os.getpgid(child)
            except (ProcessLookupError, OSError):
                pgid = child
            try:
                os.killpg(pgid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                pass


def terminate_tracked_processes(grace_s: float = 5.0) -> list[int]:
    """Terminate every still-running tracked scanner process group.

    SIGTERM first, then SIGKILL for anything still alive after the grace
    period; every process is reaped (waited on). Returns the pids that
    were terminated. Safe to call when nothing is running (no-op).
    """
    with _LIVE_LOCK:
        procs = [p for p in _LIVE_PROCS if p.poll() is None]
    if not procs:
        return []
    for p in procs:
        _kill_process_group(p)
    deadline = time.monotonic() + grace_s
    for p in procs:
        try:
            p.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _kill_process_group(p, force=True)
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        _unregister_proc(p)
    return [p.pid for p in procs]


# Proxy variables that carry URLs (and therefore possibly userinfo).
# NO_PROXY / no_proxy are host lists, never URLs, and are passed
# through unchanged — they never go through _strip_proxy_userinfo.
_PROXY_URL_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
                   "ALL_PROXY", "all_proxy")
_PROXY_HOST_VARS = ("NO_PROXY", "no_proxy")


def _strip_proxy_userinfo(value: str) -> str | None:
    """Return a proxy URL with any embedded userinfo removed, or None
    when the value cannot be parsed as a URL (drop it rather than
    pass a credential-shaped string through blind).

    Phase 9, L3: proxy URLs commonly embed credentials
    (http://user:pass@proxy:8080). The scheme/host/port survive so
    proxied scanners keep working; only the userinfo — the secret —
    is removed. Values without "://" carry no standard userinfo
    syntax and pass through unchanged.
    """
    if "://" not in value:
        return value
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if not parts.hostname:
        return None
    if parts.username is None and parts.password is None:
        return value
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query,
                       parts.fragment))


def _drain_capped(proc: subprocess.Popen, timeout_s: float
                  ) -> tuple[str, str, str]:
    """Read a child's stdout/stderr incrementally until it exits.

    Returns (stdout, stderr, status) with status one of "ok",
    "over_cap", "timeout". At most STDOUT_CAP / STDERR_CAP characters
    are retained per stream; anything beyond is counted, not stored,
    so a spewing process cannot grow this process's memory.

    Phase 9, M2: the old proc.communicate() buffered ALL output
    before any length check ran — a scanner printing 300 MB drove
    the CLI to ~920 MB peak RSS. Here two reader threads drain the
    pipes in 64 KiB chunks; the moment either stream's total passes
    its cap (or the timeout expires) the whole process GROUP is
    killed (same _kill_process_group as the timeout path) and the
    child is reaped. Reader threads are daemons and join-bounded so
    a grandchild holding a pipe open cannot hang the caller.
    """
    lock = threading.Lock()
    over_cap = threading.Event()
    # Per stream: [total_chars_seen, retained_chunks]. Retained text
    # never exceeds the cap; `total` keeps counting past it so the
    # over-cap condition is exact (strictly greater than the cap,
    # matching the old `len(out) > CAP` check).
    out_buf: list = [0, []]
    err_buf: list = [0, []]

    def _reader(stream, buf: list, cap: int) -> None:
        while True:
            try:
                chunk = stream.read(65536)
            except (OSError, ValueError):
                return
            if not chunk:
                return
            with lock:
                if buf[0] < cap:
                    room = cap - buf[0]
                    buf[1].append(chunk[:room])
                buf[0] += len(chunk)
                if buf[0] > cap:
                    over_cap.set()

    out_thread = threading.Thread(target=_reader,
                                  args=(proc.stdout, out_buf, STDOUT_CAP),
                                  daemon=True)
    err_thread = threading.Thread(target=_reader,
                                  args=(proc.stderr, err_buf, STDERR_CAP),
                                  daemon=True)
    out_thread.start()
    err_thread.start()
    deadline = time.monotonic() + timeout_s
    status = "ok"
    while True:
        if proc.poll() is not None:
            break
        if over_cap.is_set():
            status = "over_cap"
            break
        if time.monotonic() >= deadline:
            status = "timeout"
            break
        try:
            proc.wait(timeout=0.05)
        except subprocess.TimeoutExpired:
            pass
    if status != "ok":
        # Kill the whole process group (scanner + its children),
        # then reap. A plain proc.kill() would leave children behind.
        _kill_process_group(proc)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc, force=True)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        # A grandchild that ignored SIGTERM could still linger in the
        # group — force-kill any stragglers (no-op when already gone).
        _kill_process_group(proc, force=True)
    out_thread.join(timeout=5)
    err_thread.join(timeout=5)
    if status == "ok" and over_cap.is_set():
        # The process exited on its own, but only after spewing past
        # the cap — still an over-cap run, not a clean exit.
        status = "over_cap"
    return "".join(out_buf[1]), "".join(err_buf[1]), status


def _run(cmd: list[str], timeout: int = TIMEOUT,
         deadline: float | None = None, tmpdir: Path | None = None):
    """Run one scanner command. Returns (returncode, stdout, stderr).

    Special return codes: -1 timeout (per-scanner or cumulative deadline),
    -2 binary not found at exec, -3 output exceeded the size cap,
    -4 sandbox unavailable (fail closed — the scanner was not run).
    The process runs in its own session (start_new_session=True) so the
    cumulative-deadline path can kill the whole process group, and it is
    registered in _LIVE_PROCS while running. The effective timeout is
    min(timeout, time left until deadline). Resource limits come from the
    prlimit prefix (unchanged by Phase 2).

    Phase 9: when a sandbox is active in this thread's context (set by
    run_all_scanners or sandbox_scope), the command runs inside bwrap
    (see sandbox.Sandbox.wrap_command) with the thread's writable dirs
    bound read-write for the report. The bwrap process itself is the
    tracked child, so process-group kill reaches it; _kill_process_group
    additionally kills bwrap's direct children's groups (the sandboxed
    scanner is a session leader under --new-session).
    """
    # List form only, never shell=True. Minimal env: scanners inherit
    # PATH/HOME/TMPDIR only, not the full parent environment (which may
    # hold secrets). Output is capped incrementally by _drain_capped:
    # a hung/huge scanner cannot exhaust memory via unbounded capture.
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": os.environ.get("HOME", str(Path.home())),
           "TMPDIR": str(tmpdir) if tmpdir is not None else os.environ.get("TMPDIR", "/tmp")}
    # Proxy vars are passed through: OSV-Scanner queries api.osv.dev and
    # Trivy downloads its DB; without them network-dependent scanners
    # fail silently in proxied environments. No API keys / tokens are
    # passed. Phase 9, L3: a proxy URL may embed credentials
    # (http://user:pass@proxy) — userinfo is stripped before the var
    # is passed through, so the proxy still works but the secret never
    # reaches the scanner. A value that cannot be parsed as a URL is
    # dropped, not passed blind. Phase 9: this pass-through applies
    # ONLY to the unsandboxed path — a sandboxed run uses bwrap
    # --clearenv plus the allow-list in sandbox.SANDBOX_ENV, so no
    # proxy variable (or credential) ever reaches a sandboxed scanner.
    sb, writable_dirs = _get_sandbox_context()
    sandboxed = sb is not None and sb.available and not unsafe_mode_enabled()
    if sb is not None and not sb.available and not unsafe_mode_enabled():
        return -4, "", f"sandbox unavailable: {sb.reason}"
    if not sandboxed:
        for k in _PROXY_URL_VARS:
            if k in os.environ:
                clean = _strip_proxy_userinfo(os.environ[k])
                if clean is not None:
                    env[k] = clean
        for k in _PROXY_HOST_VARS:
            if k in os.environ:
                env[k] = os.environ[k]
    effective = timeout
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return -1, "", "timeout"
        effective = min(timeout, remaining)
    argv = list(cmd)
    pass_fds: tuple[int, ...] = ()
    seccomp_fds: list[int] = []
    if sandboxed:
        assert sb is not None
        try:
            argv, seccomp_fds = sb.wrap_command(cmd, writable_dirs=writable_dirs)
        except SandboxUnavailable as e:
            return -4, "", f"sandbox unavailable: {e}"
        # bwrap --clearenv builds the child's environment from --setenv
        # only; the parent env below never reaches the scanner.
        env = {"PATH": "/usr/bin:/bin"}
        pass_fds = tuple(seccomp_fds)
    else:
        argv = _PRLIMIT_PREFIX + cmd
    try:
        proc = subprocess.Popen(argv,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env, start_new_session=True,
                                pass_fds=pass_fds)
    except FileNotFoundError:
        return -2, "", "not found"
    finally:
        # The child inherited the seccomp fd(s); close the parent's copies.
        for fd in seccomp_fds:
            try:
                os.close(fd)
            except OSError:
                pass
    _register_proc(proc)
    try:
        out, err, status = _drain_capped(proc, effective)
    finally:
        _unregister_proc(proc)
    if status == "timeout":
        return -1, "", "timeout"
    if status == "over_cap":
        return -3, out, "output too large, truncated"
    if len(out) > STDOUT_CAP or len(err) > STDERR_CAP:
        return -3, out[:STDOUT_CAP], "output too large, truncated"
    return proc.returncode, out, err


def _classify_returncode(rc: int, deadline: float | None) -> str | None:
    """Map a scanner subprocess return code to an error string, or None
    when the run completed normally (rc == 0).

    Negative codes are signals. -1/-2/-3/-4 are _run's own sentinels
    (timeout / not found / output too large / sandbox unavailable). Any
    other negative code means the process was killed: a timeout when
    the cumulative deadline has passed — that is the deadline path's
    SIGTERM/SIGKILL reaching a still-running scanner
    (terminate_tracked_processes) — and a failure otherwise (e.g. a
    segfault). Positive non-zero codes are the scanner's own business
    and return None here; the runner decides (OSV exit 1 means
    'vulnerabilities found', Trivy exits 0, ...).
    """
    if rc == 0:
        return None
    if rc == -1:
        return "timeout"
    if rc == -2:
        return "scanner binary not found at execution"
    if rc == -3:
        return "scanner output too large"
    if rc == -4:
        return "sandbox unavailable"
    if rc < 0:
        if deadline is not None and time.monotonic() >= deadline:
            return "timeout"
        return f"scanner killed by signal {-rc}"
    return None


def _result_from_error(scanner: str, att: _Attempt, t0: float, retries: int,
                       parse_fn: Callable[[object], list[Finding]] | None = None
                       ) -> ScannerResult:
    """Build the ScannerResult for a failed attempt, preserving any valid
    partial findings parsed before the failure (att.data)."""
    if att.error == "timeout":
        return _timed_out(scanner, t0, retries)
    if att.error == "sandbox unavailable" or (att.error or "").startswith("sandbox unavailable"):
        status = STATUS_UNAVAILABLE
    elif att.error == "scanner binary not found at execution":
        status = STATUS_UNAVAILABLE
    elif (att.error == "scanner output too large"
          or (att.error or "").startswith("scanner killed by signal")
          or (att.error or "").startswith(f"{scanner} exited")):
        status = STATUS_FAILED
    else:
        status = STATUS_INVALID_OUTPUT
    findings: list[Finding] = []
    if parse_fn is not None and att.data is not None:
        try:
            findings = parse_fn(att.data)
        except Exception:
            findings = []
    # For the sandbox sentinel, the detailed reason is in stderr
    # (_run returns "sandbox unavailable: <reason>" there).
    detail = att.error or ""
    if status == STATUS_UNAVAILABLE and att.error == "sandbox unavailable" \
            and att.stderr:
        detail = att.stderr
    elif att.stderr:
        # A bare validation error ("no report produced") hides the cause:
        # the process's own stderr (e.g. "prlimit: failed to execute …:
        # No such file or directory") is the diagnosis. Append a short,
        # redacted snippet — never the full stderr, which may be large.
        # Empty stderr leaves the detail exactly as before (pinned by
        # test_no_report_retried).
        snippet = redact_text(att.stderr.strip()[:300])
        if snippet and snippet not in detail:
            detail = f"{detail} (stderr: {snippet})" if detail else snippet
    return ScannerResult(findings=findings, status=status, detail=detail,
                         duration_s=time.monotonic() - t0,
                         report_bytes=att.report_bytes, retries=retries)


# --- Report validation (Phase 2, requirement D) --------------------------
def _validate_report(out: Path, kind: str) -> tuple[object | None, str | None, int]:
    """Validate a scanner report file. Returns (data, error, report_bytes).

    error is None exactly when the report exists, is non-empty, parses as
    JSON, and has the expected top-level structure. A report's mere
    existence is NOT success (B4): an empty or malformed file is
    `invalid_output`, never a zero-finding success.
    """
    if not out.exists():
        return None, "no report produced", 0
    try:
        size = out.stat().st_size
    except OSError as e:
        return None, f"could not read report: {e}", 0
    if size > REPORT_MAX_BYTES:
        # §9: no unbounded scanner output — a report over the cap is
        # rejected without being read into memory.
        return None, f"report too large ({size} bytes)", size
    try:
        raw = out.read_text()
        size = len(raw.encode())
    except OSError as e:
        return None, f"could not read report: {e}", 0
    if not raw.strip():
        return None, "empty report", size
    try:
        data = json.loads(raw)
    except Exception as e:
        return None, f"malformed JSON report: {e}", size
    if kind == "gitleaks":
        if not isinstance(data, list):
            return None, "invalid report structure: expected a JSON list", size
    elif kind == "semgrep":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            return None, "invalid report structure: expected object with 'results' list", size
    elif kind == "trivy":
        if not isinstance(data, dict):
            return None, "invalid report structure: expected a JSON object", size
        if "Results" in data and not isinstance(data["Results"], list):
            return None, "invalid report structure: 'Results' is not a list", size
    elif kind == "osv":
        if not isinstance(data, dict):
            return None, "invalid report structure: expected a JSON object", size
        if "results" in data and not isinstance(data["results"], list):
            return None, "invalid report structure: 'results' is not a list", size
    return data, None, size


# --- Transient-network detection + backoff (Phase 2, requirement F) -------
_TRANSIENT_PATTERNS = [re.compile(p, re.I) for p in (
    r"connection (refused|reset|aborted|timed?\s*out)",
    r"timed?\s*out",
    r"temporary failure",
    r"try again",
    r"network (is )?unreachable",
    r"no route to host",
    r"dns|name resolution|name or service not known",
    r"tls|ssl|certificate|handshake",
    r"proxyconnect|proxy .*connect",
    r"50[23]|429|too many requests|service unavailable|bad gateway",
    r"failed to download|download.*fail|database.*download",
    r"max retries exceeded|request failed",
)]


def _is_transient_network(text: str) -> bool:
    """Heuristic: does this stderr look like a transient network failure
    (worth one bounded retry) rather than a persistent error? Only used
    to decide retries — never to invent findings."""
    return bool(text) and any(p.search(text) for p in _TRANSIENT_PATTERNS)


def _backoff_delay(attempt: int) -> float:
    """Exponential backoff: attempt 0 -> ~2 s, attempt 1 -> ~4 s, plus up
    to 0.5 s of jitter so parallel retries do not synchronise."""
    return (2.0 * (2 ** attempt)) + random.uniform(0, 0.5)


_ERROR_SIGNAL = re.compile(
    r"(?i)\b(error|failed|failure|timed?\s*out|connection (refused|reset)|"
    r"tls|ssl|certificate|proxy)\b")


def _stderr_has_error_signal(stderr: str) -> bool:
    """Does stderr contain an error signal (used for OSV's exit-1 case:
    exit 1 normally means 'vulnerabilities found', so only an error
    signal in stderr marks the run partial). Normal OSV progress lines
    ('Scanning dir…', 'End status: …') do not match."""
    return bool(stderr) and bool(_ERROR_SIGNAL.search(stderr))


def _retry_loop(attempt_fn, *, max_retries: int = 2,
                deadline: float | None = None,
                sleep_fn: Callable[[float], None] | None = None
                ) -> tuple[_Attempt, int]:
    """Drive attempt_fn(attempt_index) until the report is valid or the
    retries are exhausted. Returns (last attempt, retries used).

    Retry policy (bounded, documented):
    - missing/empty report: retry up to max_retries (usually a race or a
      slow DB download, not a real result);
    - transient-network stderr: retry with exponential backoff, up to
      max_retries;
    - malformed JSON / invalid structure: ONE retry only — a second
      failure means it is persistent, not transient;
    - timeouts, missing binaries, oversized output, non-transient
      errors: never retried.
    The deadline is checked before every attempt, so a retry never starts
    a scanner that cannot finish inside the cumulative budget.
    `sleep_fn` defaults to time.sleep resolved at call time (not at def
    time) so tests can mock the sleep without real delays.
    """
    if sleep_fn is None:
        sleep_fn = time.sleep
    retries = 0
    last = _Attempt(error="no attempt made")
    for attempt in range(max_retries + 1):
        if deadline is not None and time.monotonic() >= deadline:
            return _Attempt(error="timeout"), retries
        last = attempt_fn(attempt)
        if last.error is None:
            return last, retries
        if last.error == "timeout":
            return last, retries
        if attempt == max_retries:
            break
        if _is_transient_network(last.stderr):
            sleep_fn(_backoff_delay(attempt))
            retries += 1
            continue
        if last.error in ("no report produced", "empty report"):
            retries += 1
            continue
        if last.error.startswith(("malformed JSON report", "invalid report structure")) \
                and attempt == 0:
            retries += 1
            continue
        break
    return last, retries


# --- Pre-flight temp-dir checks (Phase 2, requirement B) -----------------
def _probe_dir_writable(path: Path) -> bool:
    """True if path can be created (if needed) and a probe file written
    and removed there. A real probe, not os.access: access checks can lie
    (e.g. for root, or on odd mounts)."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".vulnora-probe-{os.getpid()}"
        probe.write_text("ok")
        probe.unlink()
        return True
    except OSError:
        return False


def _check_dir_usable(path: Path, min_free_bytes: int) -> str | None:
    """Return None if path is usable as a temp dir, else a short reason."""
    if path.exists() and not path.is_dir():
        return f"{path} exists and is not a directory"
    if not _probe_dir_writable(path):
        return f"{path} is not writable"
    try:
        free = shutil.disk_usage(path).free
    except OSError as e:
        return f"could not check disk space for {path}: {e}"
    if free < min_free_bytes:
        return (f"only {free // (1024 * 1024)} MB free in {path} "
                f"(need {min_free_bytes // (1024 * 1024)} MB)")
    return None


@dataclass(frozen=True)
class TempDirChoice:
    path: Path
    source: str  # "TMPDIR" or "fallback (.vulnora/tmp)"


def choose_temp_dir(root: Path, min_tmp_mb: int | None = None
                    ) -> tuple[TempDirChoice | None, str]:
    """Pick the temp directory for this scan's scanner reports.

    Tries the system TMPDIR first; if it is missing, unwritable, or too
    full, tries the repo-local fallback <root>/.vulnora/tmp. Returns
    (choice, "") on success or (None, reason) when neither is usable —
    the caller then fails fast (exit 2) before any scanner runs. A
    missing scanner binary is NOT a pre-flight failure: binaries are
    checked per-scanner inside the runners, which record `unavailable`
    and let the other scanners run.
    """
    min_bytes = resolve_min_tmp_mb(min_tmp_mb) * 1024 * 1024
    tmpdir = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
    err = _check_dir_usable(tmpdir, min_bytes)
    if err is None:
        return TempDirChoice(tmpdir, "TMPDIR"), ""
    first_err = err
    fallback = root / ".vulnora" / "tmp"
    err2 = _check_dir_usable(fallback, min_bytes)
    if err2 is None:
        return TempDirChoice(fallback, "fallback (.vulnora/tmp)"), ""
    return None, (f"no usable temporary directory: system TMPDIR {tmpdir}: {first_err}; "
                  f"fallback {fallback}: {err2}")


def _unavailable(tool_name: str, t0: float) -> ScannerResult:
    return ScannerResult(status=STATUS_UNAVAILABLE,
                         detail=f"{tool_name} binary not found",
                         duration_s=time.monotonic() - t0)


def _timed_out(scanner: str, t0: float, retries: int = 0) -> ScannerResult:
    return ScannerResult(status=STATUS_TIMEOUT,
                         detail=f"{scanner} timed out",
                         duration_s=time.monotonic() - t0, retries=retries)


@_sandboxed_runner
def run_gitleaks(root: Path, tmpdir: Path | None = None,
                 deadline: float | None = None,
                 identity_key: bytes | None = None) -> ScannerResult:
    t0 = time.monotonic()
    gated = _sandbox_gate("gitleaks", t0)
    if gated is not None:
        return gated
    tool = resolve_tool("gitleaks")
    if not tool:
        return _unavailable("gitleaks", t0)
    # --- Phase 9 integrity gate (BEGIN) --------------------------------
    # Hash-verify the binary before executing it (see integrity.py).
    # A failed check makes this scanner unavailable; there is NO
    # fallback to another binary or PATH location.
    _integrity = verify_scanner_tool("gitleaks", tool)
    if not _integrity.ok:
        return ScannerResult(status=STATUS_UNAVAILABLE,
                             detail=f"integrity check failed: {_integrity.detail}",
                             duration_s=time.monotonic() - t0)
    # --- Phase 9 integrity gate (END) ----------------------------------
    with tempfile.TemporaryDirectory(dir=tmpdir) as td:
        out = Path(td) / "gitleaks.json"

        def attempt(idx: int) -> _Attempt:
            _set_writable_dirs([Path(td)])
            rc, _so, se = _run([tool, "detect", "--source", str(root), "--no-git",
                                "--report-format", "json", "--report-path", str(out),
                                "--exit-code", "0", "--redact"],
                               deadline=deadline, tmpdir=tmpdir)
            err = _classify_returncode(rc, deadline)
            if err is not None:
                return _Attempt(error=err, stderr=se, returncode=rc)
            data, verr, size = _validate_report(out, "gitleaks")
            return _Attempt(data=data, error=verr, stderr=se,
                            report_bytes=size, returncode=rc)

        att, retries = _retry_loop(attempt, deadline=deadline)
        if att.error is not None:
            return _result_from_error("gitleaks", att, t0, retries)
        data = att.data
    findings = []
    # One finding per matched secret (per file:line), not one per rule:
    # the vulnerable fixture has two JWTs in one file — an anon key and a
    # service-role key — which the old code collapsed into a single finding,
    # hiding that only one of them bypasses RLS.
    for item in data if isinstance(data, list) else []:
        fpath = _rel(root, item.get("File", ""))
        if _is_vulnora_managed(fpath):
            continue
        line_no = item.get("StartLine")
        # Identify the secret by its variable name, never by its value:
        # read the matched line from disk and keep only the key name.
        key_name = ""
        # Phase 5 Stage 2 (PD-11): the RHS after the first `=` is the
        # candidate raw value. It is passed straight to the HMAC and
        # the reference is dropped immediately after; it is never
        # stored, logged, or copied into any field.
        token = None
        try:
            ftext = (Path(root) / fpath).read_text(errors="ignore").splitlines()
            if line_no and 1 <= line_no <= len(ftext):
                matched_line = ftext[line_no - 1]
                key_name = matched_line.split("=", 1)[0].strip()
                if identity_key is not None and "=" in matched_line:
                    token = credential_token(
                        matched_line.split("=", 1)[1], identity_key)
        except Exception:
            key_name = ""
            token = None
        is_service_role = "SERVICE_ROLE" in key_name.upper()
        # Gitleaks --redact already replaces the secret with "***REDACTED***";
        # re-masking that placeholder produced "REDA***REDACTED***".
        raw_secret = str(item.get("Secret", "") or "")
        masked = "***REDACTED***" if raw_secret.startswith("***") else redact_secret_value(raw_secret)
        excerpt = redact_text(f"{key_name or 'secret'}={masked} (rule {item.get('RuleID')})")
        findings.append(Finding.new(
            title=f"Secret detected: {item.get('RuleID', 'secret')}" + (f" ({key_name})" if key_name else ""),
            description=f"Gitleaks rule {item.get('RuleID')} matched in {fpath}" + (f" line {line_no}" if line_no else "") + ". "
                        "The secret value is redacted — verify whether it is live and rotate it if so." +
                        (" A service-role key bypasses Row Level Security entirely." if is_service_role else ""),
            category="secret",
            severity=Severity.critical if is_service_role else Severity.high,
            confidence=Confidence.single_source,
            cwe="CWE-798", owasp="A07:2025", asset=fpath, source_scanner="gitleaks",
            rule_id=str(item.get("RuleID", "secret")),
            evidence=[Evidence(file=fpath, line=line_no, excerpt=excerpt,
                               scanner_rule_id=str(item.get("RuleID", "")))],
            impact="A leaked credential can give an attacker access to the service it belongs to.",
            remediation="Rotate the secret immediately, remove it from the repository history, and move it to a secret manager / environment variable that is never committed.",
            provenance=Provenance.deterministic,
            credential_token=token, key_name=key_name or None,
            canonical_rule=canonical_rule_for(
                "gitleaks", str(item.get("RuleID", "secret")))))
    return ScannerResult(findings=findings, status=STATUS_OK,
                         duration_s=time.monotonic() - t0,
                         report_bytes=att.report_bytes, retries=retries)


def _normalize_semgrep_check_id(check_id: str) -> str:
    """Normalize a Semgrep check_id to the repo-relative ``rules.<rule-id>`` form.

    Semgrep builds check_id from the --config path, relativized against
    its own cwd when the config dir sits under it, otherwise the full
    absolute path dot-joined — so the same rule reports as
    ``rules.vulnora-...`` when invoked from the repo root but as
    ``home.hatch.workspace.vulnora.rules.vulnora-...`` from anywhere
    else. Vulnora passes an absolute RULES_DIR and never sets the
    scanner's cwd, so without this the finding id (sha256 of
    rule_id|asset|line) depends on where the user invoked the scan
    from — a real determinism bug, not just a CI artifact: real users
    always invoke ``vulnora scan`` from their own repo, never from the
    install root.

    Vulnora rule ids contain no dots, so the rule id is always the
    last dot-segment; ``rules.`` + that segment reproduces the pinned
    form exactly (and changes no pinned member id). A check_id already
    in that form is a no-op; a bare rule id gets the ``rules.`` prefix;
    an empty check_id is returned unchanged.
    """
    if not check_id:
        return check_id
    if check_id.startswith("rules."):
        return check_id
    return f"rules.{check_id.rsplit('.', 1)[-1]}"


@_sandboxed_runner
def run_semgrep(root: Path, rules_dir: Path, tmpdir: Path | None = None,
                deadline: float | None = None,
                targets: list[str] | None = None,
                identity_key: bytes | None = None) -> ScannerResult:
    """Run Semgrep. targets=None scans the whole tree (full run).
    targets (repo-relative paths) scans only those files (scoped run,
    D6 — only when the rule pack passed the file-locality audit; see
    rules/FILE-LOCALITY-AUDIT.md). Scoped runs set scoped=True on the
    result and are never cached (see run_all_scanners)."""
    t0 = time.monotonic()
    gated = _sandbox_gate("semgrep", t0)
    if gated is not None:
        return gated
    tool = resolve_tool("semgrep")
    if not tool:
        return _unavailable("semgrep", t0)
    # --- Phase 9 integrity gate (BEGIN) --------------------------------
    # Verify the installed semgrep distribution version against the
    # pinned version (see integrity.py). A failed check makes this
    # scanner unavailable; there is NO fallback to another binary.
    _integrity = verify_scanner_tool("semgrep", tool)
    if not _integrity.ok:
        return ScannerResult(status=STATUS_UNAVAILABLE,
                             detail=f"integrity check failed: {_integrity.detail}",
                             duration_s=time.monotonic() - t0)
    # --- Phase 9 integrity gate (END) ----------------------------------
    scoped = targets is not None
    if scoped and not targets:
        return ScannerResult(status=STATUS_OK, detail="no scoped targets",
                             duration_s=time.monotonic() - t0, scoped=True)
    if scoped:
        # Targets are repo-relative; resolve them against root to
        # absolute paths before passing to semgrep.
        scan_targets = [str((Path(root) / t).resolve()) for t in targets]
    else:
        scan_targets = [str(root)]
    with tempfile.TemporaryDirectory(dir=tmpdir) as td:
        out = Path(td) / "semgrep.json"

        def attempt(idx: int) -> _Attempt:
            _set_writable_dirs([Path(td)])
            rc, _so, se = _run([tool, "--config", str(rules_dir), "--json",
                                "--output", str(out), "--metrics", "off",
                                "--disable-version-check", "--", *scan_targets],
                               deadline=deadline, tmpdir=tmpdir)
            err = _classify_returncode(rc, deadline)
            if err is not None:
                return _Attempt(error=err, stderr=se, returncode=rc)
            data, verr, size = _validate_report(out, "semgrep")
            if verr is None:
                # FAIL-CLOSED (Phase 10 §5/§7): Semgrep writes a
                # structurally valid report even when the run itself
                # failed — e.g. exit 7 with a missing/invalid --config
                # yields "results": [] and "errors" naming the missing
                # config, with nothing scanned. _classify_returncode
                # treats positive exit codes as the scanner's own
                # business, so without this check that run reads as a
                # clean ok run with 0 findings. A non-empty errors
                # array means the run did not complete: record it as
                # invalid_output (never ok), preserving the report's
                # own error messages in the detail. A genuine clean
                # run has an empty errors array and is unaffected.
                errors = data.get("errors") if isinstance(data, dict) else None
                if isinstance(errors, list) and errors:
                    messages = []
                    for entry in errors[:3]:
                        msg = (entry.get("message") if isinstance(entry, dict)
                               else str(entry))
                        if msg:
                            messages.append(redact_text(str(msg))[:200])
                    detail = ("semgrep reported errors: " +
                              ("; ".join(messages) if messages
                               else "see semgrep report errors array"))
                    return _Attempt(data=data, error=detail, stderr=se,
                                    report_bytes=size, returncode=rc)
            return _Attempt(data=data, error=verr, stderr=se,
                            report_bytes=size, returncode=rc)

        att, retries = _retry_loop(attempt, deadline=deadline)
        if att.error is not None:
            result = _result_from_error("semgrep", att, t0, retries)
            result.scoped = scoped
            return result
        data = att.data
    sev_map = {"ERROR": Severity.high, "WARNING": Severity.medium, "INFO": Severity.low}
    findings = []
    for res in data.get("results", []):
        rel = _rel(root, res.get("path", ""))
        if _is_vulnora_managed(rel):
            continue
        extra = res.get("extra", {})
        meta = extra.get("metadata", {})
        # PR #10 round 4: normalize the check_id BEFORE it is stored
        # anywhere — rule_id, evidence scanner_rule_id and the
        # canonical rule all derive from it, and contributing_rule_ids
        # are built from member rule_ids at merge time, so normalizing
        # here normalizes all three together.
        check_id = _normalize_semgrep_check_id(str(res.get("check_id", "")))
        # A service-role key bypasses RLS entirely: align with the
        # Vulnora-check for the same secret (critical), not the generic
        # ERROR->high mapping. Other ERROR rules stay high.
        sev = sev_map.get(extra.get("severity", "WARNING"), Severity.medium)
        if "service-role" in check_id:
            sev = Severity.critical
        # Phase 5 Stage 2 (PD-11): a service-role finding sees only a
        # key *name* in code, never a value — resolve the name via the
        # project's .env* files (unambiguous-only rule). Unresolved
        # (no name, or ambiguous/absent definition) -> token None.
        token = None
        key_name = None
        if "service-role" in check_id and identity_key is not None:
            excerpt_text = res.get("extra", {}).get("lines", "") or ""
            key_name = extract_env_var_name(excerpt_text)
            if key_name:
                token = resolve_env_credential(key_name, root, identity_key)
        findings.append(Finding.new(
            title=extra.get("message", check_id or "Semgrep finding")[:200],
            description=extra.get("message", "") or check_id,
            category=meta.get("category", "sast"),
            severity=sev,
            confidence=Confidence.single_source,
            cwe=meta.get("cwe"), owasp=meta.get("owasp"),
            asset=rel, source_scanner="semgrep",
            rule_id=check_id,
            evidence=[Evidence(file=rel, line=res.get("start", {}).get("line"),
                               excerpt=redact_text(res.get("extra", {}).get("lines", "")[:300]),
                               scanner_rule_id=check_id)],
            impact=meta.get("impact", ""),
            remediation=meta.get("remediation", "Review the flagged code and apply the safer pattern described in the rule."),
            provenance=Provenance.deterministic,
            credential_token=token, key_name=key_name,
            canonical_rule=canonical_rule_for("semgrep", check_id)))
    return ScannerResult(findings=findings, status=STATUS_OK,
                         duration_s=time.monotonic() - t0,
                         report_bytes=att.report_bytes, retries=retries,
                         scoped=scoped)


@_sandboxed_runner
def run_trivy(root: Path, tmpdir: Path | None = None,
              deadline: float | None = None,
              identity_key: bytes | None = None) -> ScannerResult:
    t0 = time.monotonic()
    gated = _sandbox_gate("trivy", t0)
    if gated is not None:
        return gated
    tool = resolve_tool("trivy")
    if not tool:
        return _unavailable("trivy", t0)
    # --- Phase 9 integrity gate (BEGIN) --------------------------------
    # Hash-verify the binary before executing it (see integrity.py).
    # A failed check makes this scanner unavailable; there is NO
    # fallback to another binary or PATH location.
    _integrity = verify_scanner_tool("trivy", tool)
    if not _integrity.ok:
        return ScannerResult(status=STATUS_UNAVAILABLE,
                             detail=f"integrity check failed: {_integrity.detail}",
                             duration_s=time.monotonic() - t0)
    # --- Phase 9 integrity gate (END) ----------------------------------
    # Phase 9 §4: sandboxed Trivy runs ONLY against the cached DB
    # (--skip-db-update always). With no network in the sandbox a DB
    # download is impossible, and a missing DB must fail closed
    # (unavailable, partial scan) rather than silently opening the
    # network. Provision on the host with:
    #   trivy fs --download-db-only <dir>
    if _sandboxed() and not trivy_db_present():
        return ScannerResult(
            status=STATUS_UNAVAILABLE,
            detail=("Trivy vulnerability DB is not cached on this host "
                    "(expected at " +
                    str(trivy_cache_dir() / "db" / "trivy.db") +
                    "). Sandboxed Trivy runs offline only; provision the "
                    "DB on the host with "
                    "`trivy fs --download-db-only <dir>` and re-scan."),
            duration_s=time.monotonic() - t0)
    with tempfile.TemporaryDirectory(dir=tmpdir) as td:
        out = Path(td) / "trivy.json"

        def attempt(idx: int) -> _Attempt:
            _set_writable_dirs([Path(td)])
            # First run cannot --skip-db-update (Trivy needs to download its
            # DB once); the retry without the skip flag is the existing
            # behaviour, now inside the bounded retry loop (B4/B7).
            # Phase 9: a sandboxed run ALWAYS skips the DB update — the
            # sandbox has no network, so a download attempt can only
            # fail (and must never be the reason to open the network).
            skip = ["--skip-db-update", "--skip-java-db-update"] \
                if idx == 0 or _sandboxed() else []
            rc, _so, se = _run([tool, "fs", "--format", "json", "--output", str(out),
                                "--scanners", "vuln,misconfig,secret",
                                *skip, "--", str(root)],
                               timeout=300 if idx else TIMEOUT,
                               deadline=deadline, tmpdir=tmpdir)
            err = _classify_returncode(rc, deadline)
            if err is not None:
                return _Attempt(error=err, stderr=se, returncode=rc)
            data, verr, size = _validate_report(out, "trivy")
            if verr is None and rc != 0:
                # Trivy normally exits 0 even with vulnerabilities; a
                # non-zero exit with a valid report means the run itself
                # failed partway — keep the parsed findings (below) but
                # do not call the run a success.
                return _Attempt(data=data, error=f"trivy exited {rc}",
                                stderr=se, report_bytes=size, returncode=rc)
            return _Attempt(data=data, error=verr, stderr=se,
                            report_bytes=size, returncode=rc)

        att, retries = _retry_loop(attempt, deadline=deadline)
        if att.error is not None:
            return _result_from_error(
                "trivy", att, t0, retries,
                parse_fn=lambda d: _parse_trivy(root, d, identity_key)
                if isinstance(d, dict) else [])
        data = att.data
    findings = _parse_trivy(root, data if isinstance(data, dict) else {},
                            identity_key)
    return ScannerResult(findings=findings, status=STATUS_OK,
                         duration_s=time.monotonic() - t0,
                         report_bytes=att.report_bytes, retries=retries)


def _parse_trivy(root: Path, data: dict,
                 identity_key: bytes | None = None) -> list[Finding]:
    findings = []
    for result in data.get("Results", []) or []:
        target = _rel(root, result.get("Target", ""))
        if _is_vulnora_managed(target):
            continue
        for v in result.get("Vulnerabilities", []) or []:
            sev = str(v.get("Severity", "medium")).lower()
            score, src, nvd, vector, version, by_authority = _cvss(v.get("CVSS") or {})
            cwe_ids = v.get("CweIDs") or []
            findings.append(Finding.new(
                title=f"{v.get('VulnerabilityID')}: {v.get('Title', v.get('PkgName', ''))}"[:200],
                description=f"{v.get('PkgName')} {v.get('InstalledVersion')} is affected by {v.get('VulnerabilityID')}. Fixed in {v.get('FixedVersion') or 'no fixed version published'}. "
                            f"CVSS (GHSA): {score}; CVSS (NVD): {nvd}. Severity follows the GHSA score; where NVD disagrees by a full band, that is recorded here, not hidden.",
                category="dependency", severity=Severity(sev) if sev in ("critical", "high", "medium", "low") else Severity.medium,
                confidence=Confidence.single_source, cve=v.get("VulnerabilityID"),
                cwe=cwe_ids[0] if cwe_ids else None,
                cwes=list(cwe_ids),
                owasp="A03:2025", asset=target, source_scanner="trivy",
                rule_id=str(v.get("VulnerabilityID", "")),
                package=v.get("PkgName"), installed_version=v.get("InstalledVersion"),
                fixed_version=v.get("FixedVersion") or None,
                cvss_score=score, cvss_source=src, nvd_score=nvd,
                cvss_vector=vector, cvss_version=version,
                cvss_by_authority=by_authority,
                cve_aliases=([str(v.get("VulnerabilityID"))] if v.get("VulnerabilityID") else []),
                evidence=[Evidence(file=target, excerpt=redact_text(f"{v.get('PkgName')} {v.get('InstalledVersion')} — {v.get('VulnerabilityID')}"), scanner_rule_id=str(v.get("VulnerabilityID", "")))],
                impact="A known-vulnerable dependency can be exploited if the vulnerable code path is reachable.",
                remediation=f"Upgrade {v.get('PkgName')} to {v.get('FixedVersion') or 'a patched version'} and re-scan.",
                provenance=Provenance.deterministic))
        # Secrets: Trivy already masks secret values with asterisks in
        # its output. The stored rule_id is Trivy's native RuleID
        # ("jwt-token" for the fixture secrets — Stage 5, Option A,
        # PLAN-PHASE5-AUDIT.md §4.5): the Stage 3 bridge that stored
        # "jwt" so the L1 dedupe merged Trivy secrets with their
        # Gitleaks counterparts is removed here, in the same change as
        # the L2 canonical merge, which reunites them via canonical_rule
        # ("secret-jwt") + credential token — so fixture totals go
        # 54 -> 51 directly and never 56.
        for s in result.get("Secrets", []) or []:
            native_rule_id = str(s.get("RuleID", "") or "")
            match = str(s.get("Match", "") or "")
            key_name = match.split("=", 1)[0].strip() if "=" in match else ""
            line_no = s.get("StartLine")
            # Phase 5 Stage 2 (PD-11): the `Match` field is masked and
            # must NOT be used as a value source. Re-read the matched
            # line from disk the same way Gitleaks does; the RHS after
            # the first `=` is the candidate value, HMAC'd and dropped.
            token = None
            if identity_key is not None and line_no:
                try:
                    lines = (Path(root) / target).read_text(
                        errors="ignore").splitlines()
                    if 1 <= line_no <= len(lines):
                        matched_line = lines[line_no - 1]
                        if "=" in matched_line:
                            token = credential_token(
                                matched_line.split("=", 1)[1], identity_key)
                except Exception:
                    token = None
            findings.append(Finding.new(
                title=f"Secret detected: {native_rule_id}" + (f" ({key_name})" if key_name else ""),
                description=f"Trivy secret rule {s.get('RuleID')} matched in {target}" + (f" line {line_no}" if line_no else "") + ". Secret value is masked by Trivy.",
                category="secret",
                severity=Severity.critical if "SERVICE_ROLE" in key_name.upper() else Severity.high,
                confidence=Confidence.single_source, cwe="CWE-798", owasp="A07:2025",
                asset=target, source_scanner="trivy", rule_id=native_rule_id,
                evidence=[Evidence(file=target, line=line_no,
                                   excerpt=redact_text(f"{key_name or 'secret'}=***REDACTED*** (rule {s.get('RuleID')})"),
                                   scanner_rule_id=str(s.get("RuleID", "")))],
                impact="A leaked credential can give an attacker access to the service it belongs to.",
                remediation="Rotate the secret immediately and move it to a secret manager / environment variable that is never committed.",
                provenance=Provenance.deterministic,
                credential_token=token, key_name=key_name or None,
                canonical_rule=canonical_rule_for("trivy", native_rule_id)))
        for m in result.get("Misconfigurations", []) or []:
            sev = str(m.get("Severity", "medium")).lower()
            findings.append(Finding.new(
                title=f"{m.get('ID')}: {m.get('Title', '')}"[:200],
                description=m.get("Description", ""),
                category="misconfiguration", severity=Severity(sev) if sev in ("critical", "high", "medium", "low") else Severity.medium,
                confidence=Confidence.single_source, owasp="A02:2025",
                asset=target, source_scanner="trivy", rule_id=str(m.get("ID", "")),
                evidence=[Evidence(file=target, excerpt=redact_text(m.get("Description", "")[:300]), scanner_rule_id=str(m.get("ID", "")))],
                impact="Misconfiguration can weaken the security posture of the deployed application.",
                remediation=m.get("Resolution", "Apply the recommended configuration."),
                provenance=Provenance.deterministic))
    return findings


@_sandboxed_runner
def run_osv(root: Path, tmpdir: Path | None = None,
            deadline: float | None = None) -> ScannerResult:
    t0 = time.monotonic()
    # Phase 9, L2: the sandbox gate runs FIRST, as in the other three
    # runners — with a broken sandbox and no lockfile OSV used to
    # report "not_applicable" (complete) instead of "unavailable".
    gated = _sandbox_gate("osv-scanner", t0)
    if gated is not None:
        return gated
    tool = resolve_tool("osv-scanner")
    if not tool:
        return _unavailable("osv-scanner", t0)
    # --- Phase 9 integrity gate (BEGIN) --------------------------------
    # Hash-verify the binary before executing it (see integrity.py).
    # A failed check makes this scanner unavailable; there is NO
    # fallback to another binary or PATH location.
    _integrity = verify_scanner_tool("osv-scanner", tool)
    if not _integrity.ok:
        return ScannerResult(status=STATUS_UNAVAILABLE,
                             detail=f"integrity check failed: {_integrity.detail}",
                             duration_s=time.monotonic() - t0)
    # --- Phase 9 integrity gate (END) ----------------------------------
    # OSV needs a lockfile; without one it reports nothing — record that honestly.
    has_lock = any((root / f).exists() for f in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock"))
    if not has_lock:
        return ScannerResult(status=STATUS_NOT_APPLICABLE,
                             detail="no lockfile found (osv-scanner needs a lockfile)",
                             duration_s=time.monotonic() - t0)
    # Phase 9 §4: sandboxed OSV runs ONLY against pre-provisioned offline
    # DBs (--offline-vulnerabilities, never --download-offline-databases).
    # The online API (api.osv.dev) would need network, which the sandbox
    # does not provide — and unrestricted network is never an acceptable
    # substitute for isolation. With no offline DBs cached, OSV is
    # unavailable and the scan is partial. On this VM the OSV DB host
    # (storage.googleapis.com) is blocked by the egress proxy (HTTP 403),
    # so the DBs cannot be provisioned here at all (verified 2026-12-01);
    # on a host where the DB host is reachable, provision with:
    #   osv-scanner scan source --offline-vulnerabilities \
    #       --download-offline-databases -r <any project>
    # or copy <ecosystem>/all.zip files from gs://osv-vulnerabilities
    # into $OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/.
    if _sandboxed() and not osv_offline_db_present():
        return ScannerResult(
            status=STATUS_UNAVAILABLE,
            detail=("OSV offline vulnerability DBs are not cached on this "
                    "host (looked under " +
                    str(osv_cache_root()) +
                    " for osv-scalibr/<ecosystem>/all.zip or "
                    "osv-scanner/<ecosystem>/all.zip). Sandboxed OSV runs "
                    "offline only; provision the DBs on the host and "
                    "re-scan."),
            duration_s=time.monotonic() - t0)
    with tempfile.TemporaryDirectory(dir=tmpdir) as td:
        out = Path(td) / "osv.json"

        def attempt(idx: int) -> _Attempt:
            _set_writable_dirs([Path(td)])
            # Sandboxed: offline mode only — no DB download, no API calls.
            offline = ["--offline-vulnerabilities"] if _sandboxed() else []
            rc, _so, se = _run([tool, "scan", "--format", "json", "--output", str(out),
                                "--recursive", *offline, "--", str(root)],
                               deadline=deadline, tmpdir=tmpdir)
            err = _classify_returncode(rc, deadline)
            if err is not None:
                return _Attempt(error=err, stderr=se, returncode=rc)
            data, verr, size = _validate_report(out, "osv")
            if verr is None and rc not in (0, 1):
                # A non-zero exit other than 1 means the run itself
                # failed (see the exit-code note below). The valid
                # report is kept as partial data; the retry loop decides
                # whether a transient network error is worth retrying.
                return _Attempt(data=data, error=f"osv-scanner exited {rc}",
                                stderr=se, report_bytes=size, returncode=rc)
            return _Attempt(data=data, error=verr, stderr=se,
                            report_bytes=size, returncode=rc)

        att, retries = _retry_loop(attempt, deadline=deadline)
        if att.error is not None:
            # Phase 9: the offline DB could not be loaded at all (e.g.
            # the cache layout differs from what the pre-check looked
            # for). That is an unavailable scanner, not a failed run —
            # and it must never be retried as a network problem.
            if _sandboxed() and "could not load db" in (att.stderr or "").lower():
                return ScannerResult(
                    status=STATUS_UNAVAILABLE,
                    detail=("OSV offline DB could not be loaded inside the "
                            "sandbox; provision the offline DBs on the host "
                            "and re-scan."),
                    duration_s=time.monotonic() - t0, retries=retries)
            return _result_from_error(
                "osv-scanner", att, t0, retries,
                parse_fn=lambda d: _parse_osv(root, d) if isinstance(d, dict) else [])
        data = att.data
    findings = _parse_osv(root, data if isinstance(data, dict) else {})
    # OSV exit-code semantics (verified 2026-11-30 on the real fixtures):
    #   0 = no vulnerabilities; 1 = vulnerabilities found (a NORMAL
    #   outcome — the vulnerable fixture exits 1 with a full valid
    #   report); anything else (e.g. 127 on a network failure, which
    #   writes a valid-looking empty report) = the run failed.
    # So exit 1 alone is NOT a failure. Only an error signal in stderr
    # alongside exit 1 means the results may be partial (B6, fixed
    # symmetrically: a failed run is never reported `ok`, findings or not).
    if att.returncode == 1 and _stderr_has_error_signal(att.stderr):
        return ScannerResult(findings=findings, status=STATUS_FAILED,
                             detail="osv-scanner reported errors during the run "
                                    "(partial results preserved)",
                             duration_s=time.monotonic() - t0,
                             report_bytes=att.report_bytes, retries=retries)
    return ScannerResult(findings=findings, status=STATUS_OK,
                         duration_s=time.monotonic() - t0,
                         report_bytes=att.report_bytes, retries=retries)


def _parse_osv(root: Path, data: dict) -> list[Finding]:
    sev_map = {"LOW": Severity.low, "MODERATE": Severity.medium,
               "HIGH": Severity.high, "CRITICAL": Severity.critical}
    findings = []
    for result in data.get("results", []) or []:
        src_path = str(result.get("source", {}).get("path", ""))
        # Phase 5 Stage 3 (§4.5): normalize to the repo-relative path,
        # the same `_rel` Trivy targets go through — NOT the basename.
        # The old basename split lost the directory, so an OSV finding
        # for `apps/web/package-lock.json` carried asset
        # `package-lock.json` and could never share a dependency
        # canonical key with Trivy's `apps/web/package-lock.json`.
        asset = _rel(root, src_path)
        for pkg in result.get("packages", []) or []:
            for vuln in pkg.get("vulnerabilities", []) or []:
                vid = vuln.get("id", "")
                # Prefer a CVE alias as the canonical rule id so Trivy (CVE) and
                # OSV (GHSA with CVE alias) dedupe into one finding.
                cves = [a for a in (vuln.get("aliases") or []) if a.startswith("CVE-")]
                rule_id = cves[0] if cves else vid
                sev = sev_map.get(str((vuln.get("database_specific") or {}).get("severity", "")).upper(),
                                  Severity.medium)
                summary = (vuln.get("summary") or vuln.get("details") or "")[:200]
                # Fixed version from the OSV affected ranges (first range
                # that applies to this package), and CWE/CVSS from the OSV
                # record, so the finding is auditable without re-querying.
                fixed = None
                for aff in vuln.get("affected", []) or []:
                    for rng in aff.get("ranges", []) or []:
                        for ev in rng.get("events", []) or []:
                            if "fixed" in ev:
                                fixed = ev["fixed"]
                                break
                        if fixed:
                            break
                    if fixed:
                        break
                cwe_ids = (vuln.get("database_specific") or {}).get("cwe_ids") or []
                # Phase 7: the OSV `severity[]` array carries a CVSS
                # vector string (and its type) — previously never read.
                # The vector + version are now preserved in
                # cvss_by_authority under "osv"; the numeric score
                # stays unset (OSV reports no numeric score here, and
                # none is invented from the vector). All CVE aliases
                # are kept in cve_aliases, not just the first.
                from .risk import cvss_detail_entry
                osv_vector = None
                osv_version = None
                osv_type = None
                for sev_entry in vuln.get("severity") or []:
                    if not isinstance(sev_entry, dict):
                        continue
                    vec = sev_entry.get("score")
                    if isinstance(vec, str) and vec.startswith("CVSS:"):
                        osv_vector = vec
                        osv_type = sev_entry.get("type")
                        break
                osv_detail = {}
                if osv_vector is not None or osv_type is not None:
                    entry = cvss_detail_entry(None, osv_vector, "osv")
                    if osv_type:
                        entry["cvss_type"] = str(osv_type)
                    osv_detail = {"osv": entry}
                    osv_version = entry.get("version")
                all_cves = [a for a in (vuln.get("aliases") or [])
                            if isinstance(a, str) and a.startswith("CVE-")]
                findings.append(Finding.new(
                    title=f"{rule_id}: {pkg.get('package', {}).get('name', '')} {pkg.get('package', {}).get('version', '')} — {summary}"[:200],
                    description=(summary or vid) + (f" Fixed in {fixed}." if fixed else " No fixed version in the OSV record."),
                    category="dependency", severity=sev,
                    confidence=Confidence.single_source, cve=cves[0] if cves else None,
                    cwe=cwe_ids[0] if cwe_ids else None,
                    cwes=list(cwe_ids),
                    cve_aliases=all_cves,
                    cvss_vector=osv_vector, cvss_version=osv_version,
                    cvss_by_authority=osv_detail,
                    owasp="A03:2025", asset=asset,
                    source_scanner="osv-scanner", rule_id=rule_id,
                    package=pkg.get("package", {}).get("name"),
                    installed_version=pkg.get("package", {}).get("version"),
                    fixed_version=fixed,
                    evidence=[Evidence(file=asset,
                                       excerpt=redact_text(f"{pkg.get('package', {}).get('name')} {pkg.get('package', {}).get('version')} — {rule_id}"),
                                       scanner_rule_id=rule_id)],
                    impact="A known-vulnerable dependency can be exploited if the vulnerable code path is reachable.",
                    remediation="Upgrade the package to a patched version and re-scan.",
                    provenance=Provenance.deterministic))
    return findings


def _identity_kwargs(identity_key: bytes | None) -> dict:
    """Pass the identity key to a runner only when one was loaded.

    Phase 5 Stage 2: runners accept an optional `identity_key` kwarg,
    but pre-Phase-5 test fakes (and any 4-arg runner) do not — passing
    the kwarg unconditionally would break them. The key is None only
    for callers that predate Phase 5; the CLI always loads one."""
    return {"identity_key": identity_key} if identity_key is not None else {}


SCANNER_SPECS = [
    # All runners resolve via module globals at call time (not bound at
    # import): tests monkeypatch run_* to inject fakes, and every spec
    # behaves the same way. Do NOT bind run_semgrep directly here — the
    # old code did, which silently ignored a patched run_semgrep.
    # `identity_key` (Phase 5 Stage 2, PD-11) is optional so existing
    # callers/fakes that pass only (root, rules_dir, tmpdir, deadline)
    # keep working; run_all_scanners passes it only when set.
    ScannerSpec("gitleaks", lambda root, rules_dir, tmpdir, deadline, identity_key=None: run_gitleaks(root, tmpdir, deadline, **_identity_kwargs(identity_key))),
    ScannerSpec("semgrep", lambda root, rules_dir, tmpdir, deadline, identity_key=None: run_semgrep(root, rules_dir, tmpdir, deadline, **_identity_kwargs(identity_key))),
    ScannerSpec("trivy", lambda root, rules_dir, tmpdir, deadline, identity_key=None: run_trivy(root, tmpdir, deadline, **_identity_kwargs(identity_key))),
    ScannerSpec("osv-scanner", lambda root, rules_dir, tmpdir, deadline, identity_key=None: run_osv(root, tmpdir, deadline)),
]

# Backwards-compatible name -> runner map (now complete: Semgrep included).
SCANNERS = {spec.name: spec.runner for spec in SCANNER_SPECS}


def _emit_progress(progress_cb: Callable[[dict], None] | None,
                   event: dict) -> None:
    """Deliver one progress event; a failing callback never breaks a scan."""
    if progress_cb is None:
        return
    try:
        progress_cb(event)
    except Exception:
        pass


def _scanner_event(name: str, r: "ScannerResult") -> dict:
    return {"kind": "scanner", "name": name, "status": r.status,
            "detail": r.detail, "duration_s": round(r.duration_s, 3),
            "findings": len(r.findings), "cached": r.cached,
            "cache_status": r.cache_status, "scoped": r.scoped}


def run_all_scanners(root: Path, rules_dir: Path, wanted: set[str] | None = None,
                     max_workers: int | None = None,
                     extra_tasks: dict[str, Callable[[], ScannerResult]] | None = None,
                     tmpdir: Path | None = None,
                     total_timeout: float | None = DEFAULT_SCAN_TIMEOUT,
                     cache=None, cache_keys: dict | None = None,
                     semgrep_targets: list[str] | None = None,
                     identity_key: bytes | None = None,
                     progress_cb: Callable[[dict], None] | None = None,
                     sandbox: Sandbox | str | None = "auto",
                     ) -> dict[str, ScannerResult]:
    """Run the wanted scanners concurrently; return {name: ScannerResult} in canonical order.

    - `wanted`: scanner names to run; None means all four. Unknown names ignored.
    - `max_workers`: concurrency cap (see resolve_max_workers); None = default/env.
    - `extra_tasks`: additional zero-arg tasks run in the same pool, e.g.
      {"vulnora-check": lambda: ScannerResult(findings=run_checks(root, disc))}.
      They must return ScannerResult; a crashing task is recorded `failed`.
    - `tmpdir`: pre-flight-chosen temp directory for scanner reports.
    - `total_timeout`: cumulative scan budget in seconds (default 600);
      None disables it. When the deadline expires, the still-running
      scanner PROCESS GROUPS are terminated (a Future timing out does
      not stop a thread or subprocess — that is why
      terminate_tracked_processes() exists) and the affected scanners
      are marked `timeout`; results already completed are preserved.
    - `cache` / `cache_keys` (Phase 3): a Cache object and the
      pre-computed {scanner: CacheKey} map (None value = do not cache
      that scanner). Each task is looked up first; a hit returns the
      cached ScannerResult (marked cached=True, cache_status="hit")
      WITHOUT running the scanner. A miss/invalidated result runs the
      task and stores it only when the result status is `ok` — failed,
      timeout, unavailable and invalid_output results are never cached.
      When cache is None, scanners always run (cache_status "miss").
      The wrapper runs inside the pool, so cache lookups and stores
      happen concurrently like the scanners themselves; cache writes are
      atomic and flock-guarded in the Cache class.
    - `semgrep_targets` (Phase 4, D6): when not None, Semgrep runs
      scoped over exactly those repo-relative files and is NOT passed
      through the cache wrapper — scoped results are never cached and
      never reuse the full-scan cache key. Every other scanner still
      runs full (or from cache) as before.
    - ThreadPoolExecutor, not processes: scanner work happens in subprocesses,
      so threads only wait on them — no fork-safety issue (see _limit_prefix).
      Each runner already uses its own TemporaryDirectory, so there is no
      shared temp-dir contention between concurrent scanners.
    - Per-scanner exception capture: a crashing runner records
      `failed` in its result and yields no findings, and NEVER cancels
      the other scanners. A failed scanner is therefore visible in the
      assessment status, never silently reported as a zero-finding clean run.
    - Results are re-assembled in CANONICAL_ORDER before return, so the
      caller can feed them to dedupe() deterministically regardless of
      completion order (dedupe() is a union merge since Stage 4, so
      input order no longer changes merged values — but canonical order
      keeps the survivor object deterministic too).
    - `sandbox` (Phase 9 §4): "auto" (default) runs every scanner
      inside a bubblewrap sandbox for `root` (probe cached per
      process); a Sandbox instance is used as-is; None disables
      sandboxing (legacy callers/tests only — the CLI always passes
      "auto"). When the sandbox is unavailable and unsafe mode is off,
      each binary scanner returns `unavailable` (fail closed, partial
      scan, never clean); the pure-Python extra tasks still run.
    - `progress_cb` (Phase 8, Milestone 3): an optional callback invoked
      with one dict per progress event, as it happens — first a
      `{"kind": "plan", "scanners": [...]}` event naming exactly the
      tasks this run will execute (the four scanners plus any extra
      task such as `vulnora-check`, which only exists for Next.js /
      Supabase projects), then one `{"kind": "scanner", ...}` event per
      scanner as its result lands (status / findings / duration /
      cached / scoped / detail). A callback that raises never breaks
      the scan: the exception is swallowed. The callback is the only
      live per-scanner signal — the CLI's per-scanner summary lines
      are printed after every scanner has finished, so they cannot
      drive a progress UI.
    """
    run_sandbox = _resolve_run_sandbox(sandbox, root)

    def _cached_task(name: str, fn: Callable[[], ScannerResult]
                     ) -> Callable[[], ScannerResult]:
        """Wrap one scanner task with its cache lookup/store (Phase 3)."""
        key = (cache_keys or {}).get(name) if cache is not None else None

        def wrapped() -> ScannerResult:
            if cache is None or key is None:
                return fn()
            t0 = time.monotonic()
            try:
                lookup = cache.lookup(key)
            except Exception:
                # A cache failure must never prevent a normal scan.
                return fn()
            if lookup.status == "hit" and lookup.result is not None:
                result = lookup.result
                result.duration_s = time.monotonic() - t0
                return result
            result = fn()
            result.cache_status = lookup.status
            result.cache_key = key.key
            if result.status == STATUS_OK:
                try:
                    cache.store(key, result)
                except Exception:
                    pass
            return result

        return wrapped

    tasks: dict[str, Callable[[], ScannerResult]] = {}
    deadline = (time.monotonic() + total_timeout) if total_timeout is not None else None
    for spec in SCANNER_SPECS:
        if wanted is None or spec.name in wanted:
            if spec.name == "semgrep" and semgrep_targets is not None:
                # Scoped Semgrep (D6): run directly, NEVER through the
                # cache wrapper — scoped results must not reuse the
                # full-scan cache key and are not cached in Phase 4.
                # run_semgrep is resolved via the module global at call
                # time so tests can monkeypatch it (as with the specs).
                tasks[spec.name] = (
                    lambda spec=spec: run_semgrep(
                        root, rules_dir, tmpdir, deadline,
                        targets=semgrep_targets, **_identity_kwargs(identity_key)))
            else:
                tasks[spec.name] = _cached_task(
                    spec.name, (lambda spec=spec: spec.runner(root, rules_dir, tmpdir, deadline, identity_key=identity_key) if identity_key is not None else spec.runner(root, rules_dir, tmpdir, deadline)))
    for name, fn in (extra_tasks or {}).items():
        tasks[name] = _cached_task(name, fn)

    # Phase 8 Milestone 3: announce the exact task list before any
    # scanner runs, so a progress consumer knows which scanners to
    # expect (vulnora-check only exists for Next.js/Supabase projects).
    _emit_progress(progress_cb, {"kind": "plan", "scanners": sorted(tasks)})

    workers = resolve_max_workers(max_workers)
    if not tasks:
        return {}
    # Phase 9 §4: the ambient sandbox is live while the pool runs.
    # Each real runner picks it up via @_sandboxed_runner; a
    # monkeypatched fake runner has no decorator, so its _run calls
    # stay unsandboxed (its commands may reference files outside
    # any sandbox bind). Restored in `finally` so a later direct
    # runner call never inherits a stale sandbox for another root.
    _prev_ambient = _set_ambient_sandbox(run_sandbox)
    try:
        results: dict[str, ScannerResult] = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(fn): name for name, fn in tasks.items()}
            pending = set(futures)
            while pending:
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                else:
                    remaining = None
                done, pending = concurrent.futures.wait(
                    pending, timeout=remaining,
                    return_when=concurrent.futures.FIRST_COMPLETED)
                for fut in done:
                    name = futures[fut]
                    try:
                        results[name] = fut.result()
                    except Exception as e:  # one scanner's crash must not kill the rest
                        results[name] = ScannerResult(
                            status=STATUS_FAILED,
                            detail=f"runner crashed: {redact_text(str(e))[:200]}")
                    _emit_progress(progress_cb,
                                   _scanner_event(name, results[name]))
            if pending:
                # Cumulative deadline expired with scanners still running.
                # Terminate the actual scanner process groups, then collect
                # what the threads return now that their children are dead.
                # A future that was still pending at the deadline is forced
                # to timeout even if it later returns ok: a late result
                # must never be trusted as successful coverage (a hung
                # pure-Python task has no subprocess to kill, so its late
                # ok would otherwise be accepted verbatim).
                terminate_tracked_processes()
                for fut in pending:
                    name = futures[fut]
                    try:
                        late = fut.result(timeout=15)
                        results[name] = _dc_replace(
                            late, status=STATUS_TIMEOUT, findings=[],
                            detail=f"cumulative scan timeout ({total_timeout:g}s) exceeded; "
                                   "scanner returned after the deadline and its result "
                                   "was not trusted")
                    except Exception:
                        results[name] = ScannerResult(
                            status=STATUS_TIMEOUT,
                            detail=f"cumulative scan timeout ({total_timeout:g}s) exceeded; "
                                   "scanner process terminated")
                    _emit_progress(progress_cb,
                                   _scanner_event(name, results[name]))
    finally:
        _set_ambient_sandbox(_prev_ambient)
    ordered: dict[str, ScannerResult] = {}
    for name in CANONICAL_ORDER:
        if name in results:
            ordered[name] = results[name]
    # Any non-canonical task name (should not happen) still surfaces.
    for name, result in results.items():
        if name not in ordered:
            ordered[name] = result
    return ordered
