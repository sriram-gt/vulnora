"""Phase 4 change detection — `.vulnora/state.json` (audit §5.3, §8).

Repository-mode only: per-file content hashes, so a future website mode
(which has no file tree) needs its own baseline and must never import
this module. No mtimes: mtimes may be preserved by copy/restore tools,
so they are never the basis for "unchanged".

state.json is written under the same stable `.vulnora/history.lock`
during the scan's history-update step — save_state itself does NOT
lock; the caller must hold the history lock (see history.py).
"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .cache import hash_file
from .discovery import _iter_files
from .store import vulnora_dir

STATE_FORMAT_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def snapshot(root: Path) -> dict[str, str]:
    """Per-file SHA-256 map {rel_path: hash} of the scanned tree.

    Uses discovery._iter_files (SKIP_DIRS honoured, symlinks skipped)
    and cache.hash_file. On any unreadable file / I/O error mid-walk,
    raises OSError — the caller treats that as a full-scan fallback
    (uncertainty is never read as "no changes"). No mtimes are used.
    """
    root = Path(root)
    out: dict[str, str] = {}
    for p in sorted(_iter_files(root), key=lambda x: str(x.relative_to(root))):
        rel = str(p.relative_to(root))
        try:
            # Readability probe: hash_file swallows OSError (hash of ''),
            # which would silently map an unreadable file to a fixed
            # hash. Probe first so a real I/O error surfaces as OSError.
            with open(p, "rb") as fh:
                fh.read(1)
        except OSError as e:
            raise OSError(f"cannot read {rel}: {e}") from e
        out[rel] = hash_file(p)
    return out


def diff(previous: dict, current: dict) -> dict:
    """{added, modified, deleted, renamed} between two snapshots.

    Rename detection: a deleted path and an added path with identical
    content hash are reported as a rename [[old, new]]. Guard: if two
    added files share one deleted file's hash (duplicated content),
    both stay added and the old path stays deleted — ambiguity is not
    guessed. A rename with changed content is NOT a rename (added +
    deleted): the change_summary has no separate renamed_with_changes
    field in §14a, so it is reported as added+deleted.
    """
    prev_keys = set(previous)
    cur_keys = set(current)
    added = sorted(cur_keys - prev_keys)
    deleted = sorted(prev_keys - cur_keys)
    modified = sorted(k for k in prev_keys & cur_keys if previous[k] != current[k])
    renamed: list[list[str]] = []
    # Group added/deleted by content hash; a rename needs exactly one
    # added and exactly one deleted file sharing a hash.
    added_by_hash: dict[str, list[str]] = {}
    for path in added:
        added_by_hash.setdefault(current[path], []).append(path)
    deleted_by_hash: dict[str, list[str]] = {}
    for path in deleted:
        deleted_by_hash.setdefault(previous[path], []).append(path)
    remaining_added = set(added)
    remaining_deleted = set(deleted)
    for h, add_paths in added_by_hash.items():
        del_paths = deleted_by_hash.get(h, [])
        if len(add_paths) == 1 and len(del_paths) == 1:
            renamed.append([del_paths[0], add_paths[0]])
            remaining_added.discard(add_paths[0])
            remaining_deleted.discard(del_paths[0])
    return {
        "added": sorted(remaining_added),
        "modified": modified,
        "deleted": sorted(remaining_deleted),
        "renamed": sorted(renamed),
    }


def _state_checksum(state: dict) -> str:
    """Checksum over the state content (everything except "checksum"
    itself), canonical JSON like history.compute_checksum."""
    content = {k: v for k, v in state.items() if k != "checksum"}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def state_path(root: Path) -> Path:
    return Path(root) / ".vulnora" / "state.json"


def load_state(root: Path) -> tuple[dict | None, str]:
    """(state, status) with status in {"ok","missing","corrupt"}.

    "ok" only if the JSON parses, format_version == 1, and the stored
    checksum matches the content. A corrupt file never raises here —
    the caller falls back to a full scan. Does NOT lock; callers that
    need consistency with history hold the history lock.
    """
    path = state_path(root)
    if not path.is_file():
        return None, "missing"
    try:
        data = json.loads(path.read_text())
    except Exception:
        return None, "corrupt"
    if not isinstance(data, dict):
        return None, "corrupt"
    if data.get("format_version") != STATE_FORMAT_VERSION:
        return None, "corrupt"
    if not isinstance(data.get("files"), dict):
        return None, "corrupt"
    if data.get("checksum") != _state_checksum(data):
        return None, "corrupt"
    return data, "ok"


def save_state(root: Path, state: dict) -> None:
    """Atomically write state.json (temp file + os.replace).

    Caller MUST hold the history lock (state is written under the same
    lock during the scan's history-update step); save_state itself does
    NOT lock — state.json is never locked separately and never locked
    by flock on itself.
    """
    # Phase 9 H3: validate .vulnora before writing.
    vulnora_dir(root)
    state["checksum"] = _state_checksum(state)
    path = state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".state-{os.getpid()}-{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True))
    os.replace(tmp, path)


def build_state(root: Path, project_id: str, assessment_id: str,
                cache_keys: dict, discovery) -> dict:
    """Build the state.json content for a completed scan.

    lockfiles_hash / rules_hash / versions / trivy_db are taken from
    the CacheKey components in cache_keys (keys "gitleaks" /
    "semgrep" / "trivy" / "osv-scanner" / "vulnora-check"); a None
    CacheKey (Trivy when its DB metadata is unavailable) yields None
    for trivy_db. discovery_fingerprint is the SHA-256 of the
    canonical JSON of discovery.to_dict() minus "root".
    """
    root = Path(root)

    def components(name: str) -> dict:
        key = (cache_keys or {}).get(name)
        if key is None:
            return {}
        return getattr(key, "components", {}) or {}

    trivy_comp = components("trivy")
    osv_comp = components("osv-scanner")
    semgrep_comp = components("semgrep")
    lockfiles_hash = trivy_comp.get("lockfiles") or osv_comp.get("lockfiles") or ""
    rules_hash = semgrep_comp.get("rules") or ""
    versions: dict[str, str] = {}
    for name in ("gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check"):
        comp = components(name)
        if comp:
            versions[name] = comp.get("version") or "unknown"
    trivy_db: dict | None = None
    db_raw = trivy_comp.get("db")
    if db_raw:
        version, _, updated_at = str(db_raw).partition("@")
        trivy_db = {"version": version, "updated_at": updated_at}
    disc_dict = {k: v for k, v in discovery.to_dict().items() if k != "root"}
    discovery_fingerprint = hashlib.sha256(
        json.dumps(disc_dict, sort_keys=True, default=str).encode()).hexdigest()
    state = {
        "format_version": STATE_FORMAT_VERSION,
        "project_id": project_id,
        "assessment_type": "repository",
        "assessment_id": assessment_id,
        "created_at": _now(),
        "checksum": "",
        "files": snapshot(root),
        "lockfiles_hash": lockfiles_hash,
        "rules_hash": rules_hash,
        "versions": versions,
        "trivy_db": trivy_db,
        "discovery_fingerprint": discovery_fingerprint,
    }
    state["checksum"] = _state_checksum(state)
    return state
