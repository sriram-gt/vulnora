"""Scanner binary + dependency integrity (Phase 9, Security Hardening).

Every scanner binary is verified BEFORE it is executed. The check is
hash-first, version-second, and fail-closed:

1. The manifest (``tools/checksums.json``) pins, per scanner, the
   expected version and the SHA-256 of the exact artifact that may be
   executed. Checksums come from vendor-published release checksum
   files — see ``docs/DEPENDENCY-INTEGRITY.md`` for provenance.
2. ``verify_binary`` hashes the file on disk and compares it to the
   manifest. Any mismatch, any missing manifest entry, any manifest
   entry not marked ``verified``, or a missing/unreadable manifest
   means the binary is NOT trusted.
3. Only after the hash matches is the binary executed at all — and
   only for a ``--version``/``version`` probe whose output must contain
   the pinned version string. A binary of the wrong version has a
   different hash, so it fails at step 2; the version probe is a
   second, independent assertion.

Fail-closed behaviour: a failed check returns ``ok=False`` and the
caller (``scanners.py``) records the scanner as ``unavailable`` with
the reason in the detail string. There is NO fallback to another
binary, another path, or PATH lookup — a failed verification never
silently runs an unverified binary, and there is no bypass flag or
environment variable that disables the check.

``ok`` means exactly one thing: "this file was verified safe to
execute". A resolved path that does not exist reports ``not_found``
with ``ok=False`` — a file that is not there was not verified, and a
future caller that treated ``ok`` as "verified" must never execute a
file that appears at the path after the check (TOCTOU). The runners
in ``scanners.py`` check for a missing binary before calling here,
so a ``not_found`` result still surfaces as ``unavailable``; the
gate simply no longer claims a missing file is safe.

Semgrep is NOT a binary in ``tools/`` — it is a pip package installed
into the venv. It is covered differently (see
``docs/DEPENDENCY-INTEGRITY.md``): ``verify_semgrep`` checks the
installed distribution version against the pinned version in the
manifest, and the install itself is hash-checked via
``requirements-semgrep-hashed.txt`` (``pip install --require-hashes``).
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

MANIFEST_FILENAME = "checksums.json"

# Version-probe arguments per binary scanner. These run ONLY after the
# hash has matched, so the binary being executed is already trusted.
# The expected version string must appear in the probe's stdout/stderr.
_VERSION_PROBE: dict[str, list[str]] = {
    "gitleaks": ["version"],
    "trivy": ["--version"],
    "osv-scanner": ["--version"],
}

# Statuses returned in IntegrityResult.status.
STATUS_OK = "ok"
STATUS_NOT_FOUND = "not_found"          # no file at the path; ok=False, fail closed
STATUS_MISSING = "missing"              # manifest has no entry for this scanner
STATUS_UNVERIFIED = "unverified"        # entry exists but is not marked verified
STATUS_MISMATCH = "mismatch"            # on-disk hash != manifest hash
STATUS_VERSION_MISMATCH = "version_mismatch"
STATUS_MANIFEST_MISSING = "manifest_missing"


@dataclass(frozen=True)
class IntegrityResult:
    """Outcome of one integrity check.

    ``ok`` means "verified safe to proceed to exec" — and nothing
    else. A missing file (status ``not_found``) is ``ok=False``: it
    was not verified, so no caller may treat ``ok`` as permission to
    execute whatever later appears at that path. Every non-``ok``
    status means the scanner must be reported unavailable with
    ``detail`` as the reason.

    ``version`` is the version confirmed by the check, when the check
    established one: the pinned version (confirmed by the post-hash
    probe) for a binary, the installed distribution version for
    semgrep. Callers that need a version string for a cache key can
    use it without executing the binary a second time; it is None
    when the check did not establish a version.
    """
    ok: bool
    status: str
    detail: str
    version: str | None = None


def repo_root() -> Path:
    """Repo root: ``cli/vulnora_cli/`` lives two levels below it."""
    return Path(__file__).resolve().parents[2]


def default_manifest_path() -> Path:
    return repo_root() / "tools" / MANIFEST_FILENAME


def sha256_file(path: str | Path) -> str:
    """SHA-256 of a file, streamed (binaries here are up to ~180 MB)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(manifest_path: str | Path | None = None) -> dict | None:
    """Load the checksum manifest, or None when it is missing/unreadable.

    A missing or corrupt manifest is itself a fail-closed condition —
    callers treat None as "nothing can be verified".
    """
    path = Path(manifest_path) if manifest_path is not None else default_manifest_path()
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("binaries"), dict):
        return None
    return data


def _entry(manifest: dict | None, name: str) -> dict | None:
    if manifest is None:
        return None
    entry = manifest.get("binaries", {}).get(name)
    return entry if isinstance(entry, dict) else None


def verify_binary(name: str, path: str | Path,
                  manifest: dict | None = None,
                  manifest_path: str | Path | None = None) -> IntegrityResult:
    """Verify one scanner binary file against the manifest.

    ``manifest`` (already-loaded dict) takes precedence over
    ``manifest_path``; when both are None the default manifest is
    loaded. The check order is: manifest present -> entry present ->
    entry verified -> file exists -> hash matches -> version matches.
    """
    if manifest is None:
        manifest = load_manifest(manifest_path)
    if manifest is None:
        return IntegrityResult(False, STATUS_MANIFEST_MISSING,
                               "integrity manifest (tools/checksums.json) "
                               "is missing or unreadable; no scanner binary "
                               "can be verified")
    entry = _entry(manifest, name)
    if entry is None:
        return IntegrityResult(False, STATUS_MISSING,
                               f"no checksum entry for {name} in "
                               "tools/checksums.json; binary is unverified")
    if entry.get("status") != "verified":
        return IntegrityResult(False, STATUS_UNVERIFIED,
                               f"{name} is marked "
                               f"'{entry.get('status', 'unverified')}' in "
                               "tools/checksums.json; binary is unverified")
    p = Path(path)
    if not p.is_file():
        # L5: a missing file is NOT verified — ok=False. There is
        # nothing to execute right now, but ok must mean "verified
        # safe to execute", and a file that appears at this path
        # later was never checked.
        return IntegrityResult(False, STATUS_NOT_FOUND,
                               f"{name} binary not present at {path}")
    expected = str(entry.get("binary_sha256") or "")
    if not expected:
        return IntegrityResult(False, STATUS_UNVERIFIED,
                               f"no binary_sha256 recorded for {name} in "
                               "tools/checksums.json; binary is unverified")
    try:
        actual = sha256_file(p)
    except OSError as e:
        return IntegrityResult(False, STATUS_MISMATCH,
                               f"could not read {name} binary at {path}: {e}")
    if actual != expected.lower():
        return IntegrityResult(
            False, STATUS_MISMATCH,
            f"{name} checksum mismatch: expected {expected}, got {actual}; "
            "the binary at this path is not the pinned release — "
            "it will not be executed")
    # Hash matched: the binary is the pinned release, so it is safe to
    # run it for the version probe (second assertion).
    expected_version = str(entry.get("version") or "")
    probe = _VERSION_PROBE.get(name)
    if probe and expected_version:
        try:
            proc = subprocess.run(
                [str(p), *probe], capture_output=True, text=True, timeout=15,
                env={"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "")})
        except (OSError, subprocess.TimeoutExpired) as e:
            return IntegrityResult(False, STATUS_VERSION_MISMATCH,
                                   f"{name} passed its checksum but its "
                                   f"version probe failed ({e}); not trusted")
        output = (proc.stdout or "") + (proc.stderr or "")
        if expected_version not in output:
            return IntegrityResult(
                False, STATUS_VERSION_MISMATCH,
                f"{name} checksum matches but its version probe did not "
                f"report the pinned version {expected_version}; not trusted")
    return IntegrityResult(True, STATUS_OK,
                           f"{name} {expected_version or ''} verified "
                           f"(sha256 {actual[:16]}…)",
                           version=expected_version or None)


def verify_semgrep(manifest: dict | None = None,
                   manifest_path: str | Path | None = None) -> IntegrityResult:
    """Verify the pip-installed Semgrep distribution.

    Semgrep is a Python package, not a ``tools/`` binary: its trust
    comes from the hash-checked install
    (``requirements-semgrep-hashed.txt``) at install time, and from
    this runtime check that the installed distribution version is
    exactly the pinned one. The entry-point script itself is not
    hashed — its bytes (shebang, venv path) legitimately differ per
    install, so a file hash would be brittle and prove nothing about
    the package contents.
    """
    if manifest is None:
        manifest = load_manifest(manifest_path)
    if manifest is None:
        return IntegrityResult(False, STATUS_MANIFEST_MISSING,
                               "integrity manifest (tools/checksums.json) "
                               "is missing or unreadable; semgrep cannot "
                               "be verified")
    entry = _entry(manifest, "semgrep")
    if entry is None:
        return IntegrityResult(False, STATUS_MISSING,
                               "no checksum entry for semgrep in "
                               "tools/checksums.json; semgrep is unverified")
    if entry.get("status") != "verified":
        return IntegrityResult(False, STATUS_UNVERIFIED,
                               "semgrep is marked "
                               f"'{entry.get('status', 'unverified')}' in "
                               "tools/checksums.json; semgrep is unverified")
    expected = str(entry.get("version") or "")
    try:
        installed = importlib.metadata.version("semgrep")
    except importlib.metadata.PackageNotFoundError:
        return IntegrityResult(False, STATUS_MISSING,
                               "semgrep package is not installed in this "
                               "environment")
    if expected and installed != expected:
        return IntegrityResult(
            False, STATUS_VERSION_MISMATCH,
            f"installed semgrep {installed} is not the pinned version "
            f"{expected}; refusing to run it")
    return IntegrityResult(True, STATUS_OK,
                           f"semgrep {installed} verified (pinned "
                           "distribution version; installed via the "
                           "hash-checked requirements file)",
                           version=installed)


def verify_scanner_tool(name: str, tool_path: str | None,
                        manifest: dict | None = None,
                        manifest_path: str | Path | None = None) -> IntegrityResult:
    """Dispatcher used by ``scanners.py`` before a scanner is executed.

    ``tool_path`` is the resolved executable path (or None when the
    scanner was not found — the caller handles that case before
    calling here). Semgrep goes through the distribution check;
    every other scanner goes through the binary hash check.
    """
    if name == "semgrep":
        return verify_semgrep(manifest=manifest, manifest_path=manifest_path)
    if tool_path is None:
        # L5: no path, no verification — ok=False (see module
        # docstring). Callers check for a missing binary first and
        # report it unavailable; this branch is the fail-closed
        # answer for any caller that reaches it.
        return IntegrityResult(False, STATUS_NOT_FOUND,
                               f"{name} binary not present")
    return verify_binary(name, tool_path, manifest=manifest,
                         manifest_path=manifest_path)


def verify_all(manifest: dict | None = None,
               manifest_path: str | Path | None = None) -> dict[str, IntegrityResult]:
    """Verify every scanner in the manifest at its default location.

    Diagnostic helper (used by tests and by the documented manual
    check). Default locations mirror ``scanners.resolve_tool``'s
    trusted locations: ``tools/`` in the repo, then the venv ``bin/``
    directory. A scanner that is not installed at its default location
    reports ``not_found`` — it simply is not present here.
    """
    if manifest is None:
        manifest = load_manifest(manifest_path)
    results: dict[str, IntegrityResult] = {}
    tools_dir = repo_root() / "tools"
    venv_bin = Path(sys.executable).parent
    for name in (manifest or {}).get("binaries", {}):
        if name == "semgrep":
            results[name] = verify_semgrep(manifest=manifest)
            continue
        candidates = [tools_dir / name, venv_bin / name]
        path = next((c for c in candidates if c.is_file()), candidates[0])
        results[name] = verify_binary(name, path, manifest=manifest)
    return results
