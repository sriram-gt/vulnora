"""Phase 5 (PD-11, §4.10): project-local secret identity.

A credential's identity is a 16-hex HMAC-SHA256 token keyed by a
project-local identity key — never the credential value itself. The
identity key lives at <project>/.vulnora/identity.key (64 lowercase hex
+ newline, mode 0600, git-ignored via the `.vulnora/` line) and is
never read into any finding, assessment, report, or server payload,
never logged, and never printed.

Raw credential values exist only as function arguments in the narrowest
local scope and the reference is dropped immediately after the HMAC.
No secure erasure is claimed or attempted: CPython strings are
immutable and may be interned or copied by the interpreter, so they
cannot be reliably zeroed. The mitigation is minimising lifetime and
scope — compute the HMAC and drop the value immediately — not erasure.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import stat
from pathlib import Path

from .discovery import _iter_files
from .store import VulnoraDirError, vulnora_dir

IDENTITY_KEY_FILENAME = "identity.key"
_KEY_RE = re.compile(r"^[0-9a-f]{64}$")
_ENV_LINE_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_ENV_VAR_RE = re.compile(r"(?:process\.env|import\.meta\.env)\.([A-Za-z_][A-Za-z0-9_]*)")
_SERVICE_ROLE_TOKEN_RE = re.compile(r"[A-Z][A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*")


def _generate_key_bytes() -> bytes:
    return secrets.token_bytes(32)


def _write_key_atomically(path: Path, key: bytes) -> None:
    """Write key hex + newline via temp file + os.replace, mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".identity-{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key.hex().encode() + b"\n")
    finally:
        os.close(fd)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def load_or_create_identity_key(root: Path) -> tuple[bytes, list[str]]:
    """Load (or create) the project's identity key.

    Returns (key_bytes, warnings). Warnings are human-readable strings
    for the caller to print; they never contain key material.
    Lifecycle: missing -> create 0600 via O_EXCL (race-safe: a
    FileExistsError falls back to reading the existing file); corrupt
    (wrong length / non-hex) -> atomically regenerate + warning, no
    backup of the old key (a backup would be a second copy of key
    material); unreadable/unwritable -> ephemeral in-memory key for
    this scan only + warning. Never fails: every failure mode returns
    a usable key and a warning.
    """
    root = Path(root)
    path = root / ".vulnora" / IDENTITY_KEY_FILENAME
    warnings: list[str] = []
    # Phase 9 H3: never create (or read) the identity key through a
    # symlinked .vulnora. This function's contract is "never fails",
    # so a redirected .vulnora degrades to an ephemeral in-memory key
    # (no write outside the project) with a warning — the scan's
    # up-front check in cmd_scan rejects such a project outright, so
    # this is defence-in-depth for direct callers.
    try:
        vulnora_dir(root)
    except VulnoraDirError:
        warnings.append(
            "WARNING: .vulnora is a symlink or resolves outside the "
            "project; using an ephemeral in-memory identity key for "
            "this scan only and NOT writing an identity key file. "
            "Credential correlation will not match previous scans.")
        return _generate_key_bytes(), warnings
    if path.is_file():
        try:
            raw = path.read_text(errors="strict")
        except (OSError, UnicodeDecodeError):
            warnings.append(
                "WARNING: identity key file could not be read; using an "
                "ephemeral in-memory identity key for this scan only. "
                "Credential correlation will not match previous scans.")
            return _generate_key_bytes(), warnings
        candidate = raw.strip()
        # Exactly 64 lowercase hex chars (plus the trailing newline).
        if _KEY_RE.fullmatch(candidate) and raw in (candidate + "\n", candidate):
            try:
                mode = stat.S_IMODE(path.stat().st_mode)
                if mode != 0o600:
                    try:
                        os.chmod(path, 0o600)
                    except OSError:
                        pass
                    warnings.append(
                        "WARNING: identity key file permissions were not "
                        "0600; corrected to 0600.")
            except OSError:
                pass
            return bytes.fromhex(candidate), warnings
        # Corrupt: regenerate atomically; the old key is unrecoverable
        # by design and no backup is kept.
        try:
            key = _generate_key_bytes()
            _write_key_atomically(path, key)
        except OSError:
            warnings.append(
                "WARNING: identity key file was corrupt and could not be "
                "regenerated; using an ephemeral in-memory identity key "
                "for this scan only.")
            return _generate_key_bytes(), warnings
        warnings.append(
            "WARNING: identity key file was corrupt (wrong length or "
            "non-hex characters); a new identity key was generated. "
            "Previously merged credential findings may split on this scan.")
        return key, warnings
    # Missing: create atomically with O_EXCL so two concurrent first
    # scans cannot both write.
    key = _generate_key_bytes()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key.hex().encode() + b"\n")
        finally:
            os.close(fd)
    except FileExistsError:
        # Lost the race: read the file the other writer created.
        return load_or_create_identity_key(root)
    except OSError:
        warnings.append(
            "WARNING: identity key file could not be created; using an "
            "ephemeral in-memory identity key for this scan only. "
            "Credential correlation will not match previous scans.")
        return _generate_key_bytes(), warnings
    warnings.append(
        "WARNING: identity key created for this project "
        "(.vulnora/identity.key). It identifies credentials in this "
        "project tree only; keep it with the project and never commit it.")
    return key, warnings


def normalize_secret_value(raw: str | None) -> str | None:
    """Normalize one credential value: strip surrounding whitespace
    (including CR/LF), strip one layer of matching surrounding single
    or double quotes, strip surrounding whitespace again. Empty after
    normalization -> None (unresolvable). Case-sensitive — never
    lowercased (JWTs are case-sensitive)."""
    if raw is None:
        return None
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1].strip()
    return value if value else None


def credential_token(value: str | None, key: bytes | str) -> str | None:
    """HMAC-SHA256(key, normalized value), first 16 hex chars only.
    None when the value is unresolvable (empty after normalization) or
    no key is available. The full HMAC is never stored or returned."""
    normalized = normalize_secret_value(value)
    if normalized is None:
        return None
    if key is None:
        return None
    key_bytes = bytes.fromhex(key) if isinstance(key, str) else key
    return hmac.new(key_bytes, normalized.encode(),
                    hashlib.sha256).hexdigest()[:16]


def identity_key_id(key: bytes | str) -> str:
    """Cache fingerprint: sha256(key bytes)[:16] (16 hex, 64 bits).
    A public fingerprint used only as a cache-busting version marker —
    not reversible to the 256-bit key, never logged, never printed."""
    key_bytes = bytes.fromhex(key) if isinstance(key, str) else key
    return hashlib.sha256(key_bytes).hexdigest()[:16]


def _env_files(root: Path) -> list[Path]:
    """Project `.env*` files in deterministic sorted order, via the
    same symlink-safe walk as discovery (never outside the tree).
    Sorted order is for deterministic iteration only — never to select
    a winner between distinct values."""
    root = Path(root)
    out = []
    for p in _iter_files(root):
        if p.name.startswith(".env") and p.is_file():
            out.append(p)
    return sorted(out, key=lambda p: str(p.relative_to(root)))


def resolve_env_credential(key_name: str, root: Path,
                           key: bytes | str) -> str | None:
    """Resolve an env-var name to its credential token via the
    unambiguous-only precedence rule (Stage 0, §4.10).

    Collects EVERY definition of the exact key name across ALL project
    `.env*` files; each candidate is normalized first and empties are
    discarded. Exactly one distinct normalized value -> resolves to
    its token. Two or more distinct values — across files, within one
    file, or a majority with one dissenting value -> UNRESOLVED (None):
    no file precedence, no majority vote, no first-definition-wins.
    The raw values exist only as function-local variables here and are
    dropped immediately after the HMAC."""
    distinct: set[str] = set()
    for path in _env_files(root):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = _ENV_LINE_RE.match(stripped)
            if not m or m.group(1) != key_name:
                continue
            normalized = normalize_secret_value(m.group(2))
            if normalized is not None:
                distinct.add(normalized)
    if len(distinct) != 1:
        return None
    return credential_token(next(iter(distinct)), key)


def extract_env_var_name(text: str) -> str | None:
    """Extract an env-var name from matched code: `process.env.NAME` /
    `import.meta.env.NAME` references, preferring one containing
    SERVICE_ROLE when several are present (a client file also
    references e.g. the public URL first), else the first reference;
    fallback to a bare SERVICE_ROLE token in the text."""
    names = _ENV_VAR_RE.findall(text or "")
    if names:
        for name in names:
            if "SERVICE_ROLE" in name:
                return name
        return names[0]
    m = _SERVICE_ROLE_TOKEN_RE.search(text or "")
    return m.group(0) if m else None
