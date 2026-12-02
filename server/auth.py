"""Local API authentication for the Vulnora prototype server (Phase 9 §5).

Design (see docs/API-AUTHENTICATION.md for the full contract):

* Loopback-only binding (127.0.0.1, see ``vulnora serve``) is the first
  layer; this module is the second. Neither replaces the other.
* One long-lived bearer token (``vulnora_`` + 256 bits from
  :mod:`secrets`), stored server-side as a SHA-256 hash in a 0600 file
  (``server/data/auth.json``, git-ignored; overridable with
  ``VULNORA_AUTH_FILE``). The plaintext is shown exactly once: at
  first-run startup, or in the single rotate response. It is never
  logged, never put in a URL, and never echoed in an error message.
* Long-lived token, NOT expiring sessions-by-default: this is a local
  single-user prototype, so a session expiry would only add re-auth
  friction without shrinking the real threat (another local process
  or a malicious site on loopback). The token CAN carry an expiry
  (``expires_at``) when created with one, and it supports explicit
  rotation (old token dies immediately) and revocation (no token is
  valid until the server is restarted and mints a fresh one, or the
  operator sets ``VULNORA_API_TOKEN``). The browser never holds the
  token: ``POST /api/auth/login`` exchanges it once for an HttpOnly
  ``SameSite=Lax`` session cookie (12 h) plus a CSRF token the
  dashboard keeps in memory and sends as ``X-Vulnora-CSRF``.
* ``VULNORA_API_TOKEN`` (env) overrides the file when set: operators
  who manage the secret externally (or tests) use it; rotation /
  revocation then report "env-managed" instead of silently doing
  nothing. The env value is only ever compared in memory, never
  written to disk by this module.
* Rate limiting is deliberately asymmetric: ``/api/auth/login`` allows
  10 failed attempts per 60 s (then 429) because it is the only
  guessing oracle; bearer failures allow 50 per 60 s (then 429).
  Crucially, only FAILED attempts count toward either limiter, and a
  correct credential is verified BEFORE the limiter is consulted, so
  a correct token is never rate-limited — the limiters can slow
  guessing, but they can never lock out the legitimate user (the
  earlier design checked the limiter first, so a burst of wrong
  guesses locked the real user out too). A 256-bit token cannot be
  brute-forced, so a lockout would only hand an attacker a denial of
  service against the single user.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import HTTPException, Request

logger = logging.getLogger(__name__)

TOKEN_PREFIX = "vulnora_"
TOKEN_BYTES = 32  # 256-bit entropy
TOKEN_FILE_ENV = "VULNORA_AUTH_FILE"
TOKEN_ENV = "VULNORA_API_TOKEN"
SESSION_COOKIE = "vulnora_session"
CSRF_HEADER = "x-vulnora-csrf"
SESSION_TTL_S = 12 * 3600  # 12 hours
LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW_S = 60
BEARER_MAX_FAILURES = 50
BEARER_WINDOW_S = 60

# Origins allowed to use a cookie session (the Vite dev server, and the
# API origin itself). No wildcard, ever. Bearer requests do not need an
# Origin check: Authorization is not a cookie and cannot be set by a
# simple cross-origin request without a preflight CORS denies.
ALLOWED_ORIGINS = frozenset({
    "http://127.0.0.1:5173", "http://localhost:5173",
    "http://127.0.0.1:8000", "http://localhost:8000",
})
# Hosts the server answers for. The app generates no absolute URLs and
# does no Host-based routing, so Host is not a security boundary here;
# this list only rejects malformed / foreign Host values (cache
# poisoning if a proxy is ever added). "testserver" is FastAPI's
# TestClient host; it is only reachable in-process, never over the
# network, so allowing it is harmless.
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})


def default_token_file() -> Path:
    """Where the token record lives (0600, git-ignored via server/data/)."""
    return Path(__file__).resolve().parent / "data" / "auth.json"


def token_file_path() -> Path:
    override = os.environ.get(TOKEN_FILE_ENV)
    return Path(override).expanduser() if override else default_token_file()


def env_token() -> str | None:
    value = os.environ.get(TOKEN_ENV)
    return value if value else None


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def generate_token() -> str:
    """A fresh bearer token: ``vulnora_`` + 256 bits, URL-safe."""
    return TOKEN_PREFIX + secrets.token_urlsafe(TOKEN_BYTES)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _atomic_write_json(path: Path, payload: dict) -> None:
    """Write JSON atomically (temp file + os.replace) with 0600 perms.

    The temp file is created in the same directory so the replace is
    atomic on the same filesystem; the directory itself is created
    0700. A crash mid-write never leaves a half-written token file.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{secrets.token_hex(4)}")
    tmp.write_text(json.dumps(payload, indent=2))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def load_token_record(path: Path | None = None) -> dict | None:
    """Read the token record, or None when absent / unreadable / corrupt.

    A corrupt file fails closed (None, never a guessed token) and is
    logged; the operator recovers by deleting it and restarting, which
    mints a fresh token.
    """
    target = path or token_file_path()
    try:
        raw = target.read_text()
    except OSError:
        return None
    try:
        record = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        logger.warning("auth token file %s is corrupt; treating as absent", target)
        return None
    return record if isinstance(record, dict) else None


def _record_is_valid(record: dict | None) -> bool:
    if not record or not isinstance(record.get("token_hash"), str):
        return False
    if record.get("revoked"):
        return False
    expires_at = _parse_iso(record.get("expires_at"))
    if expires_at is not None and datetime.now(timezone.utc) >= expires_at:
        return False
    return True


def create_token(expires_in_seconds: int | None = None,
                 path: Path | None = None) -> str:
    """Mint a token, store only its hash, return the plaintext ONCE.

    The caller must deliver the returned value to the operator exactly
    once and never log it. ``expires_in_seconds`` (negative values
    allowed, for tests) sets ``expires_at``; None means no expiry.
    """
    target = path or token_file_path()
    token = generate_token()
    record = {
        "version": 1,
        "token_hash": hash_token(token),
        "created_at": _now_iso(),
        "rotated_at": None,
        "expires_at": (
            (datetime.now(timezone.utc) + timedelta(seconds=expires_in_seconds)).isoformat()
            if expires_in_seconds is not None else None),
        "revoked": False,
    }
    _atomic_write_json(target, record)
    return token


def ensure_token_file(path: Path | None = None) -> tuple[str | None, bool]:
    """First-run initialisation. Returns ``(plaintext, created)``.

    * Env token configured: nothing to mint, ``(None, False)``.
    * A valid, unrevoked, unexpired token file exists: ``(None, False)``.
    * Otherwise: mint one and return ``(plaintext, True)`` — the caller
      (server startup) prints the plaintext exactly once.
    Never called at import time: only from the server lifespan, so
    importing this module (tests, tooling) never creates credentials.
    """
    if env_token():
        return None, False
    target = path or token_file_path()
    if _record_is_valid(load_token_record(target)):
        return None, False
    return create_token(path=target), True


def verify_bearer_token(token: str | None) -> bool:
    """Constant-time bearer verification. Never logs the candidate.

    Env token (when set) is authoritative; otherwise the file hash.
    Revoked / expired / absent tokens all fail closed as False.
    """
    if not token or not isinstance(token, str):
        return False
    configured = env_token()
    if configured is not None:
        return hmac.compare_digest(token, configured)
    record = load_token_record()
    if not _record_is_valid(record):
        return False
    return hmac.compare_digest(hash_token(token), str(record["token_hash"]))


def rotate_token(path: Path | None = None) -> str:
    """Replace the token: the old one stops working immediately.

    Sessions are revoked with it (a rotated credential must not leave
    live browser sessions behind). Raises RuntimeError when the token
    is env-managed — rotation then means changing ``VULNORA_API_TOKEN``
    and restarting.
    """
    if env_token():
        raise RuntimeError(
            "token is env-managed (VULNORA_API_TOKEN); rotate it by "
            "changing the environment value and restarting the server")
    target = path or token_file_path()
    previous = load_token_record(target) or {}
    token = generate_token()
    record = {
        "version": 1,
        "token_hash": hash_token(token),
        "created_at": previous.get("created_at") or _now_iso(),
        "rotated_at": _now_iso(),
        "expires_at": None,
        "revoked": False,
    }
    _atomic_write_json(target, record)
    revoke_all_sessions()
    return token


def revoke_token(path: Path | None = None) -> None:
    """Revoke the token: no bearer token is valid until a fresh one is
    minted (server restart mints one and prints it once). Sessions are
    revoked with it. Raises RuntimeError when env-managed."""
    if env_token():
        raise RuntimeError(
            "token is env-managed (VULNORA_API_TOKEN); revoke it by "
            "unsetting the environment value and restarting the server")
    target = path or token_file_path()
    record = load_token_record(target) or {}
    record["revoked"] = True
    record["token_hash"] = ""
    _atomic_write_json(target, record)
    revoke_all_sessions()


def auth_configured() -> bool:
    """Whether any valid credential exists (env token or token file)."""
    return env_token() is not None or _record_is_valid(load_token_record())


# --- Sessions (dashboard cookie) -------------------------------------------

_SESSIONS: dict[str, dict] = {}
_SESSIONS_LOCK = threading.Lock()


def create_session() -> tuple[str, str, str]:
    """Create a browser session. Returns (session_id, csrf_token, expires_at).

    Only the SHA-256 of the session id is stored; the id itself is the
    HttpOnly cookie value. The CSRF token is returned to the login
    caller (the dashboard keeps it in memory, never localStorage) and
    must be sent as ``X-Vulnora-CSRF`` on state-changing requests.
    """
    session_id = secrets.token_urlsafe(TOKEN_BYTES)
    csrf_token = secrets.token_urlsafe(TOKEN_BYTES)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=SESSION_TTL_S)
    with _SESSIONS_LOCK:
        _SESSIONS[hash_token(session_id)] = {
            "csrf_token": csrf_token,
            "expires_at": expires_at.isoformat(),
            "created_at": _now_iso(),
        }
    return session_id, csrf_token, expires_at.isoformat()


def verify_session(session_id: str | None) -> dict | None:
    """Look up a session id; None when unknown or expired (pruned)."""
    if not session_id:
        return None
    key = hash_token(session_id)
    with _SESSIONS_LOCK:
        record = _SESSIONS.get(key)
        if record is None:
            return None
        expires_at = _parse_iso(record.get("expires_at"))
        if expires_at is not None and datetime.now(timezone.utc) >= expires_at:
            del _SESSIONS[key]
            return None
        return dict(record)


def revoke_session(session_id: str | None) -> None:
    if not session_id:
        return
    with _SESSIONS_LOCK:
        _SESSIONS.pop(hash_token(session_id), None)


def revoke_all_sessions() -> None:
    with _SESSIONS_LOCK:
        _SESSIONS.clear()


# --- Rate limiting (in-memory, per process) --------------------------------

class RateLimiter:
    """Sliding-window failure counter. ``allow()`` is False once
    ``max_failures`` failures landed inside ``window_s``."""

    def __init__(self, max_failures: int, window_s: int) -> None:
        self.max_failures = max_failures
        self.window_s = window_s
        self._lock = threading.Lock()
        self._failures: list[float] = []

    def allow(self) -> bool:
        now = time.monotonic()
        with self._lock:
            self._failures = [t for t in self._failures if now - t < self.window_s]
            return len(self._failures) < self.max_failures

    def record_failure(self) -> None:
        with self._lock:
            self._failures.append(time.monotonic())

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


login_limiter = RateLimiter(LOGIN_MAX_FAILURES, LOGIN_WINDOW_S)
bearer_limiter = RateLimiter(BEARER_MAX_FAILURES, BEARER_WINDOW_S)


def reset_rate_limiters() -> None:
    login_limiter.reset()
    bearer_limiter.reset()


# --- Host / Origin helpers ---------------------------------------------------

def is_allowed_host(host: str | None) -> bool:
    """Host-header check: loopback names (or testserver) only.

    The value is split on the last ":" for a port; IPv6 literals keep
    their brackets until the port split. Anything unparseable or
    foreign fails closed.
    """
    if not host:
        return False
    value = host.strip()
    if not value or any(c in value for c in (" ", "/", "@", "\\", "\x00")):
        return False
    hostname = value
    if hostname.startswith("["):
        end = hostname.find("]")
        if end == -1:
            return False
        hostname = hostname[1:end]
        rest = value[end + 1:]
        if rest and not rest.startswith(":"):
            return False
    elif ":" in hostname:
        hostname = hostname.rsplit(":", 1)[0]
    return hostname.lower() in ALLOWED_HOSTS


def is_allowed_origin(origin: str | None) -> bool:
    return origin in ALLOWED_ORIGINS


# --- FastAPI dependency ------------------------------------------------------

@dataclass
class AuthContext:
    method: str  # "bearer" | "session"
    session_id: str | None = None


def _unauthorized(error: str, detail: str) -> HTTPException:
    return HTTPException(status_code=401, detail=detail,
                         headers={"WWW-Authenticate": "Bearer"})


async def require_auth(request: Request) -> AuthContext:
    """Authenticate every protected route. Precedence is deliberate:

    1. An ``Authorization`` header, when present, is the whole answer:
       a bad bearer token is 401 even if a valid session cookie is
       also present (no fallback that could mask a leaked-token probe).
       Bearer requests need no CSRF check: the header cannot be set
       by a simple cross-origin request.
    2. Otherwise the session cookie: unknown/expired is 401, and any
       state-changing request additionally needs the matching
       ``X-Vulnora-CSRF`` header and, when an Origin is sent, an
       allowed Origin.
    """
    authz = request.headers.get("authorization")
    if authz:
        scheme, _, token = authz.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise _unauthorized("invalid_token",
                                "Authorization header must be 'Bearer <token>'")
        # M1: verify FIRST, limit only failures. A correct token is
        # never rate-limited, however many wrong guesses preceded it;
        # only a failed verification consults (and then records into)
        # the limiter, so guessing stays slow without ever locking
        # the legitimate user out.
        if verify_bearer_token(token.strip()):
            return AuthContext(method="bearer")
        if not bearer_limiter.allow():
            raise HTTPException(status_code=429, detail="too many failed authentication attempts")
        bearer_limiter.record_failure()
        raise _unauthorized("invalid_token", "invalid or expired token")
    session_id = request.cookies.get(SESSION_COOKIE)
    if not session_id:
        raise _unauthorized("unauthorized", "authentication required")
    session = verify_session(session_id)
    if session is None:
        raise _unauthorized("session_expired",
                            "session invalid or expired; log in again")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        csrf = request.headers.get(CSRF_HEADER)
        if not csrf or not hmac.compare_digest(csrf, str(session["csrf_token"])):
            raise HTTPException(status_code=403, detail="csrf token required")
        origin = request.headers.get("origin")
        if origin is not None and not is_allowed_origin(origin):
            raise HTTPException(status_code=403, detail="origin not allowed")
    return AuthContext(method="session", session_id=session_id)


def auth_headers_from_env() -> dict[str, str]:
    """Headers a CLI client must send: ``Authorization: Bearer`` from
    ``VULNORA_API_TOKEN``. Raises RuntimeError when the env var is not
    set — the CLI integration step reads the token from the operator,
    never invents one."""
    token = env_token()
    if not token:
        raise RuntimeError(
            "VULNORA_API_TOKEN is not set; the server prints the token "
            "once at first-run startup (or mint one with the rotate "
            "endpoint) and the CLI needs it to call the API")
    return {"Authorization": f"Bearer {token}"}
