"""Vulnora prototype FastAPI backend — local only, SQLite, token auth.

Every finding served here came from a real CLI scan stored in SQLite.
POST /api/scans runs the real CLI (subprocess) — it does not invent findings.

Hardening (validation pass, 2026-11-29): scan targets are resolved and
confined (no system dirs; optional VULNORA_SCAN_ROOTS allowlist), only one
scan runs at a time, assessment ids are validated, imports are schema-
validated and re-redacted, scanner stderr/stdout returned to clients is
redacted, and the scan imports the exact file it just wrote (not the
newest file by mtime, which was plantable/racy).

Phase 9 (Security Hardening, 2026-12-01) adds, on top of loopback-only
binding (loopback only):
- Token authentication (server/auth.py): a long-lived bearer token for
  API/CLI clients plus an HttpOnly session cookie + CSRF token for the
  dashboard. Every route except /api/health, /api/auth/status and
  /api/auth/login requires it; the OpenAPI/docs routes are disabled.
- Default-deny scan roots: VULNORA_SCAN_ROOTS is now required in
  spirit — unset means "the user's home directory only", never "any
  path". See docs/SCAN-ROOTS.md.
- Endpoint hardening (§9): request-body and path-length caps, host
  validation, output caps on scanner stdout/stderr and imported
  assessments, per-scan prlimit resource limits, disk-space pre-flight,
  safe cancellation (DELETE /api/scan-jobs/{id}), temp cleanup, and a
  failed/interrupted scan never becoming a successful assessment.
  See docs/THREAT-MODEL.md. Scanner sandbox isolation itself is NOT
  implemented here — see the isolation workstream (cli/vulnora_cli/
  sandbox.py, which does not exist yet at the time of writing); the
  endpoint hardening is deliberately backend-agnostic.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import auth as auth_mod
import db as store
import scan_jobs
from schemas import ScanRequest, WebsiteAuditReport
from vulnora_cli.__main__ import PROGRESS_PREFIX
from vulnora_cli.history import (
    REMEDIATION_STATES,
    InvalidRemediationTransition,
    acquire_history_lock,
    compute_checksum,
    load_history,
    project_id_for,
    resolve_canonical_id,
    save_history,
    transition_remediation_state,
)
from vulnora_cli.normalize import Finding
from vulnora_cli.privacy import redact_text
from vulnora_cli.report import render_html

logger = logging.getLogger(__name__)

REPO = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "vulnora_cli"]
_SCAN_TIMEOUT_S = 900
_AID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_JOBID_RE = re.compile(r"^[0-9a-f]{12}$")
_AID12_RE = re.compile(r"^[0-9a-f]{12}$")
_FID16_RE = re.compile(r"^[0-9a-f]{16}$")
_PROJECT_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_STATUSES = frozenset({"acknowledged", "false-positive", "resolved", "open"})
_DENIED = (Path("/etc"), Path("/proc"), Path("/sys"), Path("/dev"), Path("/root"))
# Phase 9 §9 resource caps. Scanner-level caps (20 MB stdout / 5 MB
# stderr per scanner, prlimit CPU/fsize/nofile) already exist in
# cli/vulnora_cli/scanners.py; these bound what the SERVER accumulates
# and imports on top of them.
MAX_BODY_BYTES = 1_048_576  # 1 MiB JSON request bodies (all bodies here are tiny)
MAX_URL_PATH_CHARS = 2048
MAX_SCAN_PATH_CHARS = 4096  # PATH_MAX-scale bound on a scan target string
MAX_SCAN_STDOUT_CHARS = 1_000_000  # CLI stdout accumulated per scan job
MAX_SCAN_STDERR_CHARS = 200_000  # CLI stderr accumulated per scan job
MAX_ASSESSMENT_BYTES = 50_000_000  # imported assessment JSON file size
MAX_FINDINGS_PER_ASSESSMENT = 100_000
MIN_FREE_BYTES = 10_000_000  # fail-fast floor: do not start a scan on a full disk
_CANCEL_GRACE_S = 5.0  # SIGTERM -> SIGKILL escalation on cancel / timeout


class ScanRootsMisconfigured(Exception):
    """VULNORA_SCAN_ROOTS names a path that does not exist or is not a
    directory. Fail closed: no scan target can be validated until the
    operator fixes the config (see docs/SCAN-ROOTS.md)."""


def _denied_dirs() -> list[Path]:
    """System dirs plus the user's sensitive dot-directories, resolved.

    Scanning $HOME itself is NOT allowed: it contains $HOME/.ssh (etc.)
    by path, so a scan target there would hand scanner output — and the
    redaction pipeline — material that must never be read at all. $HOME
    remains the default root BOUNDARY (subdirectories under it are
    scannable); the rule below only forbids a target that contains, or
    lies within, one of these directories. The check is unconditional
    on paths, not existence-based: a denied directory that does not
    exist yet is still denied, because the sandbox bind-mount is a
    live view — a credential directory created mid-scan would become
    visible to the scanner. The same rule is enforced independently
    by the sandbox/CLI layers (sandbox.find_denied_dir).
    """
    denied = list(_DENIED)
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        return denied
    for name in (".ssh", ".gnupg", ".aws"):
        denied.append(home / name)
    return denied


def _scan_roots() -> list[Path]:
    """The configured scan roots (resolved, canonical paths).

    Default-deny: when VULNORA_SCAN_ROOTS is unset, the only root is
    the user's home directory — never "any path". When it IS set, every
    entry must resolve to an existing directory; a missing entry, a
    file, or an all-empty value is a configuration error (fail closed,
    never silently dropped — a silently dropped entry would make the
    operator believe a path is allowed when it is not, or vice versa).
    Entries are resolved once here, per call, so tests can change the
    env var between requests; resolution follows symlinks, so a root
    that is itself a symlink to elsewhere still confines correctly
    (the resolved root is what targets are compared against).
    """
    raw = os.environ.get("VULNORA_SCAN_ROOTS")
    if raw is None:
        return [Path.home().resolve()]
    entries = [e.strip() for e in raw.split(os.pathsep)]
    entries = [e for e in entries if e]
    if not entries:
        raise ScanRootsMisconfigured(
            "VULNORA_SCAN_ROOTS is set but empty; set it to one or more "
            "existing directories, or unset it to default to $HOME")
    roots: list[Path] = []
    for entry in entries:
        try:
            resolved = Path(entry).expanduser().resolve()
        except (OSError, RuntimeError) as exc:
            raise ScanRootsMisconfigured(
                f"scan root {entry!r} cannot be resolved: {exc}")
        if not resolved.is_dir():
            raise ScanRootsMisconfigured(
                f"scan root {entry!r} is not an existing directory")
        roots.append(resolved)
    return roots


def _is_within(path: Path, root: Path) -> bool:
    """Canonical containment: ``path == root`` or ``root`` is a parent
    of ``path``. Both sides are already resolved, so this is a real
    filesystem comparison — never a string prefix (``/home/user2``
    is not inside ``/home/user``)."""
    return path == root or root in path.parents


def _check_target(raw: str) -> Path:
    """Validate a scan target (Phase 9 §6, default-deny).

    Order matters: cheap string checks first, then canonicalisation,
    then filesystem checks, then confinement — and the confinement
    check runs against the RESOLVED path, so ``..``, symlinks (incl.
    nested symlinks) and ``~`` are all evaluated on what the scan
    would actually read. Raises HTTPException(400) for a bad target
    and HTTPException(500) for a misconfigured roots allowlist.
    Callers that re-validate at job execution time (TOCTOU defence,
    see _run_scan_job) call this same function again.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise HTTPException(400, "scan target must be a non-empty path")
    if len(raw) > MAX_SCAN_PATH_CHARS:
        raise HTTPException(400, "scan target path too long")
    if "\x00" in raw:
        raise HTTPException(400, "scan target contains a NUL byte")
    # Linux-first: Windows drive / UNC paths are rejected outright
    # rather than resolved against the server cwd into something
    # surprising. (A Linux path that merely contains a backslash in a
    # filename is unaffected — only a leading drive/UNC shape matches.)
    if re.match(r"^[A-Za-z]:[\\/]", raw) or raw.startswith("\\\\"):
        raise HTTPException(400, "windows paths are not supported")
    try:
        target = Path(raw).expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise HTTPException(400, f"scan target cannot be resolved: {exc}")
    if not target.is_dir():
        raise HTTPException(400, "not a directory")
    if any(_is_within(target, d) for d in _denied_dirs()):
        raise HTTPException(400, "scan target not allowed")
    # H2: a target that CONTAINS a denied directory is rejected too.
    # The old check only caught a target inside a denied dir, so
    # scanning $HOME (the default root) passed while the scanners
    # then read the whole home tree including $HOME/.ssh. The check
    # is unconditional on paths, not existence-based: a denied
    # directory that does not exist yet is still denied, because the
    # sandbox bind-mount is a live view — a credential directory
    # created mid-scan would become visible to the scanner. This
    # matches sandbox.find_denied_dir, so the endpoint and the CLI
    # agree (an endpoint 202 that the CLI then refuses would be a
    # misleading success). The re-validation in _run_scan_job calls
    # this same function, so the rule applies at execution time as
    # well as at POST time.
    for denied in _denied_dirs():
        if _is_within(denied, target):
            raise HTTPException(400, "scan target not allowed")
    try:
        roots = _scan_roots()
    except ScanRootsMisconfigured as exc:
        logger.error("scan roots misconfigured: %s", exc)
        raise HTTPException(500, "scan roots misconfigured")
    if not any(_is_within(target, r) for r in roots):
        raise HTTPException(400, "scan target outside allowed roots")
    return target


def _validate_assessment(data: dict) -> dict:
    """Validate imported JSON against the Finding model and re-redact it.
    A pre-made JSON must not bypass privacy.py by being imported verbatim.
    Also validates every top-level field ``store.save_assessment``
    accesses directly (L4): a crafted assessment missing one of them
    used to pass this check and then raise an unhandled KeyError in
    ``save_assessment`` (500 to the client). Each missing / mistyped
    field is a 400 here instead."""
    if not isinstance(data, dict) or not _AID_RE.match(str(data.get("id", ""))):
        raise HTTPException(400, "invalid assessment id")
    for field in ("project_name", "target", "created_at"):
        value = data.get(field)
        if not isinstance(value, str) or not value.strip():
            raise HTTPException(400, f"invalid assessment: {field} missing")
    summary = data.get("summary")
    if not isinstance(summary, dict):
        raise HTTPException(400, "invalid assessment: summary missing")
    if not isinstance(summary.get("total"), int) or isinstance(summary.get("total"), bool):
        raise HTTPException(400, "invalid assessment: summary.total missing")
    if not isinstance(summary.get("by_severity"), dict):
        raise HTTPException(400, "invalid assessment: summary.by_severity missing")
    if not isinstance(data.get("scanner_status"), dict):
        raise HTTPException(400, "invalid assessment: scanner_status missing")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise HTTPException(400, "invalid assessment: findings missing")
    if len(findings) > MAX_FINDINGS_PER_ASSESSMENT:
        raise HTTPException(400, "invalid assessment: too many findings")
    for f in findings:
        Finding.model_validate(f)  # raises on a malformed finding
    # The resolved array must not bypass validation/redaction either.
    resolved = data.get("resolved")
    if resolved is not None:
        if not isinstance(resolved, list):
            raise HTTPException(400, "invalid assessment: resolved must be a list")
        for f in resolved:
            Finding.model_validate(f)
    # Re-redact the finding payloads only (db.redact_assessment_payload):
    # whole-dict redaction would destroy long project paths and the
    # 64-hex project_id that PATCH and identity depend on.
    return store.redact_assessment_payload(data)


class _BodyTooLarge(Exception):
    """Raised by the hardening middleware when a streamed request body
    passes MAX_BODY_BYTES."""


def _json_bytes(status: int, payload: dict) -> bytes:
    return json.dumps(payload).encode()


async def _send_json(send, status: int, payload: dict) -> None:
    body = _json_bytes(status, payload)
    await send({"type": "http.response.start", "status": status,
                "headers": [[b"content-type", b"application/json"],
                            [b"content-length", str(len(body)).encode()]]})
    await send({"type": "http.response.body", "body": body})


class HardeningMiddleware:
    """Pure-ASGI hardening, in front of every route (Phase 9 §9).

    * Host header: loopback names only (auth.is_allowed_host). The app
      generates no absolute URLs and does no Host-based routing, so
      this only rejects malformed/foreign Host values.
    * URL path length cap (2048) — 414 beyond it.
    * Request-body caps: Content-Length over MAX_BODY_BYTES is 413
      immediately; a chunked/streamed body is counted as it arrives
      and aborts at 413 the moment it passes the cap, so a huge body
      is never buffered in full.
    * Security headers on every response: nosniff, DENY framing,
      no-referrer, no-store (API responses must never be cached by
      the browser — they carry findings and session material).
    The middleware never reads a credential and never logs a token.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        host = headers.get("host")
        if host is not None and not auth_mod.is_allowed_host(host):
            await _send_json(send, 400, {"error": "invalid_host"})
            return
        if len(scope.get("path", "")) > MAX_URL_PATH_CHARS:
            await _send_json(send, 414, {"error": "uri_too_long"})
            return
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    await _send_json(send, 413, {"error": "request_body_too_large"})
                    return
            except ValueError:
                await _send_json(send, 400, {"error": "invalid_content_length"})
                return
        response_started = False

        async def send_with_headers(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                hdrs = list(message.get("headers", []))
                hdrs.extend([
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                ])
                message = {**message, "headers": hdrs}
            await send(message)

        if scope["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            total = 0

            async def capped_receive():
                nonlocal total
                message = await receive()
                if message["type"] == "http.request":
                    total += len(message.get("body", b""))
                    if total > MAX_BODY_BYTES:
                        raise _BodyTooLarge()
                return message

            try:
                await self.app(scope, capped_receive, send_with_headers)
            except _BodyTooLarge:
                if not response_started:
                    await _send_json(send, 413, {"error": "request_body_too_large"})
            return
        await self.app(scope, receive, send_with_headers)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Server startup: first-run token minting (Phase 9 §5).

    When no token exists (and no VULNORA_API_TOKEN is set), a token is
    generated, its hash stored 0600, and the plaintext printed ONCE to
    stdout — it is never written anywhere else and never logged again.
    On shutdown, all dashboard sessions are revoked.
    """
    token, created = auth_mod.ensure_token_file()
    if created and token:
        print("Vulnora API token (printed once — store it securely, it "
              "will not be shown again):", flush=True)
        print(token, flush=True)
        print("Use it as: Authorization: Bearer <token>, or log in at "
              "POST /api/auth/login to start a dashboard session. "
              "Rotate it with POST /api/auth/rotate.", flush=True)
    elif auth_mod.env_token() and len(auth_mod.env_token() or "") < 32:
        logger.warning("VULNORA_API_TOKEN is shorter than 32 characters; "
                       "use a token of at least 256 bits in production")
    yield
    auth_mod.revoke_all_sessions()


# The OpenAPI/docs routes are disabled: /docs, /redoc and
# /openapi.json would otherwise publish the full route inventory
# (including parameter shapes) to anyone on loopback without auth.
# redirect_slashes=False: a trailing-slash variant is a 404, not a
# 307 redirect to the canonical path — there is no unauthenticated
# redirect behaviour to reason about, and no alternate-prefix bypass.
app = FastAPI(title="Vulnora Prototype API", version="0.1.0",
              lifespan=lifespan, docs_url=None, redoc_url=None,
              openapi_url=None, redirect_slashes=False)
app.add_middleware(HardeningMiddleware)
# Same-origin only, no wildcard. allow_credentials is required for
# the HttpOnly session cookie the dashboard uses from the Vite dev
# origin (127.0.0.1:5173); the origin list stays explicit.
app.add_middleware(CORSMiddleware,
                   allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
                   allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])


class LoginRequest(BaseModel):
    token: str


# --- Authentication endpoints (Phase 9 §5) ---------------------------------
# /api/auth/login and /api/auth/status are the only public POST/GET
# besides /api/health: login is the credential-submission endpoint
# (rate-limited), status reports only whether a credential exists.

@app.get("/api/health")
def health():
    return {"status": "ok", "version": "0.1.0", "mode": "local-prototype"}


@app.get("/api/auth/status")
def auth_status():
    """Public, minimal: whether a credential is configured at all.
    It answers no question about the token itself — the dashboard
    uses it only to decide whether to show a login prompt."""
    return {"auth_configured": auth_mod.auth_configured()}


@app.post("/api/auth/login")
async def login(payload: LoginRequest):
    """Exchange the bearer token once for a dashboard session.

    Success: 200 ``{"csrf_token", "expires_at"}`` plus a Set-Cookie
    ``vulnora_session`` (HttpOnly, SameSite=Lax, Path=/api, 12 h).
    The dashboard keeps ``csrf_token`` in memory (never localStorage)
    and sends it as ``X-Vulnora-CSRF`` on state-changing requests.
    Failure: 401 (generic — a wrong token and a missing token are
    indistinguishable); 10 failures in 60 s → 429 for further
    failures. M1: the token is verified BEFORE the limiter is
    consulted, so a correct token always succeeds — only failed
    logins count toward the limit, and a burst of wrong guesses can
    never lock the legitimate user out.
    """
    if auth_mod.verify_bearer_token(payload.token):
        session_id, csrf_token, expires_at = auth_mod.create_session()
        response = JSONResponse(content={"csrf_token": csrf_token,
                                         "expires_at": expires_at})
        # Secure is intentionally False: the prototype serves over plain
        # HTTP on loopback, and a Secure cookie would never be sent. The
        # cookie is HttpOnly + SameSite=Lax + Path=/api, and the server
        # binds 127.0.0.1 only, so the cookie never leaves the machine.
        # If the server is ever served over HTTPS, set secure=True.
        response.set_cookie(auth_mod.SESSION_COOKIE, session_id,
                            httponly=True, samesite="lax", path="/api",
                            max_age=auth_mod.SESSION_TTL_S, secure=False)
        return response
    if not auth_mod.login_limiter.allow():
        return JSONResponse(content={"error": "too_many_login_attempts",
                                     "detail": "too many failed logins; try again later"},
                            status_code=429,
                            headers={"Retry-After": "60"})
    auth_mod.login_limiter.record_failure()
    return JSONResponse(content={"error": "invalid_token",
                                 "detail": "invalid or expired token"},
                        status_code=401)


@app.post("/api/auth/logout")
def logout(_auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """End the caller's dashboard session (revokes the session id).
    Bearer callers have no session to revoke; the call still succeeds.
    """
    response = JSONResponse(content={"logged_out": True})
    if _auth.method == "session" and _auth.session_id:
        auth_mod.revoke_session(_auth.session_id)
    response.delete_cookie(auth_mod.SESSION_COOKIE, path="/api")
    return response


@app.post("/api/auth/rotate")
def rotate_token(_auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Rotate the bearer token. The old token stops working
    immediately and every dashboard session is revoked. The new token
    is returned exactly once in this response — store it securely.
    Env-managed tokens (VULNORA_API_TOKEN) are 409: rotate by changing
    the environment value and restarting.
    """
    try:
        token = auth_mod.rotate_token()
    except RuntimeError as exc:
        return JSONResponse(content={"error": "token_env_managed",
                                     "detail": str(exc)}, status_code=409)
    response = JSONResponse(content={"token": token,
                                     "detail": "old token revoked; new token shown once"})
    response.delete_cookie(auth_mod.SESSION_COOKIE, path="/api")
    return response


@app.post("/api/auth/revoke")
def revoke_token(_auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Revoke the bearer token and all sessions. Recovery: restart the
    server — with no valid token it mints a fresh one and prints it
    once — or set VULNORA_API_TOKEN and restart.
    """
    try:
        auth_mod.revoke_token()
    except RuntimeError as exc:
        return JSONResponse(content={"error": "token_env_managed",
                                     "detail": str(exc)}, status_code=409)
    response = JSONResponse(content={"revoked": True})
    response.delete_cookie(auth_mod.SESSION_COOKIE, path="/api")
    return response


@app.get("/api/security-status")
def security_status(_auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Security-configuration status for the dashboard (Phase 9 §10,
    dashboard workstream). Protected, read-only, additive: it changes
    no auth logic, route protection, or existing endpoint behaviour.

    Everything returned is read from the backend at request time —
    never hardcoded in the dashboard:
    * ``auth_configured`` — whether a bearer credential exists.
    * ``scan_roots`` — the effective default-deny roots
      (``_scan_roots``; unset env means $HOME only), plus
      ``scan_roots_error`` when the allowlist itself is misconfigured.
    * ``sandbox`` — the live bubblewrap probe result
      (``probe_sandbox``, cached per process): available, bwrap path,
      seccomp state, reason/detail, and whether the dev-only unsafe
      mode (``VULNORA_UNSAFE_NO_SANDBOX=1``) is on.
    * ``integrity`` — the checksum-manifest state
      (``tools/checksums.json`` entries: status + pinned version per
      scanner). This is the manifest state, not a fresh hash check:
      the runtime hash verification happens per scanner run, before
      exec, in ``cli/vulnora_cli/integrity.py`` — a scanner that
      fails it is reported ``unavailable`` with
      ``integrity check failed: ...`` in the scan's own
      scanner status, which the dashboard shows from there.
    * ``osv`` / ``trivy`` — whether the offline DBs the sandboxed
      scanners need are cached on this host (absent OSV DBs make
      every scan partial; see docs/SCANNER-ISOLATION.md).
    """
    # Lazy imports: the sandbox/integrity modules live in cli/ and
    # are only needed for this diagnostic endpoint.
    from vulnora_cli.integrity import load_manifest
    from vulnora_cli.sandbox import (
        osv_cache_root, osv_offline_db_present, probe_sandbox,
        trivy_cache_dir, trivy_db_present, unsafe_mode_enabled,
    )
    try:
        roots = [str(r) for r in _scan_roots()]
        roots_error: str | None = None
    except ScanRootsMisconfigured as exc:
        roots = []
        roots_error = str(exc)
    probe = probe_sandbox()
    manifest = load_manifest()
    integrity_scanners = {}
    if manifest is not None:
        for name, entry in (manifest.get("binaries") or {}).items():
            if isinstance(entry, dict):
                integrity_scanners[name] = {
                    "status": entry.get("status"),
                    "version": entry.get("version"),
                }
    return {
        "auth_configured": auth_mod.auth_configured(),
        "scan_roots": roots,
        "scan_roots_env_set": os.environ.get("VULNORA_SCAN_ROOTS") is not None,
        "scan_roots_error": roots_error,
        "sandbox": {
            "available": probe.available,
            "bwrap": probe.bwrap,
            "seccomp_available": probe.seccomp_available,
            "reason": probe.reason,
            "detail": probe.detail,
            "unsafe_mode": unsafe_mode_enabled(),
            "checks": probe.checks,
        },
        "integrity": {
            "manifest_present": manifest is not None,
            "scanners": integrity_scanners,
        },
        "osv": {
            "offline_db_present": osv_offline_db_present(),
            "cache_root": str(osv_cache_root()),
        },
        "trivy": {
            "db_present": trivy_db_present(),
            "cache_dir": str(trivy_cache_dir()),
        },
    }


@app.get("/api/assessments")
def assessments(_auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Requires auth (Phase 9 §5)."""
    return store.list_assessments()


@app.get("/api/assessments/compare")
def compare_assessments(a: str, b: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Compare two assessments of the same project (Phase 8 Milestone 7).

    Defined before /api/assessments/{aid} so "compare" is not read as
    an assessment id. The earlier assessment (by created_at) is the
    baseline; a reversed request is swapped and the response says so
    (``swapped``). See store.compare_assessments for the rules: a
    finding absent from the later scan is "resolved" only under full
    coverage of its source, otherwise "not_observed"; risk scores are
    compared only when both assessments share one risk-model version.
    400 for a same-id or different-project pair, 404 for an unknown id."""
    if not _AID_RE.match(a or "") or not _AID_RE.match(b or ""):
        raise HTTPException(400, "invalid assessment id")
    try:
        return store.compare_assessments(a, b)
    except KeyError as exc:
        raise HTTPException(404, f"assessment not found: {exc.args[0]}")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/assessments/{aid}/export/html")
def export_html(aid: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """HTML export (Phase 8 Milestone 6): the existing CLI report
    renderer (cli/vulnora_cli/report.py render_html) run over the same
    stored assessment the dashboard shows (GET /api/assessments/{aid}
    data, live dispositions overlaid) — the rendering is reused, not
    reimplemented. The report carries a print stylesheet, so the PDF
    route is the browser's Print → Save as PDF on this page; there is
    no separate PDF file, and the page says so."""
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    return HTMLResponse(content=render_html(data), media_type="text/html")


@app.get("/api/assessments/{aid}/export/json")
def export_json(aid: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """JSON export (Phase 8 Milestone 6): the same assessment JSON the
    dashboard renders (GET /api/assessments/{aid} — canonical
    findings, risk, remediation, scanner status, lifecycle) — one
    source of truth, so the export cannot drift from the dashboard.
    Served as a download."""
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    return JSONResponse(
        content=data,
        headers={"Content-Disposition":
                 f'attachment; filename="vulnora-assessment-{aid}.json"'})


@app.get("/api/assessments/{aid}")
def assessment(aid: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    return data


@app.get("/api/findings")
def findings(assessment_id: str | None = None, severity: str | None = None,
             risk_band: str | None = None, scanner: str | None = None,
             category: str | None = None, applicability: str | None = None,
             reachability: str | None = None, remediation_state: str | None = None,
             q: str | None = None, sort_by: str | None = None,
             sort_dir: str | None = None, page: int | None = None,
             page_size: int | None = None,
             _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Findings list, two shapes (Phase 8 Milestone 4).

    Legacy shape — called with only ``assessment_id`` / ``severity``
    (or neither): a plain JSON list of findings, as before, so
    existing callers keep working. New shape — any of the query
    parameters below is present: a paged envelope
    ``{"items", "total", "page", "page_size", "total_pages",
    "by_severity", "by_risk_band"}`` from ``store.query_findings``:
    server-side filtering (severity, risk band incl. "unassessed",
    scanner, category, applicability, reachability, remediation
    state, assessment), full-text search ``q`` (title / rule / asset
    / category / id / description), stable sorting (``sort_by`` in
    severity | risk_score | risk_band | title | created_at, default
    severity critical-first; ``sort_dir`` asc | desc), and
    pagination (``page`` 1-based, default 1; ``page_size`` 1–100,
    default 20). ``items`` is one row per canonical finding per
    project (latest assessment wins). Invalid values are 400."""
    if assessment_id and not _AID_RE.match(assessment_id):
        raise HTTPException(400, "invalid assessment id")
    if severity and severity not in ("critical", "high", "medium", "low", "info"):
        raise HTTPException(400, f"invalid severity: {severity!r}")
    new_params = (risk_band is not None or scanner is not None or category is not None
                  or applicability is not None or reachability is not None
                  or remediation_state is not None or q is not None
                  or sort_by is not None or sort_dir is not None
                  or page is not None or page_size is not None)
    if not new_params:
        # Legacy shape: a plain list. Capped (Phase 9 §9) so one
        # response can never serialise an unbounded cross-assessment
        # finding set; the paged shape above is the correct path for
        # large result sets. The header says when the cap bit.
        rows = store.list_findings(assessment_id, severity)
        if len(rows) > 5000:
            return JSONResponse(content=rows[:5000],
                                headers={"X-Vulnora-Results-Truncated": "true"})
        return rows
    try:
        return store.query_findings(
            assessment_id=assessment_id, severity=severity,
            risk_band=risk_band, scanner=scanner, category=category,
            applicability=applicability, reachability=reachability,
            remediation_state=remediation_state, q=q,
            sort_by=sort_by or "severity", sort_dir=sort_dir or "asc",
            page=page if page is not None else 1,
            page_size=page_size if page_size is not None else 20)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/assessments/{aid}/findings/{fid}")
def finding(aid: str, fid: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    if not _AID_RE.match(aid or "") or not _AID_RE.match(fid or ""):
        raise HTTPException(400, "invalid id")
    data = store.get_finding(aid, fid)
    if not data:
        raise HTTPException(404, "finding not found")
    return data


@app.patch("/api/assessments/{aid}/findings/{fid}/status")
def patch_finding_status(aid: str, fid: str, payload: dict, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """PATCH a finding's human disposition (audit §7.3/§14d, D5).

    Steps run in this exact order: (0) validate the project path and
    identity BEFORE touching history; (1) acquire the stable project
    lock; (2) write the authoritative `.vulnora/history.json` first;
    (3) only on success, update the SQLite projection; (4) only on
    success of both, return 200. The lock is never held across the
    HTTP response. A PATCH on a disposition of "unknown" returns 409
    (re-set only via `vulnora history acknowledge-recovery`).

    Phase 5 Stage 7 (PD-14/§4.1a/§8): an old member id resolves
    through the alias map to the canonical finding — the disposition
    lands on the canonical record and the response is 200 with
    ``finding_id`` = the canonical id and ``resolved_from`` naming
    the old id (present only when an alias was resolved). 404 only
    if neither the old id nor any canonical id exists."""
    if not _AID12_RE.match(aid or "") or not _FID16_RE.match(fid or ""):
        raise HTTPException(400, "invalid id")
    status = payload.get("status") if isinstance(payload, dict) else None
    if status not in _VALID_STATUSES:
        raise HTTPException(400, "invalid status")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    # Alias-aware existence is decided inside the lock, against
    # history.json: get_finding resolves an old member id to the
    # canonical row (same or another assessment of the project), and
    # a canonical record may live in history.json with no findings
    # row in this assessment at all — the 404 is "neither the old id
    # nor any canonical id exists", checked below.
    project_raw = data.get("project")
    if not project_raw:
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "assessment has no project path"}, status_code=503)
    project_path = Path(str(project_raw))
    if not project_path.is_dir():
        # Project directory absent: authoritative-store failure (§14d).
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "project directory absent"}, status_code=503)
    # Step 0: path confinement (same validator as POST /api/scans).
    try:
        target = _check_target(str(project_path))
    except HTTPException:
        return JSONResponse(content={"error": "project_path_not_permitted"}, status_code=403)
    expected_pid = (data.get("project_id")
                    or store.get_assessment_project_id(aid)
                    or project_id_for(target))
    recomputed_pid = project_id_for(target)
    if recomputed_pid != expected_pid:
        return JSONResponse(content={"error": "project_identity_mismatch",
                                          "detail": "recomputed project_id does not match "
                                                    "the assessment record"}, status_code=409)
    disposition_updated_at: str | None = None
    canonical_id = fid
    try:
        # Steps 1-3 under the stable project lock.
        with acquire_history_lock(target):
            history, load_status = load_history(target)
            if history is None:
                return JSONResponse(content={"error": "disposition_store_unavailable",
                                  "detail": f"history.json {load_status}"},
                                  status_code=503)
            if history.get("project_id") and history["project_id"] != recomputed_pid:
                return JSONResponse(content={
                    "error": "project_identity_mismatch",
                    "detail": "history.json belongs to a different project identity"},
                    status_code=409)
            # Phase 5 Stage 7: resolve the addressed id through the
            # alias map (history.json first, then the server alias
            # table) to the canonical id; the disposition lives on
            # the canonical record.
            canonical_id = resolve_canonical_id(history, fid)
            if canonical_id == fid:
                try:
                    alias_conn = store.connect()
                    try:
                        canonical_id = store.resolve_alias(
                            alias_conn, recomputed_pid, fid)
                    finally:
                        alias_conn.close()
                except Exception:
                    canonical_id = fid
            record = (history.get("findings") or {}).get(canonical_id)
            if record is None and canonical_id != fid:
                record = (history.get("findings") or {}).get(fid)
                if record is not None:
                    canonical_id = fid
            if record is None:
                return JSONResponse(content={"error": "finding not found in history"}, status_code=404)
            if record.get("disposition") == "unknown":
                return JSONResponse(content={
                    "error": "disposition_unrecoverable",
                    "detail": "disposition is 'unknown' after corrupt-history recovery; "
                              "re-set it with 'vulnora history acknowledge-recovery'"},
                    status_code=409)
            # Step 2: authoritative store first (atomic temp+os.replace).
            disposition_updated_at = datetime.now(timezone.utc).isoformat()
            record["disposition"] = status
            record["disposition_updated_at"] = disposition_updated_at
            save_history(target, history)
            checksum = history.get("checksum") or compute_checksum(
                history.get("findings") or {})
            # Step 3: only on success, update the projection.
            try:
                conn = store.connect()
                try:
                    with conn:
                        store.write_history_projection(conn, recomputed_pid,
                                                       history, checksum)
                        # Update the addressed row and the canonical
                        # row in the named assessment, if present.
                        # A row missing in this assessment is not an
                        # error: the disposition lives in history and
                        # the projection is updated; the canonical row
                        # may live in another assessment of the
                        # project (get_finding resolves it there).
                        for target_id in {fid, canonical_id}:
                            try:
                                store.update_finding_status(
                                    conn, aid, target_id, status)
                            except ValueError:
                                pass
                        store._sync_aliases(
                            conn, recomputed_pid,
                            history.get("id_aliases") or {})
                finally:
                    conn.close()
            except Exception as exc:
                # Authoritative write committed, projection stale -- 5xx,
                # divergence detectable via history_checksum and repairable
                # by reconciliation (§14d).
                logger.exception("PATCH %s/%s: SQLite projection update failed "
                                 "after committed history.json write", aid, fid)
                return JSONResponse(content={
                    "error": "projection_update_failed",
                    "detail": f"authoritative disposition is {status!r}; "
                              f"projection update failed: {exc}"}, status_code=500)
    except OSError as exc:
        # Authoritative store failure (I/O, lock): SQLite untouched,
        # disposition unchanged, never report success.
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": str(exc)}, status_code=503)
    # Step 4: only on success of both. PD-8: status and disposition
    # are identical; resolved_from is present only when an alias was
    # resolved (PD-14, §8).
    response = {"assessment_id": aid, "finding_id": canonical_id, "status": status,
                "disposition": status, "disposition_updated_at": disposition_updated_at,
                "project_id": recomputed_pid}
    if canonical_id != fid:
        response["resolved_from"] = fid
    return response


@app.patch("/api/assessments/{aid}/findings/{fid}/remediation-state")
async def patch_finding_remediation_state(aid: str, fid: str, request: Request, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """PATCH a finding's human remediation state (Phase 6 Stage 7).

    Same step order as PATCH .../status: (0) validate the project
    path and identity BEFORE touching history; (1) acquire the stable
    project lock; (2) write the authoritative `.vulnora/history.json`
    first; (3) only on success, update the SQLite projection; (4)
    only on success of both, return 200. The lock is never held
    across the HTTP response.

    Body: {"state": "<state>", "note": "<optional string>"}. Unknown
    state values and malformed bodies are 400; an invalid transition
    is 409 {"error": "invalid_remediation_transition", "allowed":
    [...]}; a same-state request is a 200 no-op (no history event
    appended). An old member id resolves through the alias map to the
    canonical finding — the state lands on the canonical record and
    the response is 200 with ``finding_id`` = the canonical id and
    ``resolved_from`` naming the old id (present only when an alias
    was resolved). 404 only if neither the old id nor any canonical
    id exists. Remediation state and finding resolution are distinct:
    this endpoint never resolves (or un-resolves) a finding, and a
    rescan never overwrites the state written here."""
    if not _AID12_RE.match(aid or "") or not _FID16_RE.match(fid or ""):
        raise HTTPException(400, "invalid id")
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(400, "malformed body")
    if not isinstance(payload, dict):
        raise HTTPException(400, "malformed body")
    state = payload.get("state")
    if state not in REMEDIATION_STATES:
        raise HTTPException(400, "invalid remediation state")
    note = payload.get("note")
    if note is not None and not isinstance(note, str):
        raise HTTPException(400, "invalid note")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    project_raw = data.get("project")
    if not project_raw:
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "assessment has no project path"}, status_code=503)
    project_path = Path(str(project_raw))
    if not project_path.is_dir():
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "project directory absent"}, status_code=503)
    # Step 0: path confinement (same validator as POST /api/scans).
    try:
        target = _check_target(str(project_path))
    except HTTPException:
        return JSONResponse(content={"error": "project_path_not_permitted"}, status_code=403)
    expected_pid = (data.get("project_id")
                    or store.get_assessment_project_id(aid)
                    or project_id_for(target))
    recomputed_pid = project_id_for(target)
    if recomputed_pid != expected_pid:
        return JSONResponse(content={"error": "project_identity_mismatch",
                                          "detail": "recomputed project_id does not match "
                                                    "the assessment record"}, status_code=409)
    remediation_state: str | None = None
    remediation_state_updated_at: str | None = None
    canonical_id = fid
    changed = False
    try:
        # Steps 1-3 under the stable project lock.
        with acquire_history_lock(target):
            history, load_status = load_history(target)
            if history is None:
                return JSONResponse(content={"error": "disposition_store_unavailable",
                                  "detail": f"history.json {load_status}"},
                                  status_code=503)
            if history.get("project_id") and history["project_id"] != recomputed_pid:
                return JSONResponse(content={
                    "error": "project_identity_mismatch",
                    "detail": "history.json belongs to a different project identity"},
                    status_code=409)
            # Resolve the addressed id through the alias map
            # (history.json first, then the server alias table) to
            # the canonical id; the state lives on the canonical record.
            canonical_id = resolve_canonical_id(history, fid)
            if canonical_id == fid:
                try:
                    alias_conn = store.connect()
                    try:
                        canonical_id = store.resolve_alias(
                            alias_conn, recomputed_pid, fid)
                    finally:
                        alias_conn.close()
                except Exception:
                    canonical_id = fid
            record = (history.get("findings") or {}).get(canonical_id)
            if record is None and canonical_id != fid:
                record = (history.get("findings") or {}).get(fid)
                if record is not None:
                    canonical_id = fid
            if record is None:
                return JSONResponse(content={"error": "finding not found in history"}, status_code=404)
            current = record.get("remediation_state") or "not_started"
            if current == state:
                # Same-state PATCH is a 200 no-op: no write, no event.
                remediation_state = current
                remediation_state_updated_at = record.get(
                    "remediation_state_updated_at")
                changed = False
            else:
                try:
                    # F-R3 (review): pass the ALREADY-RESOLVED canonical
                    # id, not the raw addressed id. transition_*
                    # re-resolves through history.json's id_aliases
                    # only; when the alias lives only in the server
                    # alias table (history.json lost it, e.g. after a
                    # corrupt-history rebuild) the raw id would resolve
                    # to the superseded member record — which exists in
                    # history.json — and the state would be written
                    # there, silently, instead of on the canonical
                    # record. The handler resolved canonical_id above
                    # (history aliases, then the DB alias table), and
                    # verified the record exists, so it is authoritative
                    # here. The status PATCH does not have this bug: it
                    # mutates the resolved record directly.
                    canonical_id, record, changed = \
                        transition_remediation_state(
                            history, canonical_id, state, note=note,
                            assessment_id=aid)
                except InvalidRemediationTransition as exc:
                    return JSONResponse(content={
                        "error": "invalid_remediation_transition",
                        "detail": str(exc),
                        "allowed": exc.allowed,
                        "current": exc.current}, status_code=409)
                # Step 2: authoritative store first (atomic temp+os.replace).
                save_history(target, history)
                checksum = history.get("checksum") or compute_checksum(
                    history.get("findings") or {})
                remediation_state = record["remediation_state"]
                remediation_state_updated_at = record.get(
                    "remediation_state_updated_at")
                # Step 3: only on success, update the projection.
                try:
                    conn = store.connect()
                    try:
                        with conn:
                            store.write_history_projection(
                                conn, recomputed_pid, history, checksum)
                            store._sync_aliases(
                                conn, recomputed_pid,
                                history.get("id_aliases") or {})
                    finally:
                        conn.close()
                except Exception as exc:
                    logger.exception("PATCH %s/%s remediation-state: SQLite projection "
                                     "update failed after committed history.json write",
                                     aid, fid)
                    return JSONResponse(content={
                        "error": "projection_update_failed",
                        "detail": f"authoritative remediation state is {state!r}; "
                                  f"projection update failed: {exc}"}, status_code=500)
    except OSError as exc:
        # Authoritative store failure (I/O, lock): SQLite untouched,
        # remediation state unchanged, never report success.
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": str(exc)}, status_code=503)
    # Step 4: only on success of both (or a same-state no-op, which
    # wrote nothing and reports the current state).
    response = {"assessment_id": aid, "finding_id": canonical_id,
                "remediation_state": remediation_state,
                "remediation_state_updated_at": remediation_state_updated_at,
                "project_id": recomputed_pid}
    if canonical_id != fid:
        response["resolved_from"] = fid
    return response


@app.get("/api/projects/{project_id}/history-consistency")
def history_consistency(project_id: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Load history.json and check it against the projection with the
    history lock held throughout — a concurrent PATCH interleaved
    between the load and the check could otherwise produce a transient
    false mismatch (the repair endpoint already holds the lock this
    way)."""
    if not _PROJECT_ID_RE.match(project_id or ""):
        raise HTTPException(400, "invalid project id")
    project = store.get_project(project_id)
    if not project:
        return JSONResponse(content={"error": "project not found"}, status_code=404)
    root = Path(str(project["path"]))
    if not root.is_dir():
        return JSONResponse(content={
            "error": "disposition_store_unavailable",
            "detail": "project directory absent"}, status_code=503)
    try:
        with acquire_history_lock(root):
            history, load_status = load_history(root)
            if history is None:
                return JSONResponse(content={
                    "error": "disposition_store_unavailable",
                    "detail": f"history.json {load_status}"}, status_code=503)
            conn = store.connect()
            try:
                return store.check_history_consistency(conn, project_id, history)
            finally:
                conn.close()
    except OSError as exc:
        return JSONResponse(content={
            "error": "disposition_store_unavailable", "detail": str(exc)},
            status_code=503)


@app.post("/api/projects/{project_id}/history-consistency")
def repair_history_consistency(project_id: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Repair by re-deriving the SQLite finding_history rows from
    history.json (history.json always wins; never the reverse), then
    return the consistency result (consistent after repair) plus a
    `repair` report of what was done. Phase 8 Milestone 1: before
    re-deriving, any stored assessment whose findings history.json does
    not know about is re-merged into history.json with the import-time
    merge (the same merge a successful import would have run -- a
    snapshot never sources a disposition, remediation state, or risk
    assessment), so a repair converges even after an import interrupted
    between the assessment commit and the history merge. The whole
    load+repair+re-check runs under the history lock so a concurrent
    writer cannot interleave a newer history between the load and the
    repair."""
    if not _PROJECT_ID_RE.match(project_id or ""):
        raise HTTPException(400, "invalid project id")
    project = store.get_project(project_id)
    if not project:
        raise HTTPException(404, "project not found")
    root = Path(str(project["path"]))
    if not root.is_dir():
        return JSONResponse(content={
            "error": "disposition_store_unavailable",
            "detail": "project directory absent"}, status_code=503)
    try:
        with acquire_history_lock(root):
            history, load_status = load_history(root)
            if history is None:
                return JSONResponse(content={
                    "error": "disposition_store_unavailable",
                    "detail": f"history.json {load_status}"}, status_code=503)
            conn = store.connect()
            try:
                with conn:
                    report = store.repair_history_projection(
                        conn, project_id, history, root)
                result = store.check_history_consistency(conn, project_id, history)
                # Phase 8 Milestone 1: the repair report is part of the
                # response so a caller can see what the repair did
                # (which assessments were re-merged, whether history
                # changed, how many orphan rows were removed) instead
                # of only learning that the check now passes.
                result["repair"] = report
                return result
            finally:
                conn.close()
    except OSError as exc:
        return JSONResponse(content={
            "error": "disposition_store_unavailable", "detail": str(exc)},
            status_code=503)


def _prlimit_prefix() -> list[str]:
    """Per-scan resource limits for the CLI wrapper process (Phase 9 §9),
    built on the Phase 2 prlimit semantics in scanners.py (which limits
    each scanner child: CPU 600/660 s, fsize 100 MB, 256 fds). The CLI
    wrapper gets the looser envelope of the whole 900 s scan timeout:
    CPU 900/960 s, fsize 1 GiB, 512 fds. prlimit is a separate exec'd
    binary, so no preexec_fn runs in this multi-threaded server (the
    same reason scanners.py uses it). When prlimit is absent the scan
    still runs — the cumulative timeout and the output caps still bound
    it — and the gap is logged, not silent."""
    prlimit = shutil.which("prlimit")
    if not prlimit:
        logger.warning("prlimit not found; CLI wrapper runs without rlimits "
                       "(timeout and output caps still apply)")
        return []
    return [prlimit,
            "--cpu=900:960",
            f"--fsize={1024 * 1024**2}:{1024 * 1024**2 + 1024**2}",
            "--nofile=512:512",
            "--"]


def _terminate_process_group(proc: subprocess.Popen, grace_s: float = _CANCEL_GRACE_S) -> None:
    """Terminate a whole process group (the CLI + its scanner children),
    escalating SIGTERM -> SIGKILL, then reap the direct child. Never
    raises for a group that is already gone."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=grace_s)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        logger.error("scan process group %s did not die after SIGKILL", proc.pid)


def _run_cli_streaming(target: Path, line_cb, job_id: str | None = None
                       ) -> tuple[int | None, str, str, bool, bool]:
    """Run the CLI scan as a subprocess, calling ``line_cb`` with each
    stdout line as it arrives (the CLI's VULNORA-PROGRESS lines are
    how the job learns per-scanner state live).

    Returns ``(returncode, stdout, stderr, timed_out, cancelled)``.
    ``-u`` makes the child unbuffered so progress lines arrive
    promptly; the child runs in its own process group
    (``start_new_session``) so a timeout / cancellation can kill the
    whole scanner tree, not just the Python wrapper. ``returncode`` is
    None when the run timed out or was cancelled. Stdout/stderr are
    CAPPED (MAX_SCAN_STDOUT_CHARS / MAX_SCAN_STDERR_CHARS): a scanner
    that spews unbounded output cannot grow server memory without
    bound — the tail is kept and the excess dropped, never the head
    (the tail is what the job log shows). The reader thread still
    calls ``line_cb`` for progress lines past the cap, so live
    per-scanner state keeps updating.
    The wait loop polls every 0.5 s so a cancellation request (DELETE
    /api/scan-jobs/{id}) and the cumulative timeout are both honoured
    promptly instead of only when the CLI exits."""
    # Explicit keys last: the old code put **os.environ last, so the
    # inherited PATH/PYTHONPATH overrode the intended values, and the
    # full server env (possibly holding secrets) went to the scanners.
    # The auth token is never passed: VULNORA_API_TOKEN is stripped
    # from the child env so a scanner (or a malicious scanned repo's
    # tooling) cannot exfiltrate the server credential from the child
    # environment. VULNORA_SCAN_ROOTS is passed through so the CLI's
    # own path checks (if any) see the same roots.
    env = {k: v for k, v in os.environ.items()
           if k not in ("VULNORA_API_TOKEN",)}
    env["PATH"] = str(REPO / "tools") + ":" + env.get("PATH", "")
    env["PYTHONPATH"] = str(REPO / "cli")
    proc = subprocess.Popen(
        _prlimit_prefix() + [sys.executable, "-u", "-m", "vulnora_cli", "scan", str(target)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=REPO, env=env, start_new_session=True)
    if job_id is not None:
        scan_jobs.JOBS.register_process(job_id, proc.pid)
    stdout_chars = 0
    stdout_dropped = 0
    stdout_parts: list[str] = []

    def _reader() -> None:
        nonlocal stdout_chars, stdout_dropped
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if stdout_chars < MAX_SCAN_STDOUT_CHARS:
                    keep = line[:MAX_SCAN_STDOUT_CHARS - stdout_chars]
                    stdout_parts.append(keep)
                    stdout_chars += len(keep)
                    stdout_dropped += len(line) - len(keep)
                else:
                    stdout_dropped += len(line)
                try:
                    line_cb(line)
                except Exception:
                    # A bad progress consumer must never kill the scan.
                    pass
        except Exception:
            pass

    reader = threading.Thread(target=_reader, daemon=True,
                              name="vulnora-scan-stdout-reader")
    reader.start()
    timed_out = False
    cancelled = False
    returncode: int | None = None
    started = time.monotonic()
    try:
        while True:
            if job_id is not None and scan_jobs.JOBS.is_cancel_requested(job_id):
                cancelled = True
                _terminate_process_group(proc)
                try:
                    returncode = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    returncode = None
                break
            try:
                returncode = proc.wait(timeout=0.5)
                # L1: a cancel can land while wait() is blocked —
                # cancel() SIGTERMs the process group, so wait()
                # returns rc -15 before the loop-top cancel check
                # runs again. Re-check here, before classifying the
                # return code, so a cancelled scan is reported
                # cancelled, not failed.
                if job_id is not None and scan_jobs.JOBS.is_cancel_requested(job_id):
                    cancelled = True
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() - started >= _SCAN_TIMEOUT_S:
                    timed_out = True
                    # Terminate the whole process group (the CLI + its
                    # scanner children), then escalate if it does not
                    # die promptly.
                    _terminate_process_group(proc)
                    try:
                        returncode = proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        returncode = None
                    break
    finally:
        if job_id is not None:
            scan_jobs.JOBS.unregister_process(job_id)
    reader.join(timeout=10)
    stderr = ""
    try:
        if proc.stderr is not None:
            # Bounded read: at most the cap + 1 chars, so a scanner
            # that floods stderr cannot block or bloat the server.
            stderr = proc.stderr.read(MAX_SCAN_STDERR_CHARS + 1)
            if len(stderr) > MAX_SCAN_STDERR_CHARS:
                stderr = stderr[:MAX_SCAN_STDERR_CHARS]
    except Exception:
        pass
    if stdout_dropped:
        logger.warning("scan job %s: dropped %d stdout chars past the %d-char cap",
                       job_id, stdout_dropped, MAX_SCAN_STDOUT_CHARS)
    return returncode, "".join(stdout_parts), stderr, timed_out, cancelled


def _cleanup_scan_tmp(target: Path) -> None:
    """Best-effort cleanup of the scan's project-local temp dir
    (Phase 9 §9). Scanner reports live in per-scanner
    TemporaryDirectory subdirs under the pre-flight-chosen temp dir,
    which the CLI removes itself; the fallback ``<target>/.vulnora/tmp``
    can still be left behind when a scan is killed mid-run. Remove it
    ONLY when it is not a symlink and every entry inside is a
    ``tmp*``-named directory (exactly what TemporaryDirectory
    creates) — anything else is user data and is left alone, logged.
    Runs on success AND failure AND cancellation."""
    tmpdir = target / ".vulnora" / "tmp"
    try:
        if not tmpdir.is_dir() or tmpdir.is_symlink():
            return
        entries = list(tmpdir.iterdir())
        if all(e.is_dir() and not e.is_symlink() and e.name.startswith("tmp")
               for e in entries):
            shutil.rmtree(tmpdir)
    except OSError as exc:
        logger.warning("could not clean scan temp dir %s: %s", tmpdir, exc)


def _run_scan_job(job_id: str, target_raw: str) -> None:
    """Background-thread worker for one scan job (see scan_jobs.py).

    Runs the CLI streaming, then imports the exact assessment file
    the scan wrote — the same import the old synchronous endpoint
    did, with the same rules: exit 0 = completed, exit 3 = PARTIAL
    (assessment stored with its scanner failure information, never
    presented as a clean scan), any other non-zero exit = failed with
    no assessment. A cancelled or timed-out scan is failed/cancelled
    with no assessment, even if the CLI wrote a file first. The job
    dict is the only shared state; every update goes through the
    registry."""
    jobs = scan_jobs.JOBS
    jobs.update(job_id, status="running", stage="starting",
                started_at=datetime.now(timezone.utc).isoformat())
    # TOCTOU re-validation (§6): the target was validated when the job
    # was created, but roots, symlinks and the directory itself can
    # change before this worker runs. Re-validate the RESOLVED path
    # here, immediately before executing — a target that is no longer
    # permitted fails the job instead of being scanned. This closes
    # the config-change / symlink-swap window between POST and
    # execution; it does NOT close a swap during the scan itself
    # (that needs the isolation workstream's sandbox — see
    # docs/THREAT-MODEL.md).
    try:
        target = _check_target(target_raw)
    except HTTPException as exc:
        jobs.finish(job_id, "failed",
                    error=f"scan target no longer permitted: {exc.detail}")
        return
    if jobs.is_cancel_requested(job_id):
        jobs.finish(job_id, "cancelled", error="scan cancelled before it started")
        return
    try:
        before = {p.name for p in (target / ".vulnora" / "assessments").glob("*.json")} \
            if (target / ".vulnora" / "assessments").exists() else set()

        def on_line(line: str) -> None:
            if not line.startswith(PROGRESS_PREFIX):
                return
            try:
                event = json.loads(line[len(PROGRESS_PREFIX):])
            except (json.JSONDecodeError, ValueError):
                return
            if not isinstance(event, dict):
                return
            if event.get("kind") == "plan":
                scanners = event.get("scanners")
                if isinstance(scanners, list):
                    jobs.set_scanners_planned(
                        job_id, [str(s) for s in scanners])
                    jobs.update(job_id, stage="scanning")
            elif event.get("kind") == "scanner":
                jobs.set_scanner(job_id, event)

        returncode, stdout, stderr, timed_out, cancelled = \
            _run_cli_streaming(target, on_line, job_id=job_id)
        jobs.update(job_id, log=redact_text(stdout[-2000:]))
        # L1 (defence in depth, same re-check as in
        # _run_cli_streaming): a cancel that landed as the CLI exited
        # must still win over the return-code classification below —
        # a nonzero rc from a SIGTERMed CLI is a cancellation, not a
        # scan failure.
        if jobs.is_cancel_requested(job_id):
            cancelled = True
        if cancelled:
            jobs.finish(job_id, "cancelled",
                        error="scan cancelled by user; no assessment imported")
            return
        if timed_out:
            jobs.finish(job_id, "failed",
                        error=f"scan timed out after {_SCAN_TIMEOUT_S}s; "
                              "still-running scanners were terminated")
            return
        # Phase 2 exit codes: 0 = all scanners ok; 3 = assessment
        # completed but one or more scanners failed. Exit 3 is a PARTIAL
        # success — the assessment is imported and returned with its
        # scanner failure information, never presented as a clean scan.
        # Any other non-zero code (e.g. 2 = unusable environment) is a
        # real failure with no assessment to import.
        if returncode not in (0, 3):
            jobs.finish(job_id, "failed",
                        error=f"scan failed: {redact_text(stderr[-500:])}")
            return
        # A cancellation that landed after the CLI exited but before
        # the import must still win: importing now would present a
        # cancelled scan's output as a result.
        if jobs.is_cancel_requested(job_id):
            jobs.finish(job_id, "cancelled",
                        error="scan cancelled before import; no assessment imported")
            return
        # Import the exact file this scan wrote (new files only), not the
        # newest file by mtime — the old behaviour was plantable/racy.
        # F4 (Phase 8 review): there is NO fallback to the newest old
        # file. The CLI writes a fresh assessment file on every exit
        # 0/3, so no new file means this scan produced nothing — and
        # importing a stale assessment and reporting it as this scan's
        # result would be a phantom success.
        jobs.update(job_id, stage="importing")
        adir = target / ".vulnora" / "assessments"
        after = sorted(adir.glob("*.json"), key=lambda p: p.stat().st_mtime) if adir.exists() else []
        new = [p for p in after if p.name not in before]
        if not new:
            jobs.finish(job_id, "failed", error="scan produced no assessment")
            return
        newest = new[-1]
        if newest.stat().st_size > MAX_ASSESSMENT_BYTES:
            jobs.finish(job_id, "failed",
                        error="scan produced an assessment larger than the "
                              f"{MAX_ASSESSMENT_BYTES}-byte import cap; not imported")
            return
        data = _validate_assessment(json.loads(newest.read_text()))
        sync = store.save_assessment(data)
        jobs.apply_scanner_details(job_id, data.get("scanner_details") or {})
        jobs.finish(job_id, "partial" if returncode == 3 else "completed",
                    assessment_id=data["id"], summary=data["summary"],
                    scanner_status=data["scanner_status"],
                    project_name=data.get("project_name") or data.get("target", ""),
                    partial=returncode == 3,
                    incomplete_scanners=data.get("incomplete_scanners", []),
                    # Phase 8 Milestone 1: the projection-sync outcome is
                    # part of the job — a failed sync is visible here
                    # (and via history-consistency), never a silent
                    # success. The assessment itself is stored regardless.
                    projection_sync=sync)
    except Exception as exc:
        logger.exception("scan job %s failed", job_id)
        jobs.finish(job_id, "failed", error=f"scan job failed: {exc}")
    finally:
        # Temp cleanup on every outcome: success, failure, timeout,
        # cancellation, and unexpected exceptions alike.
        try:
            _cleanup_scan_tmp(target)
        except Exception:
            pass


def _unique_website_fields(pairs: list) -> dict:
    payload = dict(pairs)
    if len(payload) != len(pairs):
        raise ValueError("ambiguous website audit fields")
    return payload


async def _website_request_url(request: Request) -> str:
    # Parse AFTER auth (including CSRF), without a framework 422 that could
    # reflect a submitted URL, cookie or other body field. The ASGI middleware
    # caps even chunked request bodies; never swallow its body-limit exception.
    types = request.headers.getlist("content-type")
    if len(types) != 1 or types[0].partition(";")[0].strip().lower() != "application/json":
        raise HTTPException(400, "website audits require a JSON request body")
    # Enough for a fully JSON-escaped 4096-character ASCII URL. Stop reading
    # before decoding, including when the client did not send Content-Length.
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 32 * 1024:
            raise HTTPException(413, "website audit request is too large")
        body.extend(chunk)
    try:
        payload = json.loads(body, object_pairs_hook=_unique_website_fields)
    except (ValueError, RecursionError):
        raise HTTPException(400, "malformed website audit request") from None
    if not isinstance(payload, dict) or set(payload) != {"url", "authorized"}:
        raise HTTPException(400, "website audits require a URL and explicit authorization")
    if payload["authorized"] is not True:  # no strings, integers or truth coercion
        raise HTTPException(400, "confirm permission for this website audit")
    url = payload["url"]
    if not isinstance(url, str) or not 1 <= len(url) <= 4096:
        raise HTTPException(400, "invalid website audit URL")
    return url


def _audit_authorized_website(url: str) -> dict:
    # Don't load the website engine for repository-only operation.
    from vulnora_cli.website.audit import audit_website
    return audit_website(url, authorized=True)


@app.post("/api/website-audits", response_model=WebsiteAuditReport,
          dependencies=[Depends(auth_mod.require_auth)])
def run_website_audit(url: str = Depends(_website_request_url)):
    """Observe one authorized public page. Nothing is stored in repo history.

    This sync handler runs on a worker thread, leaving the async server free
    to answer other endpoints. Both modes share the existing non-queued slot.
    """
    if not scan_jobs.SCAN_LOCK.acquire(blocking=False):
        raise HTTPException(409, "another scan or website audit is already running")
    try:
        try:
            report = _audit_authorized_website(url)
        except ValueError:
            raise HTTPException(400, "website audit URL is not permitted") from None
        # Validate and project the report before framework serialization. An
        # internal error must not expose exception text or raw observation data.
        return WebsiteAuditReport.for_request(report, url)
    except HTTPException:
        raise
    except Exception:
        logger.error("website audit could not produce a report")
        raise HTTPException(500, "website audit could not produce a report") from None
    finally:
        scan_jobs.SCAN_LOCK.release()


@app.post("/api/scans", status_code=202)
def run_scan(req: ScanRequest, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Start a scan as a background job and return its id immediately.

    Phase 8 Milestone 3: this endpoint used to block until the CLI
    finished and return the assessment. It now returns 202
    ``{"job_id", "status", "stage", "path"}``; poll
    ``GET /api/scan-jobs/{job_id}`` for the stage, per-scanner state,
    and (when terminal) the assessment id. A second scan while one is
    running is 409 ``scan_already_running`` naming the running job —
    the single-scan semaphore is preserved, only the status code
    changed (429 → 409: this is a conflict with the running scan, not
    rate limiting). A bad path is still 400, before any job exists."""
    target = _check_target(req.path)
    # Disk-space pre-flight (Phase 9 §9): do not start a scan on a
    # disk that is effectively full. The floor is deliberately small
    # (10 MB) — it is a fail-fast for a full disk, not a capacity
    # plan; the CLI's own temp pre-flight (500 MB floor) is the
    # stricter gate for a real scan. 507, not 400: the request is
    # fine, the server cannot fulfil it right now.
    try:
        free = shutil.disk_usage(target).free
    except OSError as exc:
        return JSONResponse(content={"error": "disk_check_failed",
                                     "detail": f"could not check free space: {exc}"},
                            status_code=503)
    if free < MIN_FREE_BYTES:
        return JSONResponse(content={"error": "insufficient_disk_space",
                                     "detail": f"only {free} bytes free on the target "
                                               "filesystem; refusing to start a scan"},
                            status_code=507)
    try:
        job = scan_jobs.start_scan(str(target), _run_scan_job)
    except scan_jobs.ScanBusy as exc:
        detail = "a scan is already running"
        if exc.running_job_id:
            detail += f" (job {exc.running_job_id})"
        return JSONResponse(content={"error": "scan_already_running",
                                     "detail": detail,
                                     "job_id": exc.running_job_id},
                            status_code=409)
    return {"job_id": job["id"], "status": job["status"],
            "stage": job["stage"], "path": job["path"]}


@app.get("/api/scan-jobs")
def scan_jobs_list(_auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """All known scan jobs, newest first (capped at 50, in-memory —
    jobs do not survive a server restart; see scan_jobs.py)."""
    return scan_jobs.JOBS.list()


@app.delete("/api/scan-jobs/{job_id}")
def cancel_scan_job(job_id: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Cancel a running scan (Phase 9 §9). 202 ``{"job_id", "status":
    "cancelling"}`` while the worker terminates the CLI process group
    (SIGTERM, SIGKILL after a grace period) and reaps it; poll the
    job until its status is ``cancelled``. A cancelled scan imports
    no assessment. Unknown job: 404; already-terminal job: 409."""
    if not _JOBID_RE.match(job_id or ""):
        raise HTTPException(400, "invalid scan job id")
    job = scan_jobs.JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "scan job not found")
    if job["status"] not in ("queued", "running"):
        return JSONResponse(content={"error": "job_not_cancellable",
                                     "detail": f"job is already {job['status']}"},
                            status_code=409)
    if not scan_jobs.JOBS.cancel(job_id):
        return JSONResponse(content={"error": "job_not_cancellable",
                                     "detail": "job could not be cancelled"},
                            status_code=409)
    return JSONResponse(content={"job_id": job_id, "status": "cancelling"},
                        status_code=202)


@app.get("/api/scan-jobs/{job_id}")
def scan_job(job_id: str, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    if not _JOBID_RE.match(job_id or ""):
        raise HTTPException(400, "invalid scan job id")
    job = scan_jobs.JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "scan job not found")
    return job


@app.post("/api/assessments/{aid}/import")
def import_assessment(aid: str, req: ScanRequest, _auth: auth_mod.AuthContext = Depends(auth_mod.require_auth)):
    """Import an existing CLI assessment JSON (written by `vulnora scan`) into SQLite."""
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    target = _check_target(req.path)
    # H3: containment is checked against the RESOLVED project root,
    # never against the resolved assessments directory. The old check
    # resolved the assessments dir and then required the file to be
    # inside it — but when that dir is itself a symlink to another
    # project's assessments dir, resolving it makes the check pass
    # trivially and an import from another project succeeds. The
    # resolved file must be inside the resolved project root
    # (``target`` is already resolved by _check_target); a symlinked
    # .vulnora, assessments dir, or assessment file that points
    # outside the project now fails. This is the only
    # resolve-then-trust-containment pattern in this handler: the
    # file is built from the regex-validated ``aid`` (no separators),
    # and no other path here is resolved and then trusted.
    p = (target / ".vulnora" / "assessments" / f"{aid}.json").resolve()
    if not p.is_relative_to(target):
        raise HTTPException(400, "invalid assessment path")
    if not p.exists():
        raise HTTPException(404, "assessment file not found")
    if p.stat().st_size > MAX_ASSESSMENT_BYTES:
        raise HTTPException(400, "assessment file too large")
    data = _validate_assessment(json.loads(p.read_text()))
    sync = store.save_assessment(data)
    # Phase 8 Milestone 1: the projection-sync outcome is part of the
    # response -- a failed sync (corrupt history.json, a crash between
    # the history write and the projection write) is visible here as
    # {"status": "failed", ...} instead of a silent 200. The
    # assessment itself is stored regardless; the projection is
    # repairable via POST /api/projects/{id}/history-consistency.
    return {"id": data["id"], "summary": data["summary"],
            "projection_sync": sync}

