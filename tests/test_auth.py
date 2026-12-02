"""Phase 9 §5 tests: local API authentication.

Coverage: unauthenticated access to every protected route, invalid /
expired / revoked tokens, rotation, login rate limiting (and the
deliberate absence of a bearer lockout for ordinary use), HttpOnly
session cookies, CSRF, Origin validation, route coverage (static +
dynamic), the CLI auth contract, and dashboard session expiry.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import auth as auth_mod
import db as db_mod
import app as server_app
from fastapi.testclient import TestClient

REPO = Path(__file__).resolve().parents[1]
TOKEN = "vulnora_test_token_0123456789abcdef0123456789abcdef"

# (method, path) pairs that are intentionally public, with the reason
# each one may be reached without a credential. Everything else under
# /api must require auth; the static coverage test enforces that.
PUBLIC_ROUTES = {
    ("GET", "/api/health"),  # liveness only: no data, no state change
    ("GET", "/api/auth/status"),  # minimal boolean: is a credential configured
    ("POST", "/api/auth/login"),  # the credential-submission endpoint (rate-limited)
}


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(db_mod, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(tmp_path / "auth.json"))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    auth_mod.reset_rate_limiters()
    auth_mod.revoke_all_sessions()
    yield
    auth_mod.reset_rate_limiters()
    auth_mod.revoke_all_sessions()


@pytest.fixture()
def client():
    return TestClient(server_app.app, raise_server_exceptions=False)


@pytest.fixture()
def authed(client):
    return client, {"Authorization": f"Bearer {TOKEN}"}


def _dummy_path(path: str) -> str:
    return (path.replace("{aid}", "0" * 12).replace("{fid}", "0" * 16)
            .replace("{project_id}", "0" * 64).replace("{job_id}", "0" * 12))


def _body_for(method: str, path: str):
    if method == "POST" and path == "/api/scans":
        return {"path": "/tmp"}
    if method == "POST" and path.endswith("/history-consistency"):
        return {}
    if method == "PATCH" and path.endswith("/status"):
        return {"status": "open"}
    if method == "PATCH" and path.endswith("/remediation-state"):
        return {"state": "not_started"}
    if method == "POST" and path.endswith("/import"):
        return {"path": "/tmp"}
    return None


# --- Route coverage ---------------------------------------------------------

def test_route_coverage_static():
    """Every /api route is either protected by require_auth or listed
    in PUBLIC_ROUTES with a justification. A new route added without
    auth fails this test by construction."""
    from fastapi.routing import APIRoute

    for route in server_app.app.routes:
        if not isinstance(route, APIRoute):
            continue
        for method in sorted(route.methods or ()):
            if method == "HEAD":
                continue
            key = (method, route.path)
            # Dependencies live in two places: decorator-level
            # (route.dependencies) and parameter-level Depends(...)
            # (route.dependant.dependencies). Both count.
            declared = list(route.dependencies) + list(
                getattr(route, "dependant", None).dependencies or [])
            protected = any(
                getattr(dep, "dependency", None) is auth_mod.require_auth
                or getattr(dep, "call", None) is auth_mod.require_auth
                for dep in declared)
            if key in PUBLIC_ROUTES:
                assert not protected, f"{key} is public but also has require_auth"
            else:
                assert route.path.startswith("/api"), f"non-/api route {key}"
                assert protected, f"{key} is NOT protected by require_auth"


def test_unauthenticated_every_protected_route_returns_401(client):
    """Dynamic companion to the static test: no credential, no data —
    for every protected route, with dummy ids and a plausible body."""
    from fastapi.routing import APIRoute

    checked = 0
    for route in server_app.app.routes:
        if not isinstance(route, APIRoute):
            continue
        for method in sorted(route.methods or ()):
            if method == "HEAD" or (method, route.path) in PUBLIC_ROUTES:
                continue
            body = _body_for(method, route.path)
            resp = client.request(method, _dummy_path(route.path),
                                  json=body) if body is not None else \
                client.request(method, _dummy_path(route.path))
            assert resp.status_code == 401, \
                f"{method} {route.path} -> {resp.status_code} (expected 401): {resp.text[:200]}"
            checked += 1
    assert checked >= 17, f"only {checked} protected routes checked"


def test_public_endpoints_reachable_without_auth(client):
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/auth/status").status_code == 200
    assert client.get("/api/auth/status").json() == {"auth_configured": True}
    # Login with no body reaches validation (422), not auth (401):
    # it is public by design.
    assert client.post("/api/auth/login", json={}).status_code == 422
    # No unauthenticated route inventory: docs / OpenAPI are disabled.
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/redoc").status_code == 404
    # No trailing-slash redirect bypass: canonical path only.
    assert client.get("/api/assessments/").status_code == 404


def test_bad_host_rejected(client):
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400
    assert client.get("/api/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200


# --- Bearer tokens ----------------------------------------------------------

def test_invalid_token_401(authed):
    client, _ = authed
    assert client.get("/api/assessments",
                      headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/api/assessments",
                      headers={"Authorization": "Bearer"}).status_code == 401
    assert client.get("/api/assessments",
                      headers={"Authorization": "Basic abc"}).status_code == 401
    assert client.get("/api/assessments",
                      headers={"Authorization": f"Bearer {TOKEN} "}).status_code == 200


def test_token_in_query_string_does_not_authenticate(client):
    resp = client.get(f"/api/assessments?token={TOKEN}")
    assert resp.status_code == 401
    # And the token is never echoed back in an error body.
    assert TOKEN not in resp.text


def test_error_body_never_echoes_token(client):
    bad = "vulnora_test_token_0123456789abcdef0123456789abcdef"
    resp = client.get("/api/assessments",
                      headers={"Authorization": f"Bearer {bad}xxxx"})
    assert resp.status_code == 401
    assert "xxxx" not in resp.text and bad not in resp.text


def test_expired_file_token_401(client, monkeypatch, tmp_path):
    """A token created with an expiry in the past fails closed."""
    monkeypatch.delenv("VULNORA_API_TOKEN")
    auth_file = tmp_path / "auth.json"
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(auth_file))
    expired = auth_mod.create_token(expires_in_seconds=-60, path=auth_file)
    assert client.get("/api/assessments",
                      headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    valid = auth_mod.create_token(expires_in_seconds=3600, path=auth_file)
    assert client.get("/api/assessments",
                      headers={"Authorization": f"Bearer {valid}"}).status_code == 200


def test_token_file_stores_hash_not_plaintext(tmp_path):
    auth_file = tmp_path / "auth.json"
    token = auth_mod.create_token(path=auth_file)
    raw = auth_file.read_text()
    assert token not in raw
    assert hashlib.sha256(token.encode()).hexdigest() in raw
    assert (auth_file.stat().st_mode & 0o777) == 0o600


def test_rotation_old_stops_new_works(client, monkeypatch, tmp_path):
    monkeypatch.delenv("VULNORA_API_TOKEN")
    auth_file = tmp_path / "auth.json"
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(auth_file))
    old = auth_mod.create_token(path=auth_file)
    headers = {"Authorization": f"Bearer {old}"}
    assert client.get("/api/assessments", headers=headers).status_code == 200
    resp = client.post("/api/auth/rotate", headers=headers)
    assert resp.status_code == 200, resp.text
    new = resp.json()["token"]
    assert new != old
    assert client.get("/api/assessments", headers=headers).status_code == 401
    assert client.get("/api/assessments",
                      headers={"Authorization": f"Bearer {new}"}).status_code == 200


def test_revocation_old_token_stops_working(client, monkeypatch, tmp_path):
    monkeypatch.delenv("VULNORA_API_TOKEN")
    auth_file = tmp_path / "auth.json"
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(auth_file))
    token = auth_mod.create_token(path=auth_file)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/assessments", headers=headers).status_code == 200
    assert client.post("/api/auth/revoke", headers=headers).status_code == 200
    assert client.get("/api/assessments", headers=headers).status_code == 401
    # Recovery path: a restart mints a fresh token (ensure_token_file).
    fresh, created = auth_mod.ensure_token_file(path=auth_file)
    assert created and fresh
    assert client.get("/api/assessments",
                      headers={"Authorization": f"Bearer {fresh}"}).status_code == 200


def test_env_managed_token_rotation_and_revocation_are_409(authed):
    client, headers = authed
    assert client.post("/api/auth/rotate", headers=headers).status_code == 409
    assert client.post("/api/auth/revoke", headers=headers).status_code == 409
    # ... and the env token still works afterwards.
    assert client.get("/api/assessments", headers=headers).status_code == 200


def test_login_with_no_token_configured_401(client, monkeypatch, tmp_path):
    monkeypatch.delenv("VULNORA_API_TOKEN")
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(tmp_path / "missing" / "auth.json"))
    assert client.get("/api/auth/status").json() == {"auth_configured": False}
    assert client.post("/api/auth/login", json={"token": TOKEN}).status_code == 401


# --- Rate limiting ----------------------------------------------------------

def test_login_rate_limit_429(client):
    for _ in range(10):
        assert client.post("/api/auth/login", json={"token": "wrong"}).status_code == 401
    resp = client.post("/api/auth/login", json={"token": "wrong"})
    assert resp.status_code == 429, resp.text
    assert resp.headers.get("Retry-After") == "60"
    # M1: the limit counts failures only. A correct token is verified
    # BEFORE the limiter is consulted, so it still succeeds inside
    # the window — previously this assertion was 429 (a burst of
    # wrong guesses locked the legitimate user out, contradicting
    # the "never lock out" rationale). Wrong tokens stay limited.
    assert client.post("/api/auth/login", json={"token": TOKEN}).status_code == 200
    assert client.post("/api/auth/login", json={"token": "wrong"}).status_code == 429


def test_correct_login_succeeds_after_repeated_failed_logins(client):
    """M1 (reviewer repro): 10 wrong logins, then the correct token
    immediately after, succeeds instead of 429."""
    for _ in range(10):
        assert client.post("/api/auth/login", json={"token": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"token": TOKEN}).status_code == 200


def test_correct_bearer_succeeds_after_sustained_bearer_failures(client):
    """M1 (reviewer repro): 55 wrong bearer attempts, then the
    correct token immediately after, succeeds instead of 429 — while
    further wrong tokens are still rate-limited (guessing stays slow)."""
    for _ in range(55):
        client.get("/api/assessments", headers={"Authorization": "Bearer wrong"})
    assert client.get("/api/assessments",
                      headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert client.get("/api/assessments",
                      headers={"Authorization": "Bearer wrong"}).status_code == 429


def test_a_handful_of_bearer_failures_does_not_lock_out_legitimate_use(authed):
    client, headers = authed
    for _ in range(5):
        assert client.get("/api/assessments",
                          headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/api/assessments", headers=headers).status_code == 200


def test_sustained_bearer_failures_rate_limited(client):
    for _ in range(50):
        client.get("/api/assessments", headers={"Authorization": "Bearer wrong"})
    resp = client.get("/api/assessments", headers={"Authorization": "Bearer wrong"})
    assert resp.status_code == 429, resp.text


# --- Dashboard sessions + CSRF ----------------------------------------------

def _login(client):
    resp = client.post("/api/auth/login", json={"token": TOKEN})
    assert resp.status_code == 200, resp.text
    return resp


def test_login_sets_httponly_session_cookie(client):
    resp = _login(client)
    set_cookie = resp.headers.get("set-cookie", "")
    assert "vulnora_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie
    assert "Path=/api" in set_cookie
    # The bearer token itself never travels in a cookie.
    assert TOKEN not in set_cookie
    assert resp.json()["csrf_token"]
    assert resp.json()["expires_at"]


def test_session_cookie_authenticates_gets(client):
    _login(client)
    assert client.get("/api/assessments").status_code == 200
    assert client.get("/api/scan-jobs").status_code == 200


def test_csrf_required_for_state_changing_session_requests(client):
    resp = _login(client)
    csrf = resp.json()["csrf_token"]
    # No CSRF header -> 403.
    assert client.post("/api/auth/logout").status_code == 403
    # Wrong CSRF header -> 403.
    assert client.post("/api/auth/logout",
                       headers={"X-Vulnora-CSRF": "wrong"}).status_code == 403
    # Correct CSRF header -> 200, and the session is gone afterwards.
    assert client.post("/api/auth/logout",
                       headers={"X-Vulnora-CSRF": csrf}).status_code == 200
    assert client.get("/api/assessments").status_code == 401


def test_csrf_not_required_for_bearer_requests(authed):
    client, headers = authed
    # A bearer caller needs no CSRF header on a state-changing request.
    assert client.post("/api/auth/logout", headers=headers).status_code == 200


def test_bearer_takes_precedence_over_session(client):
    """An Authorization header is the whole answer: a bad bearer is
    401 even when a valid session cookie is also present, and a valid
    bearer succeeds even with a bad CSRF header on the cookie path."""
    resp = _login(client)
    csrf = resp.json()["csrf_token"]
    assert client.post("/api/auth/logout",
                       headers={"Authorization": "Bearer wrong",
                                "X-Vulnora-CSRF": csrf}).status_code == 401
    assert client.post("/api/auth/logout",
                       headers={"Authorization": f"Bearer {TOKEN}",
                                "X-Vulnora-CSRF": "wrong"}).status_code == 200


def test_origin_validation_for_session_requests(client):
    resp = _login(client)
    csrf = resp.json()["csrf_token"]
    evil = {"X-Vulnora-CSRF": csrf, "Origin": "https://evil.example"}
    assert client.post("/api/auth/logout", headers=evil).status_code == 403
    ok = {"X-Vulnora-CSRF": csrf, "Origin": "http://127.0.0.1:5173"}
    assert client.post("/api/auth/logout", headers=ok).status_code == 200


def test_session_expiry_returns_401_session_expired(client):
    resp = _login(client)
    session_id = client.cookies.get("vulnora_session")
    assert session_id
    # Expire the stored session directly (the 12 h TTL is not
    # waitable in a test); the server must report session_expired.
    key = hashlib.sha256(session_id.encode()).hexdigest()
    auth_mod._SESSIONS[key]["expires_at"] = "2000-01-01T00:00:00+00:00"
    resp = client.get("/api/assessments")
    assert resp.status_code == 401, resp.text
    assert resp.json()["detail"].startswith("session invalid or expired")


def test_logout_revokes_session(client):
    _login(client)
    csrf = client.post("/api/auth/login", json={"token": TOKEN}).json()["csrf_token"]
    assert client.post("/api/auth/logout",
                       headers={"X-Vulnora-CSRF": csrf}).status_code == 200
    assert client.get("/api/assessments").status_code == 401


# --- CLI auth contract ------------------------------------------------------

def test_cli_auth_headers_from_env(monkeypatch):
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    assert auth_mod.auth_headers_from_env() == {"Authorization": f"Bearer {TOKEN}"}
    monkeypatch.delenv("VULNORA_API_TOKEN")
    with pytest.raises(RuntimeError):
        auth_mod.auth_headers_from_env()


def test_cli_bearer_header_authenticates_api_calls(client, monkeypatch):
    """The CLI's contract: VULNORA_API_TOKEN -> Authorization: Bearer.
    Exercised end to end through the HTTP layer (no live server)."""
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    headers = auth_mod.auth_headers_from_env()
    assert client.get("/api/scan-jobs", headers=headers).status_code == 200
    assert client.get("/api/scan-jobs").status_code == 401
