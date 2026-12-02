"""Phase 9 §10 tests: GET /api/security-status (dashboard workstream).

The endpoint is additive and read-only: it reports the live
sandbox probe, the integrity-manifest state, the effective scan
roots, and auth configuration, all read from the backend — the
dashboard must never hardcode any of it. One small file, as the
dashboard workstream's only change outside web/.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import auth as auth_mod
import db as db_mod
import app as server_app
from fastapi.testclient import TestClient

TOKEN = "vulnora_test_token_0123456789abcdef0123456789abcdef"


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


def test_security_status_requires_auth(client):
    assert client.get("/api/security-status").status_code == 401


def test_security_status_reports_live_backend_state(client, tmp_path):
    resp = client.get("/api/security-status",
                      headers={"Authorization": f"Bearer {TOKEN}"})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["auth_configured"] is True
    # Effective roots come from the env allowlist, resolved.
    assert data["scan_roots"] == [str(tmp_path.resolve())]
    assert data["scan_roots_env_set"] is True
    assert data["scan_roots_error"] is None
    # Sandbox: the live probe result, with its shape — availability
    # itself is environment-dependent, so only the shape is asserted
    # here (the probe's pass/fail is covered by tests/test_isolation.py).
    sandbox = data["sandbox"]
    assert isinstance(sandbox["available"], bool)
    assert isinstance(sandbox["seccomp_available"], bool)
    assert isinstance(sandbox["unsafe_mode"], bool)
    assert isinstance(sandbox["reason"], str)
    # Integrity: manifest state from tools/checksums.json, not a
    # fresh hash check (that happens per scanner run, before exec).
    integrity = data["integrity"]
    assert integrity["manifest_present"] is True
    for name in ("gitleaks", "trivy", "osv-scanner", "semgrep"):
        assert integrity["scanners"][name]["status"] == "verified"
    # OSV/Trivy DB presence is reported as booleans, never assumed.
    assert isinstance(data["osv"]["offline_db_present"], bool)
    assert isinstance(data["trivy"]["db_present"], bool)


def test_security_status_misconfigured_roots_reported_not_hidden(client, monkeypatch, tmp_path):
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(tmp_path / "does-not-exist"))
    resp = client.get("/api/security-status",
                      headers={"Authorization": f"Bearer {TOKEN}"})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["scan_roots"] == []
    assert data["scan_roots_error"] is not None
    assert "does-not-exist" in data["scan_roots_error"]
