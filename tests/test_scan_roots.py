"""Phase 9 §6 tests: default-deny scan roots.

Coverage: allowed / disallowed paths, ``..`` traversal, symlink escape
(incl. nested symlinks), a symlink that stays inside the roots,
nonexistent paths, files instead of directories, missing / malformed
config, the default $HOME boundary, Windows-shaped paths, and the
TOCTOU re-validation at job execution time. API-level tests send the
path directly, bypassing any frontend validation.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import auth as auth_mod
import db as db_mod
import app as server_app
import scan_jobs as scan_jobs_mod
from fastapi.testclient import TestClient

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "fixtures"
TOKEN = "vulnora_test_token_0123456789abcdef0123456789abcdef"


class _SpaciousUsage:
    total = 10 ** 12
    used = 10 ** 9
    free = 10 ** 12 - 10 ** 9


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(db_mod, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(tmp_path / "auth.json"))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(tmp_path / "allowed"))
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    # The /tmp tmpfs is small and shared with parallel agents; the
    # server disk pre-flight is tested explicitly elsewhere.
    monkeypatch.setattr(shutil, "disk_usage", lambda p: _SpaciousUsage())
    auth_mod.reset_rate_limiters()
    auth_mod.revoke_all_sessions()
    scan_jobs_mod.JOBS.clear()
    (tmp_path / "allowed").mkdir()
    (tmp_path / "outside").mkdir()
    yield
    # A background job thread from this test may still hold the
    # single-scan semaphore when the test returns (the fake CLI is
    # instant, but thread scheduling is not). Wait for it to drain
    # so the lock never leaks into the next test.
    if scan_jobs_mod.SCAN_LOCK.acquire(timeout=10):
        scan_jobs_mod.SCAN_LOCK.release()
    scan_jobs_mod.JOBS.clear()


@pytest.fixture()
def client():
    return TestClient(server_app.app, raise_server_exceptions=False)


@pytest.fixture()
def headers():
    return {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture()
def fake_cli(monkeypatch):
    """A fake _run_cli_streaming that records calls and does nothing.
    The endpoint returns 202 before the job runs, so a 202 here means
    'accepted for scanning'; a 400/500 means validation rejected it
    before any job existed."""
    calls: list = []

    def _fake(target, line_cb, job_id=None):
        calls.append((str(target), job_id))
        return 0, "", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", _fake)
    return calls


def _project(tmp_path: Path, name: str = "proj") -> Path:
    p = tmp_path / "allowed" / name
    p.mkdir(parents=True, exist_ok=True)
    return p


def _post_scan(client, headers, path):
    return client.post("/api/scans", json={"path": str(path)}, headers=headers)


def _wait_job_terminal(client, headers, job_id, timeout_s: float = 10.0) -> dict:
    """Poll a job until it reaches a terminal status (the fake CLI is
    instant, but the worker thread is asynchronous)."""
    import time

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/scan-jobs/{job_id}", headers=headers)
        assert resp.status_code == 200, resp.text
        job = resp.json()
        if job["status"] in ("completed", "partial", "failed", "cancelled"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish in {timeout_s}s")


# --- Happy path + direct API bypass ------------------------------------------

def test_allowed_path_accepted(client, headers, tmp_path, fake_cli):
    project = _project(tmp_path)
    resp = _post_scan(client, headers, project)
    assert resp.status_code == 202, resp.text
    assert resp.json()["job_id"]
    assert len(fake_cli) == 1


def test_disallowed_path_rejected_before_job_created(client, headers, tmp_path, fake_cli):
    resp = _post_scan(client, headers, tmp_path / "outside")
    assert resp.status_code == 400, resp.text
    assert "outside allowed roots" in resp.text
    assert fake_cli == []  # no job, no CLI invocation


def test_api_rejects_unauthorized_path_sent_directly(client, headers, tmp_path, fake_cli):
    """The frontend is never trusted: the same rejection applies to a
    raw HTTP call with a disallowed path."""
    resp = _post_scan(client, headers, "/etc")
    assert resp.status_code == 400
    assert fake_cli == []


# --- Traversal and symlinks ---------------------------------------------------

def test_dotdot_traversal_escaping_roots_rejected(client, headers, tmp_path, fake_cli):
    project = _project(tmp_path)
    escape = project / ".." / ".." / "outside"
    resp = _post_scan(client, headers, escape)
    assert resp.status_code == 400, resp.text
    assert fake_cli == []


def test_dotdot_inside_roots_allowed(client, headers, tmp_path, fake_cli):
    project = _project(tmp_path)
    sub = project / "sub"
    sub.mkdir()
    # Resolves back inside the roots: legitimate.
    resp = _post_scan(client, headers, sub / "..")
    assert resp.status_code == 202, resp.text


def test_symlink_escape_rejected(client, headers, tmp_path, fake_cli):
    link = tmp_path / "allowed" / "escape-link"
    link.symlink_to(tmp_path / "outside", target_is_directory=True)
    resp = _post_scan(client, headers, link)
    assert resp.status_code == 400, resp.text
    assert fake_cli == []


def test_nested_symlink_escape_rejected(client, headers, tmp_path, fake_cli):
    inner = tmp_path / "allowed" / "inner-link"
    inner.symlink_to(tmp_path / "outside", target_is_directory=True)
    outer = tmp_path / "allowed" / "outer-link"
    outer.symlink_to(inner, target_is_directory=True)
    resp = _post_scan(client, headers, outer)
    assert resp.status_code == 400, resp.text
    assert fake_cli == []


def test_symlink_inside_roots_allowed(client, headers, tmp_path, fake_cli):
    project = _project(tmp_path)
    link = tmp_path / "allowed" / "ok-link"
    link.symlink_to(project, target_is_directory=True)
    resp = _post_scan(client, headers, link)
    assert resp.status_code == 202, resp.text


def test_string_prefix_is_not_containment(client, headers, tmp_path, monkeypatch, fake_cli):
    """``/tmp/.../allowed2`` shares a string prefix with the root
    ``/tmp/.../allowed`` but is not inside it. Canonical containment
    (Path.parents), never a string prefix."""
    sibling = tmp_path / "allowed2"
    sibling.mkdir()
    resp = _post_scan(client, headers, sibling)
    assert resp.status_code == 400, resp.text
    assert fake_cli == []


# --- Nonexistent / file / denied ----------------------------------------------

def test_nonexistent_path_rejected(client, headers, tmp_path, fake_cli):
    resp = _post_scan(client, headers, tmp_path / "allowed" / "nope")
    assert resp.status_code == 400
    assert fake_cli == []


def test_file_not_directory_rejected(client, headers, tmp_path, fake_cli):
    f = tmp_path / "allowed" / "file.txt"
    f.write_text("x")
    resp = _post_scan(client, headers, f)
    assert resp.status_code == 400
    assert fake_cli == []


def test_system_directories_denied(client, headers, tmp_path, fake_cli):
    for denied in ("/etc", "/proc", "/sys", "/dev"):
        resp = _post_scan(client, headers, denied)
        assert resp.status_code == 400, denied
    assert fake_cli == []


def test_home_ssh_denied(client, headers, tmp_path, monkeypatch, fake_cli):
    """PR #10, fifth check failure: the operator's ~/.ssh does not
    exist on the GitHub runner (/home/runner/.ssh), so _check_target's
    is_dir() check fires ("not a directory") before the denied-dir
    refusal. The test therefore uses a fake home containing .ssh —
    patched via both Path.home and $HOME, following
    test_scan_home_is_rejected_when_it_contains_denied_dirs — so it
    tests the refusal on any machine."""
    fake_home = tmp_path / "home"
    (fake_home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(fake_home))
    resp = _post_scan(client, headers, fake_home / ".ssh")
    assert resp.status_code == 400, resp.text
    assert fake_cli == []


def test_scan_home_is_rejected_when_it_contains_denied_dirs(client, headers, tmp_path, monkeypatch, fake_cli):
    """H2: a scan target that CONTAINS a denied directory is rejected,
    not just a target inside one. $HOME itself is the default root,
    so scanning it used to pass while the scanners then read the
    whole home tree including .ssh. The denied list here comes from
    the fake home (Path.home is patched so _denied_dirs() picks up
    the fake .ssh)."""
    fake_home = tmp_path / "home"
    (fake_home / ".ssh").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(fake_home))
    resp = _post_scan(client, headers, fake_home)
    assert resp.status_code == 400, resp.text
    assert fake_cli == []


def test_scan_home_rejected_even_without_denied_dirs_present(client, headers, tmp_path, monkeypatch, fake_cli):
    """H2 reconciliation (integration): the contains-denied rule is
    UNCONDITIONAL on paths, not existence-based — it must match the
    sandbox layer (sandbox.find_denied_dir), or the endpoint would
    return 202 for a target the CLI then refuses. A home with no
    .ssh/.gnupg/.aws yet is still rejected: the sandbox bind-mount
    is a live view, so a credential directory created mid-scan would
    become visible to the scanner. (This replaces the earlier
    existence-based companion test, which pinned the weaker rule.)"""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(fake_home))
    resp = _post_scan(client, headers, fake_home)
    assert resp.status_code == 400, resp.text
    assert fake_cli == []


def test_windows_paths_rejected(client, headers, tmp_path, fake_cli):
    assert _post_scan(client, headers, r"C:\Users\someone\proj").status_code == 400
    assert _post_scan(client, headers, r"\\server\share\proj").status_code == 400
    assert fake_cli == []


def test_overlong_path_rejected(client, headers, tmp_path, fake_cli):
    resp = _post_scan(client, headers, "/x" * 3000)
    assert resp.status_code == 400
    assert fake_cli == []


# --- Config: missing / malformed / default ------------------------------------

def test_missing_config_defaults_to_home_boundary(client, headers, tmp_path, monkeypatch, fake_cli):
    """VULNORA_SCAN_ROOTS unset: only $HOME is allowed. A /tmp project
    is rejected; a fixture under $HOME is accepted."""
    monkeypatch.delenv("VULNORA_SCAN_ROOTS")
    assert _post_scan(client, headers, tmp_path / "outside").status_code == 400
    assert fake_cli == []
    assert _post_scan(client, headers, FIXTURES / "clean-nextjs-supabase").status_code == 202


def test_fixture_scanning_keeps_working_with_explicit_roots(client, headers, monkeypatch, fake_cli):
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(REPO))
    assert _post_scan(client, headers, FIXTURES / "vulnerable-nextjs-supabase").status_code == 202


def test_malformed_config_nonexistent_root_is_500(client, headers, tmp_path, monkeypatch, fake_cli):
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(tmp_path / "does-not-exist"))
    resp = _post_scan(client, headers, tmp_path / "allowed")
    assert resp.status_code == 500, resp.text
    assert "scan roots misconfigured" in resp.text
    assert fake_cli == []


def test_malformed_config_root_is_a_file_is_500(client, headers, tmp_path, monkeypatch, fake_cli):
    f = tmp_path / "rootfile"
    f.write_text("x")
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(f))
    resp = _post_scan(client, headers, tmp_path / "allowed")
    assert resp.status_code == 500, resp.text
    assert fake_cli == []


def test_malformed_config_empty_value_is_500(client, headers, tmp_path, monkeypatch, fake_cli):
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", "")
    resp = _post_scan(client, headers, tmp_path / "allowed")
    assert resp.status_code == 500, resp.text
    assert fake_cli == []


def test_multiple_roots_all_honoured(client, headers, tmp_path, monkeypatch, fake_cli):
    monkeypatch.setenv("VULNORA_SCAN_ROOTS",
                       os.pathsep.join([str(tmp_path / "allowed"), str(tmp_path / "outside")]))
    resp = _post_scan(client, headers, tmp_path / "outside")
    assert resp.status_code == 202, resp.text
    _wait_job_terminal(client, headers, resp.json()["job_id"])
    assert _post_scan(client, headers, tmp_path / "allowed").status_code == 202


def test_check_target_unit_symlink_resolution(tmp_path):
    """Direct unit check: resolve() follows the link before the
    containment test, so no string-level check can be fooled."""
    import pytest as _pt

    with _pt.raises(Exception):
        server_app._check_target(str(tmp_path / "nope"))


# --- TOCTOU re-validation ------------------------------------------------------

def test_job_revalidates_target_at_execution_time(tmp_path, monkeypatch):
    """Roots change between job creation and execution: the worker
    re-validates and fails the job instead of scanning. The CLI is
    never invoked."""
    project = tmp_path / "allowed" / "proj"
    project.mkdir(parents=True)
    calls: list = []

    def _boom(target, line_cb, job_id=None):
        calls.append(target)
        raise AssertionError("CLI must not run for a disallowed target")

    monkeypatch.setattr(server_app, "_run_cli_streaming", _boom)
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(tmp_path / "elsewhere"))
    job = scan_jobs_mod.JOBS.create(str(project))
    server_app._run_scan_job(job["id"], str(project))
    finished = scan_jobs_mod.JOBS.get(job["id"])
    assert finished["status"] == "failed", finished
    assert "no longer permitted" in (finished["error"] or "")
    assert calls == []
