"""Phase 9 §9 tests: server scan-endpoint hardening.

Coverage: concurrent scans (409), oversized scanner output caps,
temp-storage exhaustion, cancellation + process cleanup (no orphaned
scanner processes), auth bypass on the scan endpoint, partial scans
staying partial, failed scans never becoming clean assessments,
request validation (body / path length), temp cleanup on success and
failure, and the assessment import cap.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import auth as auth_mod
import db as db_mod
import app as server_app
import scan_jobs as scan_jobs_mod
from fastapi.testclient import TestClient
from vulnora_cli.__main__ import PROGRESS_PREFIX
from vulnora_cli.history import project_id_for
from vulnora_cli.normalize import Confidence, Evidence, Finding, Provenance, Severity

REPO = Path(__file__).resolve().parents[1]
TOKEN = "vulnora_test_token_0123456789abcdef0123456789abcdef"
AID = "a1b2c3d4e5f6"


class _SpaciousUsage:
    total = 10 ** 12
    used = 10 ** 9
    free = 10 ** 12 - 10 ** 9


class _FullUsage:
    total = 10 ** 9
    used = 10 ** 9
    free = 1024


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(db_mod, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(tmp_path / "auth.json"))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setattr(shutil, "disk_usage", lambda p: _SpaciousUsage())
    auth_mod.reset_rate_limiters()
    auth_mod.revoke_all_sessions()
    scan_jobs_mod.JOBS.clear()
    yield
    if scan_jobs_mod.SCAN_LOCK.acquire(timeout=10):
        scan_jobs_mod.SCAN_LOCK.release()
    scan_jobs_mod.JOBS.clear()


@pytest.fixture()
def client():
    return TestClient(server_app.app, raise_server_exceptions=False)


@pytest.fixture()
def headers():
    return {"Authorization": f"Bearer {TOKEN}"}


def _wait_job(client, headers, job_id, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/scan-jobs/{job_id}", headers=headers)
        assert resp.status_code == 200, resp.text
        job = resp.json()
        if job["status"] in ("completed", "partial", "failed", "cancelled"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish in {timeout_s}s")


def _wait_job_status(client, headers, job_id, status: str, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        job = client.get(f"/api/scan-jobs/{job_id}", headers=headers).json()
        if job["status"] == status:
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} never reached {status}: {job}")


def _project(tmp_path: Path) -> Path:
    p = tmp_path / "proj"
    p.mkdir(parents=True, exist_ok=True)
    return p


def make_finding(rule: str = "RULE-1", severity: str = "high") -> dict:
    f = Finding.new(title=f"{rule}", description="test finding",
                    category="test", severity=Severity(severity),
                    confidence=Confidence.single_source, source_scanner="semgrep",
                    rule_id=rule, asset="app/page.ts",
                    evidence=[Evidence(file="app/page.ts", line=10, excerpt="x",
                                       scanner_rule_id=rule)],
                    provenance=Provenance.deterministic)
    d = f.model_dump(mode="json")
    d["status"] = "open"
    d["disposition"] = "open"
    return d


def make_assessment(project: Path, aid: str, findings: list[dict]) -> dict:
    by_sev = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("critical", "high", "medium", "low", "info")}
    return {"id": aid, "project": str(project), "project_name": project.name,
            "target": str(project), "created_at": "2026-12-01T00:00:00+00:00",
            "discovery": {}, "findings": findings,
            "scanner_status": {"semgrep": "ok"},
            "summary": {"total": len(findings), "by_severity": by_sev,
                        "by_scanner": {}},
            "project_id": project_id_for(project),
            "assessment_type": "repository", "scan_mode": "full",
            "previous_assessment_id": None}


def write_assessment(project: Path, data: dict) -> Path:
    d = project / ".vulnora" / "assessments"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{data['id']}.json"
    p.write_text(json.dumps(data))
    return p


def fake_cli_factory(project: Path, returncode: int = 0, findings: list[dict] | None = None,
                     block: threading.Event | None = None,
                     stdout: str = "", stderr: str = ""):
    """A fake _run_cli_streaming: optionally blocks, writes a real
    assessment file, returns the given exit code."""
    def _fake(target, line_cb, job_id=None):
        if block is not None:
            block.wait(timeout=30)
        if returncode in (0, 3):
            write_assessment(project, make_assessment(
                project, AID, findings if findings is not None else [make_finding()]))
        return returncode, stdout, stderr, False, False
    return _fake


# --- Concurrency ----------------------------------------------------------------

def test_concurrent_scan_attempts_second_is_409(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)
    release = threading.Event()
    monkeypatch.setattr(server_app, "_run_cli_streaming",
                        fake_cli_factory(project, block=release))
    first = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert first.status_code == 202, first.text
    job_id = first.json()["job_id"]
    _wait_job_status(client, headers, job_id, "running")
    second = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert second.status_code == 409, second.text
    assert second.json()["error"] == "scan_already_running"
    assert second.json()["job_id"] == job_id
    release.set()
    assert _wait_job(client, headers, job_id)["status"] == "completed"


# --- Output caps -----------------------------------------------------------------

class _HugeOutputProc:
    """Fake Popen whose stdout is ~1.8 MB and stderr ~5 MB: the server
    must cap what it accumulates, while still delivering progress."""

    pid = 424242

    def __init__(self, *args, **kwargs):
        plan = PROGRESS_PREFIX + json.dumps(
            {"kind": "plan", "scanners": ["semgrep"]}) + "\n"
        self.stdout = iter([plan, "x" * 600_000 + "\n", "y" * 600_000 + "\n",
                            "z" * 600_000 + "\n"])
        self.stderr = _HugeStderr()
        self.wait_calls = 0

    def wait(self, timeout=None):
        self.wait_calls += 1
        return 0


class _HugeStderr:
    def read(self, n=-1):
        return "e" * (n if n != -1 else 5_000_000)


def test_oversized_scanner_output_capped_not_unbounded(monkeypatch, tmp_path):
    seen: list = []
    monkeypatch.setattr(subprocess, "Popen", _HugeOutputProc)
    rc, stdout, stderr, timed_out, cancelled = server_app._run_cli_streaming(
        tmp_path, seen.append, job_id="testjob00001")
    assert rc == 0
    assert not timed_out and not cancelled
    assert len(stdout) == server_app.MAX_SCAN_STDOUT_CHARS
    assert len(stderr) == server_app.MAX_SCAN_STDERR_CHARS
    # Progress lines still flow past the cap.
    assert any(line.startswith(PROGRESS_PREFIX) for line in seen)


def test_job_log_capped_on_huge_stdout(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)
    monkeypatch.setattr(
        server_app, "_run_cli_streaming",
        fake_cli_factory(project, stdout="y" * 3_000_000))
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    job = _wait_job(client, headers, resp.json()["job_id"])
    assert job["status"] == "completed"
    assert len(job["log"]) <= 2000


# --- Temp storage ------------------------------------------------------------------

def test_temp_storage_exhaustion_refuses_scan(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: _FullUsage())
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 507, resp.text
    assert resp.json()["error"] == "insufficient_disk_space"


def test_scan_tmp_leftovers_cleaned_on_success(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)

    def _fake(target, line_cb, job_id=None):
        tmpdir = project / ".vulnora" / "tmp" / "tmpXXXXyyyy"
        tmpdir.mkdir(parents=True)
        (tmpdir / "leftover.txt").write_text("scanner report remnant")
        write_assessment(project, make_assessment(project, AID, [make_finding()]))
        return 0, "", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", _fake)
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    assert _wait_job(client, headers, resp.json()["job_id"])["status"] == "completed"
    assert not (project / ".vulnora" / "tmp").exists()


def test_scan_tmp_cleanup_never_deletes_user_data(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)

    def _fake(target, line_cb, job_id=None):
        tmpdir = project / ".vulnora" / "tmp"
        tmpdir.mkdir(parents=True)
        (tmpdir / "keep.txt").write_text("user data, not a scanner leftover")
        write_assessment(project, make_assessment(project, AID, [make_finding()]))
        return 0, "", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", _fake)
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    assert _wait_job(client, headers, resp.json()["job_id"])["status"] == "completed"
    assert (project / ".vulnora" / "tmp" / "keep.txt").read_text().startswith("user data")


# --- Cancellation + process cleanup ---------------------------------------------------

class _BlockingProc:
    """Fake Popen that never exits until its process group is killed
    (via the monkeypatched os.killpg). Records reaping."""

    pid = 424243

    def __init__(self, *args, **kwargs):
        self.stdout = iter([PROGRESS_PREFIX + json.dumps(
            {"kind": "plan", "scanners": ["semgrep"]}) + "\n"])
        self.stderr = _EmptyStderr()
        self.killed = False
        self.wait_calls = 0
        _BlockingProc.instance = self

    def wait(self, timeout=None):
        self.wait_calls += 1
        if self.killed:
            return 0
        time.sleep(min(timeout, 0.05) if timeout else 0.05)
        raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)


class _EmptyStderr:
    def read(self, n=-1):
        return ""


def test_cancellation_terminates_process_group_and_reaps(monkeypatch, client, headers, tmp_path):
    project = _project(tmp_path)
    killpg_calls: list = []

    def _fake_killpg(pid, sig):
        killpg_calls.append((pid, sig))
        if pid == _BlockingProc.pid and getattr(_BlockingProc, "instance", None) is not None:
            _BlockingProc.instance.killed = True

    monkeypatch.setattr(subprocess, "Popen", _BlockingProc)
    monkeypatch.setattr(os, "killpg", _fake_killpg)
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    deadline = time.monotonic() + 10
    while getattr(_BlockingProc, "instance", None) is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert getattr(_BlockingProc, "instance", None) is not None
    cancel = client.delete(f"/api/scan-jobs/{job_id}", headers=headers)
    assert cancel.status_code == 202, cancel.text
    assert cancel.json()["status"] == "cancelling"
    job = _wait_job(client, headers, job_id)
    assert job["status"] == "cancelled", job
    assert job["assessment_id"] is None
    assert (424243, signal.SIGTERM) in killpg_calls
    # The child was reaped: wait() returned instead of hanging.
    assert _BlockingProc.instance.wait_calls >= 1
    # Cancelling a terminal job is a 409, not a second cancellation.
    assert client.delete(f"/api/scan-jobs/{job_id}", headers=headers).status_code == 409
    assert client.delete("/api/scan-jobs/000000000000", headers=headers).status_code == 404


def test_cancel_before_import_never_imports_assessment(client, headers, tmp_path, monkeypatch):
    """A cancel landing after the CLI exits but before the import must
    still win: the assessment file exists on disk but is never stored."""
    project = _project(tmp_path)

    def _fake(target, line_cb, job_id=None):
        write_assessment(project, make_assessment(project, AID, [make_finding()]))
        scan_jobs_mod.JOBS.request_cancel(job_id)
        return 0, "", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", _fake)
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    job = _wait_job(client, headers, resp.json()["job_id"])
    assert job["status"] == "cancelled", job
    assert job["assessment_id"] is None
    assert client.get("/api/assessments", headers=headers).json() == []


def test_terminate_process_group_reaps_real_child():
    """Real-process check: a SIGTERM'd process group leaves no orphan
    behind (the Phase 2 process-group termination, preserved)."""
    if shutil.which("sleep") is None:
        pytest.skip("sleep binary unavailable")
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    server_app._terminate_process_group(proc, grace_s=0.5)
    assert proc.poll() is not None
    with pytest.raises(ProcessLookupError):
        os.killpg(proc.pid, 0)


# --- Partial / failed scans -----------------------------------------------------------

def test_partial_scan_stays_partial(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)
    monkeypatch.setattr(server_app, "_run_cli_streaming",
                        fake_cli_factory(project, returncode=3))
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    job = _wait_job(client, headers, resp.json()["job_id"])
    assert job["status"] == "partial", job
    assert job["partial"] is True
    assert job["assessment_id"] == AID


def test_failed_scan_never_becomes_clean_assessment(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)
    monkeypatch.setattr(server_app, "_run_cli_streaming",
                        fake_cli_factory(project, returncode=2, stderr="boom"))
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    job = _wait_job(client, headers, resp.json()["job_id"])
    assert job["status"] == "failed", job
    assert job["assessment_id"] is None
    assert client.get("/api/assessments", headers=headers).json() == []


def test_scan_with_no_assessment_file_is_failed_not_success(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)

    def _fake(target, line_cb, job_id=None):
        return 0, "", "", False, False  # exit 0 but wrote nothing

    monkeypatch.setattr(server_app, "_run_cli_streaming", _fake)
    resp = client.post("/api/scans", json={"path": str(project)}, headers=headers)
    assert resp.status_code == 202, resp.text
    job = _wait_job(client, headers, resp.json()["job_id"])
    assert job["status"] == "failed"
    assert "scan produced no assessment" in (job["error"] or "")


# --- Auth bypass + request validation ---------------------------------------------------

def test_auth_bypass_attempts_on_scan_endpoint(client, headers, tmp_path):
    project = _project(tmp_path)
    assert client.post("/api/scans", json={"path": str(project)}).status_code == 401
    assert client.post("/api/scans", json={"path": str(project)},
                       headers={"Authorization": "Bearer wrong"}).status_code == 401
    # A token smuggled in the query string does not authenticate.
    assert client.post(f"/api/scans?token={TOKEN}",
                       json={"path": str(project)}).status_code == 401
    # A valid token does not bypass path confinement.
    assert client.post("/api/scans", json={"path": "/etc"},
                       headers=headers).status_code == 400


def test_oversized_request_body_rejected(client, headers):
    resp = client.post("/api/scans", content="x" * 1_100_000,
                       headers={**headers, "Content-Type": "application/json"})
    assert resp.status_code == 413, resp.text


def test_overlong_scan_path_rejected(client, headers):
    resp = client.post("/api/scans", json={"path": "/x" * 3000}, headers=headers)
    assert resp.status_code == 400


def test_malformed_json_body_rejected_not_authenticated_bypass(client, headers):
    resp = client.post("/api/scans", content="{not json",
                       headers={**headers, "Content-Type": "application/json"})
    assert resp.status_code == 422, resp.text


# --- Import cap + prlimit ---------------------------------------------------------------

def test_assessment_import_size_cap(client, headers, tmp_path, monkeypatch):
    project = _project(tmp_path)
    write_assessment(project, make_assessment(project, AID, [make_finding()]))
    monkeypatch.setattr(server_app, "MAX_ASSESSMENT_BYTES", 10)
    resp = client.post(f"/api/assessments/{AID}/import",
                       json={"path": str(project)}, headers=headers)
    assert resp.status_code == 400, resp.text
    assert "too large" in resp.text


def test_import_succeeds_for_real_assessment_file(client, headers, tmp_path):
    """Positive control for the H3 containment fix: a normal import
    of the project's own assessment file still succeeds."""
    project = _project(tmp_path)
    write_assessment(project, make_assessment(project, AID, [make_finding()]))
    resp = client.post(f"/api/assessments/{AID}/import",
                       json={"path": str(project)}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["id"] == AID


def test_import_rejects_symlinked_assessments_dir(client, headers, tmp_path):
    """H3 (reviewer repro): proj2's .vulnora/assessments is a symlink
    to proj1's assessments dir. Importing proj1's assessment via
    proj2's path must be 400 — the resolved file must be inside the
    resolved PROJECT root, not merely inside the resolved
    assessments dir (resolving the symlinked dir made the old check
    pass trivially). Nothing is imported."""
    proj1 = tmp_path / "proj1"
    proj1.mkdir()
    write_assessment(proj1, make_assessment(proj1, AID, [make_finding()]))
    proj2 = tmp_path / "proj2"
    adir2 = proj2 / ".vulnora" / "assessments"
    adir2.parent.mkdir(parents=True)
    adir2.symlink_to(proj1 / ".vulnora" / "assessments", target_is_directory=True)
    resp = client.post(f"/api/assessments/{AID}/import",
                       json={"path": str(proj2)}, headers=headers)
    assert resp.status_code == 400, resp.text
    assert client.get("/api/assessments", headers=headers).json() == []


def test_import_rejects_assessment_missing_required_top_level_fields(client, headers, tmp_path):
    """L4 (reviewer repro): a crafted assessment missing a top-level
    field save_assessment requires is a 400, not an unhandled 500
    (KeyError: 'project_name'). Each variant is otherwise valid
    (valid id, valid findings) so only the missing field can fail it."""
    project = _project(tmp_path)
    base = make_assessment(project, AID, [make_finding()])
    variants: list[dict] = []
    for field in ("project_name", "target", "created_at", "summary", "scanner_status"):
        broken = dict(base)
        del broken[field]
        variants.append(broken)
    broken_summary = dict(base)
    broken_summary["summary"] = {"by_severity": {}}
    variants.append(broken_summary)
    for data in variants:
        write_assessment(project, data)
        resp = client.post(f"/api/assessments/{AID}/import",
                           json={"path": str(project)}, headers=headers)
        assert resp.status_code == 400, \
            f"variant {sorted(set(base) - set(data))} -> {resp.status_code}: {resp.text[:300]}"
    assert client.get("/api/assessments", headers=headers).json() == []


class _SigtermProc:
    """Fake Popen for the L1 race: wait() returns -15 (SIGTERM) after
    the cancel flag is set — cancel() SIGTERMs the process group
    while the worker is blocked in wait(), so wait() returns before
    the loop-top cancel check runs again."""

    pid = 424244
    job_id = ""

    def __init__(self, *args, **kwargs):
        self.stdout = iter([])
        self.stderr = _EmptyStderr()

    def wait(self, timeout=None):
        scan_jobs_mod.JOBS.request_cancel(_SigtermProc.job_id)
        return -15


def test_cancelled_scan_reports_cancelled_not_failed_when_wait_returns_sigterm(monkeypatch, tmp_path):
    """L1: when proc.wait() returns rc -15 because cancel() SIGTERMed
    the CLI group, the run is reported cancelled, not failed."""
    job = scan_jobs_mod.JOBS.create(str(tmp_path))
    _SigtermProc.job_id = job["id"]
    monkeypatch.setattr(subprocess, "Popen", _SigtermProc)
    rc, _stdout, _stderr, timed_out, cancelled = server_app._run_cli_streaming(
        tmp_path, lambda line: None, job_id=job["id"])
    assert rc == -15
    assert not timed_out
    assert cancelled is True


def test_prlimit_prefix_applies_phase2_limits():
    prefix = server_app._prlimit_prefix()
    if shutil.which("prlimit") is None:
        assert prefix == []
    else:
        assert prefix[0].endswith("prlimit")
        assert "--cpu=900:960" in prefix
        assert any(a.startswith("--fsize=") for a in prefix)
        assert "--nofile=512:512" in prefix


def test_scan_timeout_constant_unchanged():
    assert server_app._SCAN_TIMEOUT_S == 900
