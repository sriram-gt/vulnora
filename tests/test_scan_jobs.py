"""Phase 8 Milestone 3 tests: the async scan-job model.

POST /api/scans starts a background job (202 + job id) instead of
blocking; GET /api/scan-jobs/{job_id} reports the stage and the
per-scanner state as the CLI reports it. Most tests use a fake CLI
(monkeypatched ``server_app._run_cli_streaming``) that emits real
VULNORA-PROGRESS lines and writes a real assessment file, so the
whole job path — plan, per-scanner events, import, enrichment from
scanner_details — is exercised deterministically. One test runs the
real CLI end to end on a copy of the clean fixture.
"""
from __future__ import annotations

import json
import shutil
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import db as db_mod
import app as server_app
import scan_jobs as scan_jobs_mod
from fastapi.testclient import TestClient
from vulnora_cli.__main__ import PROGRESS_PREFIX
from vulnora_cli.history import project_id_for
from vulnora_cli.normalize import Confidence, Evidence, Finding, Provenance, Severity

REPO = Path(__file__).resolve().parents[1]
CLEAN = REPO / "fixtures" / "clean-nextjs-supabase"


# Phase 9: the server now requires token auth on every data route, and
# default-deny scan roots. These tests run against a temp DB with a fixed
# test token, and /tmp as the allowed root (every tmp_path project lives
# under /tmp). Tests that need different roots override VULNORA_SCAN_ROOTS
# in the test body.
_TEST_TOKEN = "vulnora_test_token_0123456789abcdef0123456789abcdef"


@pytest.fixture(autouse=True)
def _temp_db(monkeypatch, tmp_path):
    """Every test runs against a temp DB, never the real one."""
    monkeypatch.setattr(db_mod, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_API_TOKEN", _TEST_TOKEN)
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", "/tmp")
    scan_jobs_mod.JOBS.clear()
    return tmp_path


@pytest.fixture()
def client():
    return TestClient(server_app.app, raise_server_exceptions=False,
                      headers={"Authorization": f"Bearer {_TEST_TOKEN}"})


def make_finding(rule: str = "RULE-1", asset: str = "app/page.ts",
                 scanner: str = "semgrep", line: int | None = 10,
                 severity: str = "high") -> dict:
    evidence = [Evidence(file=asset, line=line, excerpt="x",
                         scanner_rule_id=rule)] if line is not None else []
    f = Finding.new(title=f"{rule} in {asset}", description="test finding",
                    category="test", severity=Severity(severity),
                    confidence=Confidence.single_source, source_scanner=scanner,
                    rule_id=rule, asset=asset, evidence=evidence,
                    provenance=Provenance.deterministic)
    d = f.model_dump(mode="json")
    d["status"] = "open"
    d["disposition"] = "open"
    return d


def make_assessment(project: Path, aid: str, findings: list[dict],
                    scanner_details: dict | None = None,
                    incomplete_scanners: list[str] | None = None) -> dict:
    by_sev = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("critical", "high", "medium", "low", "info")}
    data = {"id": aid, "project": str(project), "project_name": project.name,
            "target": str(project), "created_at": "2026-12-01T00:00:00+00:00",
            "discovery": {}, "findings": findings,
            "scanner_status": {n: d["status"] for n, d in (scanner_details or {}).items()},
            "summary": {"total": len(findings), "by_severity": by_sev,
                        "by_scanner": {}},
            "project_id": project_id_for(project),
            "assessment_type": "repository", "scan_mode": "full",
            "previous_assessment_id": None}
    if scanner_details is not None:
        data["scanner_details"] = scanner_details
    if incomplete_scanners is not None:
        data["incomplete_scanners"] = incomplete_scanners
    return data


def scanner_detail(status: str, findings: int = 0, duration_s: float = 0.5,
                   detail: str = "", cached: bool = False,
                   cache_status: str = "miss") -> dict:
    return {"status": status, "detail": detail, "duration_s": duration_s,
            "report_bytes": 123, "retries": 0, "findings": findings,
            "cached": cached, "cache_status": cache_status,
            "cache_key": "0123456789abcdef", "scoped": False}


ALL5 = ["gitleaks", "osv-scanner", "semgrep", "trivy", "vulnora-check"]


def progress_line(event: dict) -> str:
    return PROGRESS_PREFIX + json.dumps(event) + "\n"


def fake_cli_factory(project: Path, aid: str, findings: list[dict],
                     events: list[dict], returncode: int = 0,
                     stdout: str = "fake cli output\n",
                     stderr: str = "", per_event_delay: float = 0.0):
    """A fake _run_cli_streaming: emits the given progress events in
    order (with an optional delay between them), writes the
    assessment file the job will import, then returns."""
    details = {}
    for ev in events:
        if ev.get("kind") == "scanner":
            details[ev["name"]] = scanner_detail(
                ev["status"], findings=ev.get("findings", 0),
                duration_s=ev.get("duration_s", 0.5),
                detail=ev.get("detail", ""),
                cached=ev.get("cached", False),
                cache_status=ev.get("cache_status", "miss"))
    incomplete = [n for n, d in details.items() if d["status"] != "ok"]
    data = make_assessment(project, aid, findings, scanner_details=details,
                           incomplete_scanners=incomplete)

    def fake(target: Path, line_cb, job_id=None):
        for ev in events:
            if per_event_delay:
                time.sleep(per_event_delay)
            line_cb(progress_line(ev))
        adir = target / ".vulnora" / "assessments"
        adir.mkdir(parents=True, exist_ok=True)
        (adir / f"{aid}.json").write_text(json.dumps(data))
        return returncode, stdout, stderr, False, False

    return fake


def ok_events(counts: dict[str, int] | None = None) -> list[dict]:
    counts = counts or {}
    events: list[dict] = [{"kind": "plan", "scanners": sorted(ALL5)}]
    for name in sorted(ALL5):
        events.append({"kind": "scanner", "name": name, "status": "ok",
                       "detail": "", "duration_s": 0.5,
                       "findings": counts.get(name, 0),
                       "cached": False, "cache_status": "miss"})
    return events


def poll_job(client, job_id: str, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    job: dict = {}
    while time.time() < deadline:
        resp = client.get(f"/api/scan-jobs/{job_id}")
        assert resp.status_code == 200, resp.text
        job = resp.json()
        if job["status"] in ("completed", "partial", "failed"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"scan job {job_id} did not finish in {timeout}s: {job}")


def start_scan(client, project: Path) -> str:
    resp = client.post("/api/scans", json={"path": str(project)})
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    assert len(job_id) == 12 and all(c in "0123456789abcdef" for c in job_id)
    return job_id


# --- Lifecycle ----------------------------------------------------------------

def test_scan_job_lifecycle_completed(client, tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding(rule="RULE-1", severity="high")
    f2 = make_finding(rule="RULE-2", asset="lib/x.ts", severity="medium")
    events = ok_events({"semgrep": 2})
    monkeypatch.setattr(server_app, "_run_cli_streaming",
                        fake_cli_factory(project, "aabbccddeeff", [f1, f2], events))
    job_id = start_scan(client, project)
    # The job exists immediately, before the (fake) CLI has finished.
    got = client.get(f"/api/scan-jobs/{job_id}")
    assert got.status_code == 200
    assert got.json()["status"] in ("queued", "running")
    assert got.json()["path"] == str(project.resolve())
    job = poll_job(client, job_id)
    assert job["status"] == "completed", job
    assert job["stage"] == "done"
    assert job["assessment_id"] == "aabbccddeeff"
    assert job["summary"]["total"] == 2
    assert job["partial"] is False
    assert job["incomplete_scanners"] == []
    assert job["error"] is None
    assert job["finished_at"] is not None and job["duration_s"] is not None
    assert job["projection_sync"]["status"] == "ok", job["projection_sync"]
    # Per-scanner state: all five planned scanners, all ok, with the
    # findings counts the CLI reported (semgrep 2, the rest 0).
    by_name = {s["name"]: s for s in job["scanners"]}
    assert sorted(by_name) == sorted(ALL5)
    assert all(s["status"] == "ok" for s in job["scanners"])
    assert by_name["semgrep"]["findings"] == 2
    assert by_name["gitleaks"]["findings"] == 0
    # The assessment was really imported and is served by the API.
    assert client.get("/api/assessments/aabbccddeeff").json()["summary"]["total"] == 2
    # The list endpoint shows the job, newest first.
    listed = client.get("/api/scan-jobs").json()
    assert [j["id"] for j in listed] == [job_id]


def test_scan_job_progress_visible_while_running(client, tmp_path, monkeypatch):
    """While the job runs, the plan is visible and scanners move from
    pending to their real status one by one — never all-ok up front."""
    project = tmp_path / "proj"
    project.mkdir()
    events = ok_events()
    monkeypatch.setattr(
        server_app, "_run_cli_streaming",
        fake_cli_factory(project, "aabbccddeeff", [], events,
                         per_event_delay=0.4))
    job_id = start_scan(client, project)
    seen_scanning = False
    seen_partial_progress = False
    deadline = time.time() + 10
    while time.time() < deadline:
        job = client.get(f"/api/scan-jobs/{job_id}").json()
        if job["status"] in ("completed", "partial", "failed"):
            break
        if job["stage"] == "scanning":
            seen_scanning = True
            by_name = {s["name"]: s for s in job["scanners"]}
            if by_name and any(s["status"] == "ok" for s in job["scanners"]) \
                    and any(s["status"] == "pending" for s in job["scanners"]):
                seen_partial_progress = True
                break
        time.sleep(0.05)
    assert seen_scanning, "job never reached stage=scanning while polling"
    assert seen_partial_progress, \
        "no poll ever showed a mix of ok and pending scanners"
    job = poll_job(client, job_id)
    assert job["status"] == "completed"


def test_scan_job_bad_path_is_400_before_any_job(client, tmp_path):
    resp = client.post("/api/scans", json={"path": str(tmp_path / "nope")})
    assert resp.status_code == 400
    assert client.get("/api/scan-jobs").json() == []


def test_scan_job_unknown_and_bad_id(client):
    assert client.get("/api/scan-jobs/" + "0" * 12).status_code == 404
    assert client.get("/api/scan-jobs/not-a-job-id").status_code == 400


# --- Concurrency --------------------------------------------------------------

def test_scan_job_409_while_running(client, tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setattr(
        server_app, "_run_cli_streaming",
        fake_cli_factory(project, "aabbccddeeff", [], ok_events(),
                         per_event_delay=0.5))
    job_id = start_scan(client, project)
    # A second scan while the first is running is 409, naming the
    # running job — not a second job, and not a silent queue.
    resp = client.post("/api/scans", json={"path": str(other)})
    assert resp.status_code == 409, resp.text
    body = resp.json()
    assert body["error"] == "scan_already_running"
    assert body["job_id"] == job_id
    assert client.get("/api/scan-jobs").json()[0]["id"] == job_id
    job = poll_job(client, job_id)
    assert job["status"] == "completed"
    # Once the first scan finishes, the lock is free again.
    assert client.post("/api/scans", json={"path": str(other)}).status_code == 202
    # The second job also completes (same fake writes its own file).
    jobs = client.get("/api/scan-jobs").json()
    second = [j for j in jobs if j["id"] != job_id][0]
    assert poll_job(client, second["id"])["status"] == "completed"


# --- Partial / failed ---------------------------------------------------------

def test_scan_job_partial_labels_failed_scanner(client, tmp_path, monkeypatch):
    """Exit 3 with Trivy unavailable: the job is PARTIAL, Trivy is
    shown unavailable (never ok), and the assessment is still stored."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding(rule="RULE-1", severity="high")
    events = [{"kind": "plan", "scanners": sorted(ALL5)}]
    for name in sorted(ALL5):
        if name == "trivy":
            events.append({"kind": "scanner", "name": "trivy",
                           "status": "unavailable",
                           "detail": "trivy binary not found",
                           "duration_s": 0.01, "findings": 0,
                           "cached": False, "cache_status": "miss"})
        else:
            events.append({"kind": "scanner", "name": name, "status": "ok",
                           "detail": "", "duration_s": 0.5, "findings": 0,
                           "cached": False, "cache_status": "miss"})
    monkeypatch.setattr(
        server_app, "_run_cli_streaming",
        fake_cli_factory(project, "aabbccddeeff", [f1], events, returncode=3))
    job_id = start_scan(client, project)
    job = poll_job(client, job_id)
    assert job["status"] == "partial", job
    assert job["partial"] is True
    assert job["incomplete_scanners"] == ["trivy"]
    assert job["assessment_id"] == "aabbccddeeff"
    assert job["summary"]["total"] == 1
    by_name = {s["name"]: s for s in job["scanners"]}
    assert by_name["trivy"]["status"] == "unavailable"
    assert by_name["trivy"]["detail"] == "trivy binary not found"
    assert by_name["trivy"]["findings"] == 0
    assert all(by_name[n]["status"] == "ok" for n in ALL5 if n != "trivy")
    # The assessment itself is stored and served, with the same
    # incomplete-scanner information.
    data = client.get("/api/assessments/aabbccddeeff").json()
    assert data["incomplete_scanners"] == ["trivy"]
    assert data["scanner_details"]["trivy"]["status"] == "unavailable"


def test_scan_job_failed_no_assessment(client, tmp_path, monkeypatch):
    """Exit 2 (unusable environment): the job fails, no assessment is
    produced or imported, and the error names the cause."""
    project = tmp_path / "proj"
    project.mkdir()

    def fake(target: Path, line_cb, job_id=None):
        return 2, "", "error: unusable scan environment: no temp dir", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", fake)
    job_id = start_scan(client, project)
    job = poll_job(client, job_id)
    assert job["status"] == "failed", job
    assert job["assessment_id"] is None
    assert job["summary"] is None
    assert "unusable scan environment" in (job["error"] or "")
    assert client.get("/api/assessments").json() == []


def test_scan_job_cancelled_when_cli_dies_from_sigterm_after_cancel(client, tmp_path, monkeypatch):
    """L1: a cancel that lands as the CLI exits — the CLI was SIGTERMed
    by cancel(), so it dies with rc -15 — is reported cancelled, not
    failed. The cancel flag must win over the return-code
    classification (previously the -15 took the "failed" branch with
    error "scan failed: " and a null assessment id)."""
    project = tmp_path / "proj"
    project.mkdir()

    def fake(target: Path, line_cb, job_id=None):
        # Simulate cancel() racing the CLI's exit: the flag is set and
        # the process died from the SIGTERM.
        scan_jobs_mod.JOBS.request_cancel(job_id)
        return -15, "", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", fake)
    job_id = start_scan(client, project)
    deadline = time.time() + 10
    job: dict = {}
    while time.time() < deadline:
        job = client.get(f"/api/scan-jobs/{job_id}").json()
        if job["status"] in ("cancelled", "failed"):
            break
        time.sleep(0.05)
    assert job["status"] == "cancelled", job
    assert job["assessment_id"] is None
    assert client.get("/api/assessments").json() == []


def test_scan_job_failed_when_cli_produces_no_assessment(client, tmp_path, monkeypatch):
    """Exit 0 but no assessment file: failed, not a phantom success."""
    project = tmp_path / "proj"
    project.mkdir()

    def fake(target: Path, line_cb, job_id=None):
        return 0, "nothing written\n", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", fake)
    job_id = start_scan(client, project)
    job = poll_job(client, job_id)
    assert job["status"] == "failed", job
    assert job["error"] == "scan produced no assessment"


# --- Real CLI end to end ------------------------------------------------------

def _assert_real_scan_job(job: dict) -> bool:
    """A real-CLI scan job is `completed` when every scanner is ok, or
    `partial` when OSV is the only incomplete scanner. On this VM the
    OSV offline DBs cannot be provisioned (the DB host returns 403
    Forbidden), so a live OSV run is unavailable and any scan whose OSV
    cache entry has expired (24 h TTL) is partial — the finding totals
    the tests assert are unaffected. Anything else is a real failure.
    Returns True when the job was partial."""
    if job["status"] == "completed":
        assert job["partial"] is False, job
        assert all(s["status"] == "ok" for s in job["scanners"]), job["scanners"]
        return False
    assert job["status"] == "partial", job
    assert job["partial"] is True, job
    assert job["incomplete_scanners"] == ["osv-scanner"], job
    by_name = {s["name"]: s for s in job["scanners"]}
    assert all(s["status"] == "ok" for s in job["scanners"]
               if s["name"] != "osv-scanner"), job["scanners"]
    assert by_name["osv-scanner"]["status"] != "ok", job["scanners"]
    return True


@contextmanager
def fixture_copy(tmp_path: Path, name: str):
    src = REPO / "fixtures" / name
    copy = tmp_path / name

    def _skip_identity_state(directory, names):
        if Path(directory).name == ".vulnora":
            return {"history.json", "state.json", "history.lock"} & set(names)
        return set()

    shutil.copytree(src, copy, ignore=_skip_identity_state)
    try:
        yield copy
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def test_scan_job_real_cli_clean_fixture(client, tmp_path):
    """Real CLI through the job endpoints: clean fixture scans to
    0 findings — completed, or partial with OSV the only incomplete
    scanner (see _assert_real_scan_job)."""
    with fixture_copy(tmp_path, "clean-nextjs-supabase") as copy:
        job_id = start_scan(client, copy)
        job = poll_job(client, job_id, timeout=600)
        _assert_real_scan_job(job)
        assert job["summary"]["total"] == 0
        by_name = {s["name"]: s for s in job["scanners"]}
        assert sorted(by_name) == sorted(ALL5), job["scanners"]
        aid = job["assessment_id"]
        assert aid and len(aid) == 12
        assert client.get(f"/api/assessments/{aid}").json()["summary"]["total"] == 0


def test_scan_job_real_cli_vulnerable_fixture(client, tmp_path):
    """Real CLI, vulnerable fixture: 51 findings, bands intact — the
    job model does not change scan results. Completed, or partial with
    OSV the only incomplete scanner (see _assert_real_scan_job)."""
    with fixture_copy(tmp_path, "vulnerable-nextjs-supabase") as copy:
        job_id = start_scan(client, copy)
        job = poll_job(client, job_id, timeout=600)
        _assert_real_scan_job(job)
        assert job["summary"]["total"] == 51, job["summary"]
        assert job["summary"]["by_severity"] == {
            "critical": 5, "high": 21, "medium": 21, "low": 4, "info": 0}


def test_scan_job_failed_when_cli_writes_no_new_file_but_old_file_exists(client, tmp_path, monkeypatch):
    """F4 (Phase 8 review): the CLI exits 0 but writes no new
    assessment file, while an OLD assessment file sits in
    .vulnora/assessments/. The job must fail ("scan produced no
    assessment") — it must NOT import the stale file and report it
    as this scan's result. Before the fix the job completed with
    the old assessment's id and summary."""
    project = tmp_path / "proj"
    project.mkdir()
    old = make_assessment(project, "0a0b0c0d0e0f",
                          [make_finding(rule="RULE-OLD")])
    adir = project / ".vulnora" / "assessments"
    adir.mkdir(parents=True, exist_ok=True)
    (adir / "0a0b0c0d0e0f.json").write_text(json.dumps(old))

    def fake(target: Path, line_cb, job_id=None):
        return 0, "nothing written\\n", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", fake)
    job_id = start_scan(client, project)
    job = poll_job(client, job_id)
    assert job["status"] == "failed", job
    assert job["error"] == "scan produced no assessment"
    assert job["assessment_id"] is None
    assert job["summary"] is None
    # The stale file was NOT imported as this scan's result.
    assert client.get("/api/assessments").json() == []
