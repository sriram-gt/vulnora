"""Phase 4 Stream 2 tests: server SQLite migrations, PATCH disposition
write path, reconciliation, and the disposition overlay (audit §14d/§14g/§14i).

All tests use a temp DB (monkeypatched db.DB_PATH) and temp project
dirs; the real server/data/vulnora.db and the real fixtures are never
touched. Synthetic projects use hand-crafted assessment JSONs; the
end-to-end tests use the real CLI (subprocess, PYTHONPATH=cli,
VULNORA_MIN_TMP_MB=10) on temp copies of the fixtures.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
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
from fastapi.testclient import TestClient
from vulnora_cli.history import (
    acquire_history_lock,
    backfill_history,
    compute_checksum,
    load_history,
    new_history,
    project_id_for,
    save_history,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity,
)

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"
CLEAN = REPO / "fixtures" / "clean-nextjs-supabase"
REAL_DB = REPO / "server" / "data" / "vulnora.db"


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
    return tmp_path


@pytest.fixture()
def client():
    return TestClient(server_app.app, raise_server_exceptions=False,
                      headers={"Authorization": f"Bearer {_TEST_TOKEN}"})


def make_finding(rule: str = "RULE-1", asset: str = "app/page.ts",
                 scanner: str = "semgrep", line: int | None = 10,
                 severity: str = "high", status: str = "open") -> dict:
    evidence = [Evidence(file=asset, line=line, excerpt="x",
                         scanner_rule_id=rule)] if line is not None else []
    f = Finding.new(title=f"{rule} in {asset}", description="test finding",
                    category="test", severity=Severity(severity),
                    confidence=Confidence.single_source, source_scanner=scanner,
                    rule_id=rule, asset=asset, evidence=evidence,
                    provenance=Provenance.deterministic)
    d = f.model_dump(mode="json")
    d["status"] = status
    d["disposition"] = status
    return d


def stamp(findings: list[dict], created_at: str, lifecycle: str = "existing",
          status: str = "open") -> list[dict]:
    out = []
    for f in findings:
        f = dict(f)
        f["first_seen"] = created_at
        f["last_seen"] = created_at
        f["lifecycle"] = lifecycle
        f["status"] = status
        f["disposition"] = status
        out.append(f)
    return out


def make_assessment(project: Path, aid: str, created_at: str,
                    findings: list[dict], resolved: list[dict] | None = None,
                    with_phase4: bool = True) -> dict:
    by_sev = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("critical", "high", "medium", "low", "info")}
    data = {"id": aid, "project": str(project), "project_name": project.name,
            "target": str(project), "created_at": created_at, "discovery": {},
            "scanner_status": {"semgrep": "ok"}, "findings": findings,
            "summary": {"total": len(findings), "by_severity": by_sev,
                        "by_scanner": {"semgrep": len(findings)}}}
    if with_phase4:
        data["project_id"] = project_id_for(project)
        data["assessment_type"] = "repository"
        data["scan_mode"] = "full"
        data["previous_assessment_id"] = None
    if resolved is not None:
        data["resolved"] = resolved
    return data


def write_assessment_file(project: Path, data: dict) -> Path:
    d = project / ".vulnora" / "assessments"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{data['id']}.json"
    p.write_text(json.dumps(data))
    return p


def seed_history(project: Path, assessments: list[dict]) -> str:
    """Create history.json from assessment snapshots (backfill path)."""
    pid = project_id_for(project)
    with acquire_history_lock(project):
        history = backfill_history(project, pid, assessments)
        save_history(project, history)
    return pid


def read_history(project: Path) -> dict:
    with acquire_history_lock(project):
        history, status = load_history(project)
    assert status == "ok", status
    return history


def setup_basic(client, tmp_path: Path, aid1: str = "aabbccddeeff",
                aid2: str = "112233445566"):
    """Project with two assessments sharing one finding + history.json.
    Returns (project, aid1, aid2, fid, pid). Both assessments imported."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding()
    fid = f1["id"]
    a1 = make_assessment(project, aid1, "2026-11-01T00:00:00+00:00",
                         stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
    a2 = make_assessment(project, aid2, "2026-11-02T00:00:00+00:00",
                         stamp([dict(f1)], "2026-11-02T00:00:00+00:00"))
    write_assessment_file(project, a1)
    write_assessment_file(project, a2)
    pid = seed_history(project, [a1, a2])
    assert client.post(f"/api/assessments/{aid1}/import",
                       json={"path": str(project)}).status_code == 200
    assert client.post(f"/api/assessments/{aid2}/import",
                       json={"path": str(project)}).status_code == 200
    return project, aid1, aid2, fid, pid


@contextmanager
def fixture_copy(tmp_path: Path, name: str):
    src = REPO / "fixtures" / name
    copy = tmp_path / name

    def _skip_identity_state(directory, names):
        if Path(directory).name == ".vulnora":
            return {"history.json", "state.json", "history.lock"} & set(names)
        return set()

    # Excludes path-bound identity state (.vulnora/history.json,
    # state.json, history.lock) — see test_history.py fixture_copy;
    # assessments/ and cache/ are kept.
    shutil.copytree(src, copy, ignore=_skip_identity_state)
    try:
        yield copy
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def run_cli_scan(project: Path):
    env = {**os.environ, "PYTHONPATH": str(REPO / "cli"),
           "PATH": str(REPO / "tools") + ":" + os.environ.get("PATH", ""),
           "VULNORA_MIN_TMP_MB": "10"}
    r = subprocess.run([sys.executable, "-m", "vulnora_cli", "scan", str(project)],
                       capture_output=True, text=True, timeout=900,
                       cwd=REPO, env=env)
    assert r.returncode in (0, 3), r.stderr[-2000:]
    return r


def newest_assessment_id(project: Path) -> str:
    adir = project / ".vulnora" / "assessments"
    newest = sorted(adir.glob("*.json"), key=lambda p: p.stat().st_mtime)[-1]
    return newest.stem


def poll_scan_job(client, job_id: str, timeout: int = 600) -> dict:
    """Poll GET /api/scan-jobs/{job_id} until the job is terminal.

    Phase 8 Milestone 3: POST /api/scans is async now (202 + job id),
    so tests that used to read the assessment straight out of the
    scan response poll the job instead. A job that never finishes is
    a test failure, not a silent pass."""
    deadline = time.time() + timeout
    job: dict = {}
    while time.time() < deadline:
        resp = client.get(f"/api/scan-jobs/{job_id}")
        assert resp.status_code == 200, resp.text
        job = resp.json()
        if job["status"] in ("completed", "partial", "failed"):
            return job
        time.sleep(0.5)
    raise AssertionError(f"scan job {job_id} did not finish in {timeout}s: {job}")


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


# --- Migrations ------------------------------------------------------------

def test_migrations_fresh_db(tmp_path):
    conn = db_mod.connect()
    try:
        versions = [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")]
        assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"schema_version", "projects", "finding_history",
                "assessments", "findings"} <= tables
        acols = {r[1] for r in conn.execute("PRAGMA table_info(assessments)")}
        assert {"project_id", "assessment_type", "scan_mode",
                "previous_assessment_id"} <= acols
        fcols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        assert "lifecycle" in fcols
        hcols = {r[1] for r in conn.execute("PRAGMA table_info(finding_history)")}
        assert {"history_checksum", "disposition_unrecoverable"} <= hcols
    finally:
        conn.close()
    # Second connect: idempotent, same versions.
    conn = db_mod.connect()
    try:
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    finally:
        conn.close()


def _old_schema_db(path: Path) -> None:
    """A pre-Phase-4-shaped DB: old tables + rows, no new tables/columns."""
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE assessments(
      id TEXT PRIMARY KEY, project_name TEXT, target TEXT, created_at TEXT,
      total INTEGER, by_severity_json TEXT, scanner_status_json TEXT, data_json TEXT);
    CREATE TABLE findings(
      assessment_id TEXT, finding_id TEXT, severity TEXT, confidence TEXT,
      source_scanner TEXT, rule_id TEXT, title TEXT, category TEXT,
      asset TEXT, status TEXT, data_json TEXT,
      PRIMARY KEY (assessment_id, finding_id));
    """)
    proj = "/tmp/oldproj"
    f1 = make_finding()
    f2 = make_finding(rule="RULE-2", asset="app/other.ts", line=3)
    for aid, created, findings in (
            ("aabbccddeeff", "2026-01-01T00:00:00+00:00",
             stamp([dict(f1)], "2026-01-01T00:00:00+00:00", status="open")),
            ("112233445566", "2026-01-02T00:00:00+00:00",
             stamp([dict(f1), dict(f2)], "2026-01-02T00:00:00+00:00",
                   status="acknowledged"))):
        data = {"id": aid, "project": proj, "project_name": "oldproj",
                "target": proj, "created_at": created, "discovery": {},
                "scanner_status": {"semgrep": "ok"}, "findings": findings,
                "summary": {"total": len(findings),
                            "by_severity": {"critical": 0, "high": len(findings),
                                            "medium": 0, "low": 0, "info": 0},
                            "by_scanner": {"semgrep": len(findings)}}}
        c.execute("INSERT INTO assessments VALUES (?,?,?,?,?,?,?,?)",
                  (aid, "oldproj", proj, created, len(findings),
                   json.dumps(data["summary"]["by_severity"]),
                   json.dumps(data["scanner_status"]), json.dumps(data)))
        for f in findings:
            c.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (aid, f["id"], f["severity"], f["confidence"],
                       f["source_scanner"], f["rule_id"], f["title"],
                       f["category"], f["asset"], f["status"], json.dumps(f)))
    c.commit()
    c.close()


def test_migrations_pre_phase4_db(monkeypatch, tmp_path):
    old = tmp_path / "old.db"
    _old_schema_db(old)
    monkeypatch.setattr(db_mod, "DB_PATH", old)
    conn = db_mod.connect()
    try:
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        # No destructive change: original rows intact.
        assert conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 3
        pid = project_id_for(Path("/tmp/oldproj"))
        projects = conn.execute("SELECT * FROM projects").fetchall()
        assert len(projects) == 1
        assert projects[0]["id"] == pid
        assert projects[0]["path"] == "/tmp/oldproj"
        assert projects[0]["assessment_type"] == "repository"
        assert projects[0]["first_seen"] == "2026-01-01T00:00:00+00:00"
        # assessments.project_id backfilled.
        assert {r[0] for r in conn.execute(
            "SELECT project_id FROM assessments")} == {pid}
        # finding_history backfilled: F1 spans both assessments.
        f1id = make_finding()["id"]
        row = conn.execute(
            "SELECT * FROM finding_history WHERE finding_id=?", (f1id,)).fetchone()
        assert row["project_id"] == pid
        assert row["first_seen"] == "2026-01-01T00:00:00+00:00"
        assert row["last_seen"] == "2026-01-02T00:00:00+00:00"
        assert row["disposition"] == "acknowledged"  # latest row's status
        assert row["lifecycle"] == "existing"
        assert row["last_assessment_id"] == "112233445566"
        assert row["history_checksum"] is None
        f2id = make_finding(rule="RULE-2", asset="app/other.ts", line=3)["id"]
        row2 = conn.execute(
            "SELECT * FROM finding_history WHERE finding_id=?", (f2id,)).fetchone()
        assert row2["first_seen"] == row2["last_seen"] == "2026-01-02T00:00:00+00:00"
        assert row2["disposition"] == "acknowledged"
    finally:
        conn.close()
    # Re-connect: backfill does not duplicate.
    conn = db_mod.connect()
    try:
        assert conn.execute("SELECT COUNT(*) FROM finding_history").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 1
    finally:
        conn.close()


def _seed_real_db_shape(path: Path) -> None:
    """Build a pre-migration DB with real scan data: the committed
    golden assessment (tests/fixtures/stored-vulnerable-assessment.json
    — 1 assessment, 51 findings) in the pre-Phase-4 base tables, the
    same shape _old_schema_db builds by hand. Used when the accumulated
    dev DB (server/data/vulnora.db, git-ignored) does not exist, e.g.
    on a fresh checkout."""
    golden = json.loads(
        (REPO / "tests" / "fixtures" / "stored-vulnerable-assessment.json"
         ).read_text())
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE assessments(
      id TEXT PRIMARY KEY, project_name TEXT, target TEXT, created_at TEXT,
      total INTEGER, by_severity_json TEXT, scanner_status_json TEXT, data_json TEXT);
    CREATE TABLE findings(
      assessment_id TEXT, finding_id TEXT, severity TEXT, confidence TEXT,
      source_scanner TEXT, rule_id TEXT, title TEXT, category TEXT,
      asset TEXT, status TEXT, data_json TEXT,
      PRIMARY KEY (assessment_id, finding_id));
    """)
    c.execute("INSERT INTO assessments VALUES (?,?,?,?,?,?,?,?)",
              (golden["id"], golden["project_name"], golden["project"],
               golden["created_at"], golden["summary"]["total"],
               json.dumps(golden["summary"]["by_severity"]),
               json.dumps(golden["scanner_status"]), json.dumps(golden)))
    for f in golden["findings"]:
        c.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (golden["id"], f["id"], f["severity"], f["confidence"],
                   f["source_scanner"], f["rule_id"], f["title"],
                   f["category"], f["asset"], f["status"], json.dumps(f)))
    c.commit()
    c.close()


def test_migrations_real_db_copy(tmp_path):
    """Migrations run cleanly against a COPY of the real DB (never the
    real file): counts preserved, versions 1-11, backfill present.
    The accumulated dev DB is git-ignored, so on a fresh checkout it
    does not exist — then the copy is built from the committed golden
    assessment instead (same pre-migration shape, real scan data) and
    the same assertions apply."""
    copy = tmp_path / "real-copy.db"
    if REAL_DB.exists():
        shutil.copy(REAL_DB, copy)
    else:
        _seed_real_db_shape(copy)
    raw = sqlite3.connect(copy)
    n_assess = raw.execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
    n_find = raw.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    raw.close()
    import db as db2
    db2.DB_PATH = copy
    try:
        conn = db2.connect()
        try:
            assert conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == n_assess
            assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == n_find
            assert [r[0] for r in conn.execute(
                "SELECT version FROM schema_version ORDER BY version")] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
            assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] >= 1
            assert conn.execute("SELECT COUNT(*) FROM finding_history").fetchone()[0] >= 1
        finally:
            conn.close()
    finally:
        db2.DB_PATH = tmp_path / "test.db"


# --- PATCH happy path + overlay --------------------------------------------

def test_patch_happy_path_and_overlay(client, tmp_path):
    project, aid1, aid2, fid, pid = setup_basic(client, tmp_path)
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["disposition"] == "acknowledged"
    assert body["status"] == "acknowledged"
    assert body["disposition_updated_at"]
    # Authoritative store updated.
    history = read_history(project)
    rec = history["findings"][fid]
    assert rec["disposition"] == "acknowledged"
    assert rec["disposition_updated_at"] == body["disposition_updated_at"]
    # SQLite projection updated, with the current checksum.
    row = db_mod.get_finding_history(pid, fid)
    assert row["disposition"] == "acknowledged"
    assert row["disposition_updated_at"] == body["disposition_updated_at"]
    assert row["history_checksum"] == compute_checksum(history["findings"])
    # Overlay: visible in the older AND the newer assessment view.
    for aid in (aid1, aid2):
        got = client.get(f"/api/assessments/{aid}/findings/{fid}")
        assert got.status_code == 200
        assert got.json()["status"] == "acknowledged"
        assert got.json()["disposition"] == "acknowledged"
    listed = client.get("/api/findings", params={"assessment_id": aid1}).json()
    assert listed[0]["disposition"] == "acknowledged"
    # The named assessment's stored row was updated; the OTHER
    # assessment keeps its embedded scan-time snapshot (overlay, not
    # a rewrite, is what makes it visible there).
    conn = db_mod.connect()
    try:
        assert conn.execute("SELECT status FROM findings WHERE assessment_id=?",
                            (aid1,)).fetchone()[0] == "acknowledged"
        assert conn.execute("SELECT status FROM findings WHERE assessment_id=?",
                            (aid2,)).fetchone()[0] == "open"
    finally:
        conn.close()


def test_patch_validation(client, tmp_path):
    project, aid1, _aid2, fid, _pid = setup_basic(client, tmp_path)
    assert client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "bogus"}).status_code == 400
    assert client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={}).status_code == 400
    assert client.patch(f"/api/assessments/xyz/findings/{fid}/status",
                        json={"status": "open"}).status_code == 400
    assert client.patch(f"/api/assessments/{aid1}/findings/abc/status",
                        json={"status": "open"}).status_code == 400
    assert client.patch(f"/api/assessments/{'a' * 12}/findings/{fid}/status",
                        json={"status": "open"}).status_code == 404
    assert client.patch(f"/api/assessments/{aid1}/findings/{'b' * 16}/status",
                        json={"status": "open"}).status_code == 404
    # 'unknown' is never a valid PATCH input.
    assert client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "unknown"}).status_code == 400


def test_patch_403_path_not_permitted(client, tmp_path, monkeypatch):
    project, aid1, _aid2, fid, _pid = setup_basic(client, tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(elsewhere))
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"] == "project_path_not_permitted"
    assert read_history(project)["findings"][fid]["disposition"] == "open"


def test_patch_409_identity_mismatch(client, tmp_path):
    """PATCH's identity check is recompute-as-authoritative. Import now
    corrects a stale embedded project_id (D-1 fix), so the live 409
    path is a foreign project_id in history.json itself: PATCH must
    refuse with 409 and mutate nothing."""
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    # (a) A stale-identity import is corrected, not rejected: the
    # stored assessment and projects row carry pid(B), not pid(A).
    proj_b = tmp_path / "projB"
    proj_b.mkdir()
    pid_b = project_id_for(proj_b)
    data_b = make_assessment(proj_b, "bbbbbbbbbbbb", "2026-11-01T00:00:00+00:00",
                             stamp([make_finding()], "2026-11-01T00:00:00+00:00"))
    data_b["project_id"] = pid  # stale: embedded id of projA, path of projB
    write_assessment_file(proj_b, data_b)
    resp = client.post("/api/assessments/bbbbbbbbbbbb/import",
                       json={"path": str(proj_b)})
    assert resp.status_code == 200, resp.text
    stored = db_mod.get_assessment("bbbbbbbbbbbb")
    assert stored["project_id"] == pid_b
    assert db_mod.get_project(pid_b)["path"] == str(proj_b.resolve())
    assert db_mod.get_project(pid)["path"] == str(project.resolve())
    # (b) A history.json carrying a foreign project_id -> 409, no mutation.
    foreign = new_history(pid_b)
    with acquire_history_lock(project):
        save_history(project, foreign)
    before = (project / ".vulnora" / "history.json").read_bytes()
    conn = sqlite3.connect(db_mod.DB_PATH)
    rows_before = conn.execute("SELECT * FROM finding_history").fetchall()
    conn.close()
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 409, resp.text
    assert resp.json()["error"] == "project_identity_mismatch"
    assert (project / ".vulnora" / "history.json").read_bytes() == before
    conn = sqlite3.connect(db_mod.DB_PATH)
    rows_after = conn.execute("SELECT * FROM finding_history").fetchall()
    conn.close()
    assert rows_after == rows_before


def test_patch_409_unknown_disposition(client, tmp_path):
    project, aid1, _aid2, fid, _pid = setup_basic(client, tmp_path)
    # Simulate corrupt-history recovery output: disposition 'unknown'.
    with acquire_history_lock(project):
        history, status = load_history(project)
        assert status == "ok"
        history["findings"][fid]["disposition"] = "unknown"
        history["findings"][fid]["disposition_unrecoverable"] = True
        history["unrecoverable_dispositions"] = [fid]
        save_history(project, history)
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 409, resp.text
    assert resp.json()["error"] == "disposition_unrecoverable"
    assert read_history(project)["findings"][fid]["disposition"] == "unknown"


def test_patch_503_when_history_write_fails(client, tmp_path, monkeypatch):
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)

    def _boom(*a, **k):
        raise OSError("simulated unwritable .vulnora dir")

    monkeypatch.setattr(server_app, "save_history", _boom)
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"] == "disposition_store_unavailable"
    # SQLite untouched, disposition unchanged everywhere.
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "open"
    assert read_history(project)["findings"][fid]["disposition"] == "open"


def test_patch_503_project_absent(client, tmp_path):
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    shutil.rmtree(project)
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"] == "disposition_store_unavailable"
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "open"


def test_patch_503_no_history(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding()
    data = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                           stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, data)
    assert client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)}).status_code == 200
    resp = client.patch(f"/api/assessments/aabbccddeeff/findings/{f1['id']}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"] == "disposition_store_unavailable"


def test_patch_503_corrupt_history(client, tmp_path):
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    (project / ".vulnora" / "history.json").write_text("{not json")
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"] == "disposition_store_unavailable"
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "open"


# --- Out-of-order imports ---------------------------------------------------

def test_older_import_after_disposition_is_noop(client, tmp_path):
    project, aid1, aid2, fid, pid = setup_basic(client, tmp_path)
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200
    # Re-import the OLDER assessment: disposition must not move.
    assert client.post(f"/api/assessments/{aid1}/import",
                       json={"path": str(project)}).status_code == 200
    assert read_history(project)["findings"][fid]["disposition"] == "acknowledged"
    row = db_mod.get_finding_history(pid, fid)
    assert row["disposition"] == "acknowledged"
    assert row["last_assessment_id"] == aid2


def test_reimport_same_assessment_is_noop(client, tmp_path):
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    before = db_mod.get_finding_history(pid, fid)
    assert client.post(f"/api/assessments/{aid1}/import",
                       json={"path": str(project)}).status_code == 200
    after = db_mod.get_finding_history(pid, fid)
    assert after["last_assessment_id"] == before["last_assessment_id"]
    assert after["updated_at"] == before["updated_at"]
    assert after["disposition"] == before["disposition"]


# --- Reconciliation ---------------------------------------------------------

def test_reconciliation_consistent_mismatch_repair(client, tmp_path):
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    assert client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "false-positive"}).status_code == 200
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200, got.text
    assert got.json() == {"consistent": True, "mismatches": []}
    # Deliberately introduce a mismatch in the projection.
    conn = db_mod.connect()
    try:
        with conn:
            conn.execute("UPDATE finding_history SET disposition='open',"
                         " history_checksum='stale' WHERE project_id=? AND finding_id=?",
                         (pid, fid))
    finally:
        conn.close()
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200
    body = got.json()
    assert body["consistent"] is False
    fields = {(m["finding_id"], m["field"]) for m in body["mismatches"]}
    assert (fid, "disposition") in fields
    assert (None, "history_checksum") in fields
    # Repair re-derives from history.json (history wins).
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json()["consistent"] is True
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "false-positive"
    assert client.get(f"/api/projects/{pid}/history-consistency").json()["consistent"] is True


def test_consistency_unknown_project(client):
    assert client.get(f"/api/projects/{'c' * 64}/history-consistency").status_code == 404
    assert client.post(f"/api/projects/{'c' * 64}/history-consistency").status_code == 404
    assert client.get("/api/projects/not-hex/history-consistency").status_code == 400


def test_crash_between_writes_detected_and_repaired(client, tmp_path, monkeypatch):
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)

    def _boom(*a, **k):
        raise RuntimeError("simulated SQLite failure after JSON commit")

    with monkeypatch.context() as mp:
        mp.setattr(db_mod, "write_history_projection", _boom)
        resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                            json={"status": "acknowledged"})
    assert resp.status_code >= 500, resp.text
    # Authoritative store is correct; projection is stale.
    assert read_history(project)["findings"][fid]["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "open"
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200
    assert got.json()["consistent"] is False
    assert any(m["field"] == "history_checksum"
               for m in got.json()["mismatches"])
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200
    assert repaired.json()["consistent"] is True
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "acknowledged"


# --- Ordering ----------------------------------------------------------------

def test_list_findings_ordered_by_created_at(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    aids = []
    for aid, created, rule in (("333333333333", "2026-11-03T00:00:00+00:00", "RULE-3"),
                               ("111111111111", "2026-11-01T00:00:00+00:00", "RULE-1"),
                               ("222222222222", "2026-11-02T00:00:00+00:00", "RULE-2")):
        f = make_finding(rule=rule)
        data = make_assessment(project, aid, created,
                               stamp([f], created))
        write_assessment_file(project, data)
        aids.append(aid)
    # Import out of chronological order on purpose.
    for aid in ("333333333333", "111111111111", "222222222222"):
        assert client.post(f"/api/assessments/{aid}/import",
                           json={"path": str(project)}).status_code == 200
    rows = client.get("/api/findings").json()
    assert [r["assessment_id"] for r in rows] == [
        "111111111111", "222222222222", "333333333333"]


# --- Legacy import -----------------------------------------------------------

def test_legacy_assessment_import(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding()
    for key in ("lifecycle", "disposition", "disposition_unrecoverable",
                "sources", "possible_previous_id",
                "reappeared_despite_manual_resolution"):
        f1.pop(key, None)
    data = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                           stamp([dict(f1)], "2026-11-01T00:00:00+00:00"),
                           with_phase4=False)
    for key in ("lifecycle", "disposition", "disposition_unrecoverable",
                "sources", "possible_previous_id",
                "reappeared_despite_manual_resolution"):
        data["findings"][0].pop(key, None)
    assert "project_id" not in data
    write_assessment_file(project, data)
    resp = client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)})
    assert resp.status_code == 200, resp.text
    pid = project_id_for(project)
    row = db_mod.get_finding_history(pid, f1["id"])
    assert row is not None
    assert row["disposition"] == "open"
    assert row["lifecycle"] == "existing"
    assert row["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert row["history_checksum"] is None  # no history.json: CLI owns it
    assert not (project / ".vulnora" / "history.json").exists()
    got = client.get(f"/api/assessments/aabbccddeeff/findings/{f1['id']}")
    assert got.json()["status"] == "open"
    assert got.json()["disposition"] == "open"
    # A later assessment carrying the finding in `resolved` imports as resolved.
    resolved = stamp([dict(f1)], "2026-11-02T00:00:00+00:00",
                     lifecycle="resolved", status="open")
    a2 = make_assessment(project, "112233445566", "2026-11-02T00:00:00+00:00",
                         [], resolved=resolved, with_phase4=False)
    write_assessment_file(project, a2)
    assert client.post("/api/assessments/112233445566/import",
                       json={"path": str(project)}).status_code == 200
    row = db_mod.get_finding_history(pid, f1["id"])
    assert row["lifecycle"] == "resolved"
    assert row["last_assessment_id"] == "112233445566"


def test_import_rejects_malformed_resolved(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding()
    data = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                           stamp([dict(f1)], "2026-11-01T00:00:00+00:00"),
                           resolved=[{"id": "bad"}])
    write_assessment_file(project, data)
    resp = client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)})
    assert resp.status_code >= 400, resp.text
    assert client.get("/api/assessments/aabbccddeeff").status_code == 404


def test_import_still_redacts_secrets_and_preserves_paths(client, tmp_path):
    """Selective re-redaction: a secret smuggled in a finding excerpt
    must not persist, while a long digit-containing project path (which
    the old whole-dict redaction destroyed as a 'high-entropy token')
    and the 64-hex project_id must survive verbatim."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding()
    f1["evidence"] = [{"file": "app/page.ts", "line": 10,
                       "excerpt": "const k = 'API_KEY=Ab123456';",
                       "scanner_rule_id": "RULE-1"}]
    data = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                           stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, data)
    assert client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)}).status_code == 200
    stored = db_mod.get_assessment("aabbccddeeff")
    assert "Ab123456" not in json.dumps(stored)
    assert "***REDACTED***" in json.dumps(stored["findings"][0]["evidence"])
    # Structural fields survived verbatim.
    assert stored["project"] == str(project)
    assert stored["project_id"] == project_id_for(project)
    assert db_mod.get_project(project_id_for(project))["path"] == str(project)


# --- Concurrency --------------------------------------------------------------

def test_concurrent_import_and_patch(client, tmp_path):
    project, aid1, aid2, fid, pid = setup_basic(client, tmp_path)
    a1 = json.loads((project / ".vulnora" / "assessments" / f"{aid1}.json").read_text())
    a2 = json.loads((project / ".vulnora" / "assessments" / f"{aid2}.json").read_text())

    def _import_loop():
        for _ in range(5):
            db_mod.save_assessment(json.loads(json.dumps(a1)))
            db_mod.save_assessment(json.loads(json.dumps(a2)))

    t = threading.Thread(target=_import_loop)
    t.start()
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    t.join()
    assert resp.status_code == 200, resp.text
    assert read_history(project)["findings"][fid]["disposition"] == "acknowledged"
    row = db_mod.get_finding_history(pid, fid)
    assert row["disposition"] == "acknowledged"
    assert row["last_assessment_id"] == aid2  # no older-over-newer overwrite


def test_concurrent_scan_and_patch(client, tmp_path):
    with fixture_copy(tmp_path, "vulnerable-nextjs-supabase") as copy:
        run_cli_scan(copy)
        aid1 = newest_assessment_id(copy)
        assert client.post(f"/api/assessments/{aid1}/import",
                           json={"path": str(copy)}).status_code == 200
        data = json.loads((copy / ".vulnora" / "assessments" / f"{aid1}.json").read_text())
        assert data["summary"]["total"] == 51  # Stage 5: 54 -> 51
        fid = data["findings"][0]["id"]
        pid = project_id_for(copy)
        results: dict = {}

        def _scan():
            run_cli_scan(copy)
            results["scan"] = "done"

        def _patch():
            import time as _time
            _time.sleep(0.3)
            c = TestClient(server_app.app, raise_server_exceptions=False,
                     headers={"Authorization": f"Bearer {_TEST_TOKEN}"})
            results["patch"] = c.patch(
                f"/api/assessments/{aid1}/findings/{fid}/status",
                json={"status": "acknowledged"})

        t_scan = threading.Thread(target=_scan)
        t_patch = threading.Thread(target=_patch)
        t_scan.start()
        t_patch.start()
        t_scan.join(timeout=900)
        t_patch.join(timeout=60)
        assert results.get("scan") == "done"
        assert results["patch"].status_code == 200, results["patch"].text
        assert read_history(copy)["findings"][fid]["disposition"] == "acknowledged"
        assert db_mod.get_finding_history(pid, fid)["disposition"] == "acknowledged"
        # The scan's new assessment imports with the disposition preserved.
        aid2 = newest_assessment_id(copy)
        assert aid2 != aid1
        assert client.post(f"/api/assessments/{aid2}/import",
                           json={"path": str(copy)}).status_code == 200
        got = client.get(f"/api/assessments/{aid2}/findings/{fid}")
        assert got.json()["disposition"] == "acknowledged"


# --- End-to-end: disposition survives a rescan -------------------------------

def test_disposition_end_to_end_rescan(client, tmp_path):
    with fixture_copy(tmp_path, "vulnerable-nextjs-supabase") as copy:
        run_cli_scan(copy)
        aid1 = newest_assessment_id(copy)
        assert client.post(f"/api/assessments/{aid1}/import",
                           json={"path": str(copy)}).status_code == 200
        data = json.loads((copy / ".vulnora" / "assessments" / f"{aid1}.json").read_text())
        fid = data["findings"][0]["id"]
        assert client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                            json={"status": "acknowledged"}).status_code == 200
        # Rescan through the dashboard path (POST /api/scans starts a
        # background job now; poll it to completion).
        resp = client.post("/api/scans", json={"path": str(copy)})
        assert resp.status_code == 202, resp.text
        job = poll_scan_job(client, resp.json()["job_id"])
        _assert_real_scan_job(job)
        assert job["summary"]["total"] == 51  # Stage 5: 54 -> 51
        aid2 = job["assessment_id"]
        assert aid2 != aid1
        for aid in (aid1, aid2):
            got = client.get(f"/api/assessments/{aid}/findings/{fid}")
            assert got.status_code == 200
            assert got.json()["disposition"] == "acknowledged", aid
        # And the new assessment JSON itself carries the disposition.
        data2 = json.loads((copy / ".vulnora" / "assessments" / f"{aid2}.json").read_text())
        assert data2["findings"][0]["disposition"] == "acknowledged"


# --- Server health + clean scan ----------------------------------------------

def test_health_and_clean_scan_import(client, tmp_path):
    assert client.get("/api/health").json() == {
        "status": "ok", "version": "0.1.0", "mode": "local-prototype"}
    with fixture_copy(tmp_path, "clean-nextjs-supabase") as copy:
        resp = client.post("/api/scans", json={"path": str(copy)})
        assert resp.status_code == 202, resp.text
        job = poll_scan_job(client, resp.json()["job_id"])
        _assert_real_scan_job(job)
        assert job["summary"]["total"] == 0

# --- Review fixes: import identity, planted dispositions, re-import --------
def test_import_stale_identity_first_then_owner(client, tmp_path):
    """D-1: a stale-identity import must not poison the projects table
    or wedge the legitimate owner. Importing B carrying A's id succeeds
    (corrected to B); importing A afterwards also succeeds."""
    proj_a = tmp_path / "projA"
    proj_b = tmp_path / "projB"
    proj_a.mkdir()
    proj_b.mkdir()
    f = make_finding()
    data_b = make_assessment(proj_b, "bbbbbbbbbbbb", "2026-11-01T00:00:00+00:00",
                             stamp([dict(f)], "2026-11-01T00:00:00+00:00"))
    data_b["project_id"] = project_id_for(proj_a)  # stale identity
    write_assessment_file(proj_b, data_b)
    assert client.post("/api/assessments/bbbbbbbbbbbb/import",
                       json={"path": str(proj_b)}).status_code == 200
    data_a = make_assessment(proj_a, "aaaaaaaaaaaa", "2026-11-01T00:00:00+00:00",
                             stamp([dict(f)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(proj_a, data_a)
    resp = client.post("/api/assessments/aaaaaaaaaaaa/import",
                       json={"path": str(proj_a)})
    assert resp.status_code == 200, resp.text
    assert db_mod.get_project(project_id_for(proj_a))["path"] == str(proj_a.resolve())
    assert db_mod.get_project(project_id_for(proj_b))["path"] == str(proj_b.resolve())
    assert db_mod.get_assessment("bbbbbbbbbbbb")["project_id"] == project_id_for(proj_b)


def test_crafted_import_cannot_plant_disposition(client, tmp_path):
    """§4-D1: an imported assessment must not plant a disposition into
    authoritative history.json — not a valid human value, and not an
    unvalidated string. New findings always start `open`."""
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    planted = make_finding(rule="RULE-PLANTED", asset="app/planted.ts",
                           status="acknowledged")
    bogus = make_finding(rule="RULE-BOGUS", asset="app/bogus.ts",
                         status="bogus-value")
    data = make_assessment(project, "cccccccccccc", "2026-11-03T00:00:00+00:00",
                           [planted, bogus])
    write_assessment_file(project, data)
    assert client.post("/api/assessments/cccccccccccc/import",
                       json={"path": str(project)}).status_code == 200
    history = read_history(project)
    assert history["findings"][planted["id"]]["disposition"] == "open"
    assert history["findings"][bogus["id"]]["disposition"] == "open"
    assert "bogus-value" not in json.dumps(history)
    assert history["findings"][fid]["disposition"] == "open"  # untouched


def test_reimport_after_patch_preserves_findings_status(client, tmp_path):
    """§4-D2: re-importing the same assessment after a PATCH must not
    clobber the PATCH-written findings.status / embedded data_json."""
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200, resp.text
    resp = client.post(f"/api/assessments/{aid1}/import",
                       json={"path": str(project)})
    assert resp.status_code == 200, resp.text
    conn = sqlite3.connect(db_mod.DB_PATH)
    row = conn.execute(
        "SELECT status, data_json FROM findings WHERE assessment_id=? AND finding_id=?",
        (aid1, fid)).fetchone()
    conn.close()
    assert row[0] == "acknowledged"
    assert json.loads(row[1])["status"] == "acknowledged"
    assert json.loads(row[1])["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "acknowledged"


def test_get_assessment_shows_live_disposition(client, tmp_path):
    """§4-D3: GET /api/assessments/{aid} must overlay live dispositions
    like list/get-finding do, not return the raw scan-time snapshot."""
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)
    resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200, resp.text
    got = client.get(f"/api/assessments/{aid1}")
    assert got.status_code == 200
    f = [x for x in got.json()["findings"] if x["id"] == fid][0]
    assert f["disposition"] == "acknowledged"
    assert f["status"] == "acknowledged"


def test_finding_read_flags_stale_projection(client, tmp_path, monkeypatch):
    """§4-D4: after a crash between the history.json write and the
    SQLite update, a finding read must flag projection_stale; after
    repair it clears and the live disposition is served."""
    project, aid1, _aid2, fid, pid = setup_basic(client, tmp_path)

    def _boom(*a, **k):
        raise RuntimeError("simulated SQLite failure after JSON commit")

    with monkeypatch.context() as mp:
        mp.setattr(db_mod, "write_history_projection", _boom)
        resp = client.patch(f"/api/assessments/{aid1}/findings/{fid}/status",
                            json={"status": "acknowledged"})
    assert resp.status_code >= 500, resp.text
    got = client.get(f"/api/assessments/{aid1}/findings/{fid}")
    assert got.status_code == 200
    assert got.json()["projection_stale"] is True
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200
    assert repaired.json()["consistent"] is True
    got = client.get(f"/api/assessments/{aid1}/findings/{fid}")
    assert got.json()["projection_stale"] is False
    assert got.json()["disposition"] == "acknowledged"


def test_patch_digit_path_end_to_end(client, tmp_path):
    """O-3: PATCH through a digit-containing path (and a 64-hex path
    segment) must preserve project_id end-to-end — the redaction bug
    class that destroyed digit paths in save_history/import."""
    for name, aid in (("p4srv1234567890", "aabbccddeeff"),
                      ("a" * 64, "112233445566")):
        project = tmp_path / name / "proj"
        project.mkdir(parents=True)
        f1 = make_finding()
        fid = f1["id"]
        a1 = make_assessment(project, aid, "2026-11-01T00:00:00+00:00",
                             stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
        write_assessment_file(project, a1)
        pid = seed_history(project, [a1])
        assert client.post(f"/api/assessments/{aid}/import",
                           json={"path": str(project)}).status_code == 200
        resp = client.patch(f"/api/assessments/{aid}/findings/{fid}/status",
                            json={"status": "acknowledged"})
        assert resp.status_code == 200, resp.text
        assert read_history(project)["findings"][fid]["disposition"] == "acknowledged"
        assert read_history(project)["project_id"] == pid
        assert db_mod.get_finding_history(pid, fid)["disposition"] == "acknowledged"
        assert db_mod.get_project(pid)["path"] == str(project.resolve())


def test_migration_step6_recomputes_stale_project_id(client, tmp_path, monkeypatch):
    """D-1 (migration): a DB whose assessments carry a stale embedded
    project_id must migrate cleanly — step 6 recomputes from path, so
    connect() never wedges with an IntegrityError."""
    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT)")
    conn.execute("INSERT INTO schema_version VALUES (5, '2026-11-01T00:00:00+00:00')")
    # Real pre-Phase-4 baseline schema (server/db.py _create_base_tables).
    conn.execute("""CREATE TABLE assessments (
        id TEXT PRIMARY KEY, project_name TEXT, target TEXT, created_at TEXT,
        total INTEGER, by_severity_json TEXT, scanner_status_json TEXT, data_json TEXT)""")
    conn.execute("""CREATE TABLE findings (
        assessment_id TEXT, finding_id TEXT, severity TEXT, confidence TEXT,
        source_scanner TEXT, rule_id TEXT, title TEXT, category TEXT,
        asset TEXT, status TEXT, data_json TEXT,
        PRIMARY KEY (assessment_id, finding_id))""")
    proj_a = tmp_path / "projA"
    proj_b = tmp_path / "projB"
    proj_a.mkdir()
    proj_b.mkdir()
    # A1: pre-Phase-4 row, no embedded project_id.
    a1 = make_assessment(proj_a, "aaaaaaaaaaaa", "2026-11-01T00:00:00+00:00",
                         stamp([make_finding()], "2026-11-01T00:00:00+00:00"),
                         with_phase4=False)
    # A2: Phase-4-era row carrying a STALE embedded id (owner A's id,
    # path of B).
    a2 = make_assessment(proj_b, "bbbbbbbbbbbb", "2026-11-01T00:00:00+00:00",
                         stamp([make_finding()], "2026-11-01T00:00:00+00:00"))
    a2["project_id"] = project_id_for(proj_a)
    for data in (a1, a2):
        conn.execute(
            "INSERT INTO assessments VALUES (?,?,?,?,?,?,?,?)",
            (data["id"], data["project_name"], data["target"],
             data["created_at"], data["summary"]["total"], "{}",
             json.dumps(data.get("scanner_status", {})), json.dumps(data)))
        for f in data["findings"]:
            conn.execute(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (data["id"], f["id"], f["severity"], f["confidence"],
                 f["source_scanner"], f["rule_id"], f["title"], f["category"],
                 f["asset"], f["status"], json.dumps(f)))
    conn.commit()
    conn.close()
    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    conn = db_mod.connect()  # runs migrations 6-8
    vers = [r[0] for r in conn.execute(
        "SELECT version FROM schema_version ORDER BY version")]
    assert vers == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    assert conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 2
    row_b = conn.execute("SELECT id, path FROM projects WHERE path=?",
                         (str(proj_b.resolve()),)).fetchone()
    assert row_b[0] == project_id_for(proj_b)  # recomputed, not the stale id
    conn.close()
    # Rerun is safe.
    conn = db_mod.connect()
    assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 2
    conn.close()


def test_server_merge_never_narrows_sources(tmp_path):
    """§1 (server): merging a newer singleton snapshot into a stored
    multi-source record must union sources, never narrow to [trivy]."""
    project = tmp_path / "proj"
    project.mkdir()
    f = make_finding(rule="CVE-2020-1", asset="package-lock.json",
                     scanner="trivy", line=None)
    stored = {"findings": {f["id"]: {
        "first_seen": "2026-11-01T00:00:00+00:00",
        "last_seen": "2026-11-01T00:00:00+00:00", "lifecycle": "existing",
        "disposition": "open", "disposition_unrecoverable": False,
        "disposition_updated_at": None, "last_assessment_id": "aabbccddeeff",
        "resolved_at": None, "reappeared_count": 0, "coverage_gap": False,
        "possible_previous_id": None, "scanner": "trivy",
        "sources": ["osv-scanner", "trivy"], "rule_id": "CVE-2020-1",
        "asset": "package-lock.json", "severity": "high", "title": "t"}}}
    # Newer snapshot, pre-Phase-4 style: no sources field.
    incoming = dict(f)
    incoming.pop("sources", None)
    incoming["first_seen"] = "2026-11-02T00:00:00+00:00"
    incoming["last_seen"] = "2026-11-02T00:00:00+00:00"
    data = {"id": "112233445566", "created_at": "2026-11-02T00:00:00+00:00",
            "scanner_status": {"trivy": "ok", "osv-scanner": "ok"},
            "findings": [incoming]}
    db_mod._merge_assessment_into_history(stored, data)
    assert stored["findings"][f["id"]]["sources"] == ["osv-scanner", "trivy"]
