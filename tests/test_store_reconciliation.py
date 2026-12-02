"""Phase 8 Milestone 1 tests: Assessment Store Reconciliation.

Covers the two stores (CLI JSON: .vulnora/assessments/*.json +
.vulnora/history.json; server SQLite projection) and the reconciliation
mechanism between them: duplicate imports are idempotent, an interrupted
sync (crash between the history.json write and the SQLite projection
write, or between the assessment commit and the history merge) is
detectable via the consistency endpoint and repairable without data
loss, reconciliation failures are visible in API responses instead of
silent success, and dispositions / remediation state / risk assessments
/ aliases survive reconciliation. Repair re-derives from history.json
only -- never the reverse.

All tests use a temp DB (monkeypatched db.DB_PATH) and temp project
dirs; the real server/data/vulnora.db and the real fixtures are never
touched.
"""
from __future__ import annotations

import json
import sys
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
    load_history,
    project_id_for,
    save_history,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity,
)
from vulnora_cli.risk import RiskEngine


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
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    return tmp_path


@pytest.fixture()
def client():
    return TestClient(server_app.app, raise_server_exceptions=False,
                      headers={"Authorization": f"Bearer {_TEST_TOKEN}"})


# --- local builders (same shape as tests/test_server_phase4.py) ----------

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


def make_risk_finding() -> dict:
    """A corroborated critical dependency finding with a Phase 7 risk
    assessment attached (score 90.0, band critical, model risk-model-v1)."""
    f = Finding.new(
        title="CVE-2020-1: test", description="test finding",
        category="dependency", severity=Severity.critical,
        confidence=Confidence.corroborated, source_scanner="trivy",
        rule_id="CVE-2020-1", cve="CVE-2020-1", package="next",
        installed_version="14.2.32", asset="package-lock.json",
        provenance=Provenance.deterministic)
    RiskEngine().attach_all([f])
    d = f.model_dump(mode="json")
    d["status"] = "open"
    d["disposition"] = "open"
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
            "scanner_status": {"semgrep": "ok", "trivy": "ok"}, "findings": findings,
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


def _import(client, project: Path, aid: str):
    resp = client.post(f"/api/assessments/{aid}/import",
                       json={"path": str(project)})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _risk_columns(aid: str, fid: str) -> tuple:
    conn = db_mod.connect()
    try:
        row = conn.execute(
            "SELECT risk_score, risk_band FROM findings"
            " WHERE assessment_id=? AND finding_id=?",
            (aid, fid)).fetchone()
        return (row["risk_score"], row["risk_band"]) if row else (None, None)
    finally:
        conn.close()


def _finding_row_count(aid: str) -> int:
    conn = db_mod.connect()
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM findings WHERE assessment_id=?",
            (aid,)).fetchone()[0]
    finally:
        conn.close()


# --- Duplicate imports ------------------------------------------------------

def test_duplicate_import_is_idempotent(client, tmp_path):
    """Same assessment imported twice = one stored record, no
    disposition / remediation / risk loss, history checksum stable."""
    project = tmp_path / "proj"
    project.mkdir()
    f = make_risk_finding()
    fid = f["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)
    pid = seed_history(project, [a1])
    first = _import(client, project, "aabbccddeeff")
    assert first["id"] == "aabbccddeeff"
    assert first["projection_sync"]["status"] == "ok", first
    # Human state + risk are set after the first import.
    assert client.patch(
        "/api/assessments/aabbccddeeff/findings/" + fid + "/status",
        json={"status": "acknowledged"}).status_code == 200
    assert client.patch(
        "/api/assessments/aabbccddeeff/findings/" + fid + "/remediation-state",
        json={"state": "in_progress"}).status_code == 200
    assert _risk_columns("aabbccddeeff", fid) == (90.0, "critical")
    checksum_before = read_history(project)["checksum"]
    assert len(client.get("/api/assessments").json()) == 1
    assert _finding_row_count("aabbccddeeff") == 1
    # Duplicate import: same id, ok sync, nothing duplicated or lost.
    second = _import(client, project, "aabbccddeeff")
    assert second["id"] == "aabbccddeeff"
    assert second["projection_sync"]["status"] == "ok", second
    assert len(client.get("/api/assessments").json()) == 1
    assert _finding_row_count("aabbccddeeff") == 1
    assert read_history(project)["checksum"] == checksum_before
    rec = read_history(project)["findings"][fid]
    assert rec["disposition"] == "acknowledged"
    assert rec["remediation_state"] == "in_progress"
    assert len(rec["remediation_state_history"]) == 1
    row = db_mod.get_finding_history(pid, fid)
    assert row["disposition"] == "acknowledged"
    assert row["remediation_state"] == "in_progress"
    assert _risk_columns("aabbccddeeff", fid) == (90.0, "critical")
    stored = db_mod.get_assessment("aabbccddeeff")
    assert stored["findings"][0]["risk"]["score"] == 90.0
    assert stored["findings"][0]["risk"]["model_version"] == "risk-model-v1"
    assert client.get(f"/api/projects/{pid}/history-consistency").json() == {
        "consistent": True, "mismatches": []}


def test_duplicate_import_after_patch_keeps_projection_in_sync(client, tmp_path):
    """A duplicate import after a PATCH must not resurrect the stale
    snapshot status in the findings row (regression: _preserve_patched_status)."""
    project = tmp_path / "proj"
    project.mkdir()
    f = make_finding()
    fid = f["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)
    seed_history(project, [a1])
    _import(client, project, "aabbccddeeff")
    assert client.patch(
        "/api/assessments/aabbccddeeff/findings/" + fid + "/status",
        json={"status": "false-positive"}).status_code == 200
    _import(client, project, "aabbccddeeff")
    got = client.get(f"/api/assessments/aabbccddeeff/findings/{fid}").json()
    assert got["status"] == "false-positive"
    assert got["disposition"] == "false-positive"


# --- Interrupted sync --------------------------------------------------------

def test_interrupted_import_sync_after_history_write(client, tmp_path, monkeypatch):
    """Crash between the history.json write and the SQLite projection
    write during import: detectable (checksum + missing_in_sqlite),
    flagged on reads, repairable without data loss."""
    project = tmp_path / "proj"
    project.mkdir()
    f0 = make_finding(rule="RULE-0")
    a0 = make_assessment(project, "000000000000", "2026-10-01T00:00:00+00:00",
                         stamp([dict(f0)], "2026-10-01T00:00:00+00:00"))
    write_assessment_file(project, a0)
    pid = seed_history(project, [a0])
    _import(client, project, "000000000000")
    f1 = make_finding(rule="RULE-1")
    fid1 = f1["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)

    def _boom(*a, **k):
        raise RuntimeError("simulated SQLite failure after JSON commit")

    with monkeypatch.context() as mp:
        mp.setattr(db_mod, "write_history_projection", _boom)
        resp = client.post("/api/assessments/aabbccddeeff/import",
                           json={"path": str(project)})
    # The import itself succeeded (assessment stored) but the sync
    # failure is visible in the response, not a silent 200.
    assert resp.status_code == 200, resp.text
    assert resp.json()["projection_sync"]["status"] == "failed", resp.json()
    assert resp.json()["projection_sync"]["error"] == "history_merge_failed"
    # Authoritative store merged the finding; the projection did not.
    assert fid1 in read_history(project)["findings"]
    assert db_mod.get_finding_history(pid, fid1) is None
    assert db_mod.get_assessment("aabbccddeeff") is not None
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200
    body = got.json()
    assert body["consistent"] is False
    fields = {(m["finding_id"], m["field"]) for m in body["mismatches"]}
    assert (fid1, "missing_in_sqlite") in fields
    assert (None, "history_checksum") in fields
    # Reads flag the staleness instead of silently serving old data.
    listed = client.get("/api/findings",
                        params={"assessment_id": "aabbccddeeff"}).json()
    assert listed[0]["projection_stale"] is True
    # Repair re-derives from history.json; nothing is lost.
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json()["consistent"] is True
    assert repaired.json()["repair"]["assessments_remerged"] == []
    assert repaired.json()["repair"]["projection_rows_rederived"] == 2
    assert db_mod.get_finding_history(pid, fid1)["disposition"] == "open"
    assert client.get("/api/findings",
                      params={"assessment_id": "aabbccddeeff"}
                      ).json()[0]["projection_stale"] is False


def test_interrupted_import_before_merge(client, tmp_path, monkeypatch):
    """Crash after the assessment rows commit but before the history
    merge runs: history.json and the projection agree with each other
    while the assessment's findings are missing from both. The
    consistency check must catch this via assessment coverage, and
    repair must re-merge the stored assessment (never fabricate)."""
    project = tmp_path / "proj"
    project.mkdir()
    f0 = make_finding(rule="RULE-0")
    a0 = make_assessment(project, "000000000000", "2026-10-01T00:00:00+00:00",
                         stamp([dict(f0)], "2026-10-01T00:00:00+00:00"))
    write_assessment_file(project, a0)
    pid = seed_history(project, [a0])
    _import(client, project, "000000000000")
    f1 = make_finding(rule="RULE-1")
    fid1 = f1["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)

    def _crash(*a, **k):
        raise RuntimeError("simulated crash between commit and sync")

    with monkeypatch.context() as mp:
        mp.setattr(db_mod, "_sync_projection_for_import", _crash)
        resp = client.post("/api/assessments/aabbccddeeff/import",
                           json={"path": str(project)})
    # Not an unstructured 500 for a durably stored assessment: the
    # import reports its sync outcome structurally.
    assert resp.status_code == 200, resp.text
    assert resp.json()["projection_sync"]["status"] == "failed", resp.json()
    assert db_mod.get_assessment("aabbccddeeff") is not None
    assert fid1 not in read_history(project)["findings"]
    assert db_mod.get_finding_history(pid, fid1) is None
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200
    body = got.json()
    assert body["consistent"] is False
    assert body["mismatches"] == [
        {"finding_id": fid1, "field": "assessment_not_merged",
         "history_value": None, "sqlite_value": "aabbccddeeff"}], body
    # Repair re-merges the stored assessment, then re-derives.
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json()["consistent"] is True
    assert repaired.json()["repair"]["assessments_remerged"] == ["aabbccddeeff"]
    assert repaired.json()["repair"]["history_changed"] is True
    assert fid1 in read_history(project)["findings"]
    assert read_history(project)["findings"][fid1]["disposition"] == "open"
    assert db_mod.get_finding_history(pid, fid1)["disposition"] == "open"
    assert db_mod.get_finding_history(pid, fid1)["last_assessment_id"] == "aabbccddeeff"


def test_checksum_mismatch_without_value_mismatch(client, tmp_path):
    """The checksum alone proves a crash between the two writes, even
    when every per-finding value happens to look consistent (§14d)."""
    project = tmp_path / "proj"
    project.mkdir()
    f = make_finding()
    fid = f["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)
    pid = seed_history(project, [a1])
    _import(client, project, "aabbccddeeff")
    assert client.patch(
        "/api/assessments/aabbccddeeff/findings/" + fid + "/status",
        json={"status": "false-positive"}).status_code == 200
    # Corrupt ONLY the recorded checksum; values stay in agreement.
    conn = db_mod.connect()
    try:
        with conn:
            conn.execute(
                "UPDATE finding_history SET history_checksum='stale'"
                " WHERE project_id=? AND finding_id=?", (pid, fid))
    finally:
        conn.close()
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200
    body = got.json()
    assert body["consistent"] is False
    assert body["mismatches"] == [
        {"finding_id": None, "field": "history_checksum",
         "history_value": read_history(project)["checksum"],
         "sqlite_value": "stale"}], body
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.json()["consistent"] is True
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "false-positive"
    assert db_mod.get_finding_history(pid, fid)["history_checksum"] == \
        read_history(project)["checksum"]


def test_import_with_corrupt_history_reports_failure(client, tmp_path):
    """An import while history.json is corrupt stores the assessment
    rows but must not silently claim the projection followed: the
    response carries the failure, existing projection rows are left
    untouched, and a later re-import (after the file is restored)
    converges."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding(rule="RULE-1")
    fid1 = f1["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)
    pid = seed_history(project, [a1])
    _import(client, project, "aabbccddeeff")
    assert client.patch(
        "/api/assessments/aabbccddeeff/findings/" + fid1 + "/status",
        json={"status": "acknowledged"}).status_code == 200
    # Corrupt history.json: valid JSON, stale checksum -> load says corrupt.
    hp = project / ".vulnora" / "history.json"
    good_bytes = hp.read_bytes()
    d = json.loads(good_bytes)
    d["findings"][fid1]["disposition"] = "open"
    hp.write_text(json.dumps(d))
    f2 = make_finding(rule="RULE-2")
    fid2 = f2["id"]
    a2 = make_assessment(project, "112233445566", "2026-11-02T00:00:00+00:00",
                         stamp([dict(f2)], "2026-11-02T00:00:00+00:00"))
    write_assessment_file(project, a2)
    resp = client.post("/api/assessments/112233445566/import",
                       json={"path": str(project)})
    assert resp.status_code == 200, resp.text
    sync = resp.json()["projection_sync"]
    assert sync["status"] == "failed", resp.json()
    assert sync["error"] == "history_corrupt", sync
    # Assessment stored; existing projection rows untouched.
    assert db_mod.get_assessment("112233445566") is not None
    assert db_mod.get_finding_history(pid, fid1)["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, fid2) is None
    # The consistency endpoint surfaces the corrupt store as 503.
    assert client.get(
        f"/api/projects/{pid}/history-consistency").status_code == 503
    # Restore the file; a re-import of the same assessment converges.
    hp.write_bytes(good_bytes)
    again = _import(client, project, "112233445566")
    assert again["projection_sync"]["status"] == "ok", again
    assert client.get(
        f"/api/projects/{pid}/history-consistency").json()["consistent"] is True
    assert db_mod.get_finding_history(pid, fid2)["disposition"] == "open"
    assert db_mod.get_finding_history(pid, fid1)["disposition"] == "acknowledged"


# --- Stale-projection detection ----------------------------------------------

def test_null_checksum_rows_do_not_flag_stale(client, tmp_path):
    """A projection-only row (NULL history_checksum, from a legacy
    import before history.json existed) means 'unknown', not 'stale':
    it must not flag every read of the project as stale, and must not
    report a checksum mismatch. The orphan itself is still reported
    (missing_in_history) and removed by repair."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding(rule="RULE-1")
    fid1 = f1["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f1)], "2026-11-01T00:00:00+00:00"),
                         with_phase4=False)
    write_assessment_file(project, a1)
    # Legacy import: no history.json -> projection-only, NULL checksum.
    assert _import(client, project, "aabbccddeeff")["projection_sync"] == {
        "status": "ok", "mode": "projection-only"}
    row = db_mod.get_finding_history(project_id_for(project), fid1)
    assert row is not None and row["history_checksum"] is None
    assert not (project / ".vulnora" / "history.json").exists()
    # history.json is later created (CLI backfill) covering only a
    # second assessment's finding -- F1's row is now an orphan with a
    # NULL checksum. Note the stored assessment a1 still exists, so
    # repair re-merges it (the finding is real scan data, not an
    # orphan to delete): the NULL checksum must still not flag
    # staleness or a checksum mismatch before that repair.
    f2 = make_finding(rule="RULE-2")
    fid2 = f2["id"]
    a2 = make_assessment(project, "112233445566", "2026-11-02T00:00:00+00:00",
                         stamp([dict(f2)], "2026-11-02T00:00:00+00:00"))
    write_assessment_file(project, a2)
    pid = seed_history(project, [a2])
    _import(client, project, "112233445566")
    got = client.get("/api/assessments/112233445566").json()
    assert got["findings"][0]["projection_stale"] is False
    body = client.get(f"/api/projects/{pid}/history-consistency").json()
    assert body["consistent"] is False
    fields = {(m["finding_id"], m["field"]) for m in body["mismatches"]}
    assert (fid1, "missing_in_history") in fields
    assert (fid1, "assessment_not_merged") in fields
    assert (None, "history_checksum") not in fields
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.json()["consistent"] is True
    # The stored assessment was re-merged, not deleted: F1 is real
    # scan data, so it lands in history.json and the projection.
    assert repaired.json()["repair"]["assessments_remerged"] == ["aabbccddeeff"]
    assert repaired.json()["repair"]["orphan_rows_removed"] == 0
    assert db_mod.get_finding_history(pid, fid1) is not None
    assert db_mod.get_finding_history(pid, fid2) is not None
    assert fid1 in read_history(project)["findings"]


def test_repair_removes_true_orphan_rows(client, tmp_path):
    """A projection row with no history record AND no stored assessment
    behind it is a true orphan: repair deletes it (re-derivation), and
    its NULL checksum still must not report a checksum mismatch."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding(rule="RULE-1")
    fid1 = f1["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f1)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)
    pid = seed_history(project, [a1])
    _import(client, project, "aabbccddeeff")
    bogus = "deadbeefdeadbeef"
    conn = db_mod.connect()
    try:
        with conn:
            conn.execute(
                "INSERT INTO finding_history(project_id, finding_id,"
                " first_seen, last_seen, lifecycle, disposition,"
                " last_assessment_id, updated_at, history_checksum, data_json)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (pid, bogus, "2026-11-01T00:00:00+00:00",
                 "2026-11-01T00:00:00+00:00", "existing", "open",
                 "aabbccddeeff", "2026-11-01T00:00:00+00:00", None, "{}"))
    finally:
        conn.close()
    body = client.get(f"/api/projects/{pid}/history-consistency").json()
    assert body["consistent"] is False
    fields = {(m["finding_id"], m["field"]) for m in body["mismatches"]}
    assert (bogus, "missing_in_history") in fields
    assert (None, "history_checksum") not in fields
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.json()["consistent"] is True
    assert repaired.json()["repair"]["orphan_rows_removed"] == 1
    assert repaired.json()["repair"]["assessments_remerged"] == []
    assert db_mod.get_finding_history(pid, bogus) is None
    assert db_mod.get_finding_history(pid, fid1) is not None


# --- Preservation across reconciliation --------------------------------------

def _make_canonical_setup(client, tmp_path):
    """Project with an old assessment (members M1..M3) and a new one
    (canonical CANON + a risk-carrying dependency finding), history
    seeded by backfill, both assessments imported. Returns
    (project, aid_old, aid_new, pid)."""
    project = tmp_path / "proj"
    project.mkdir()
    m1 = make_finding(rule="jwt", asset=".env.local", scanner="gitleaks",
                      line=3, severity="critical")
    m1["id"] = "a001000000000001"
    m1["category"] = "secret"
    m2 = make_finding(rule="VULNORA-NEXTJS-003", asset=".env.local",
                      scanner="vulnora-check", line=3, severity="critical")
    m2["id"] = "a001000000000002"
    m2["category"] = "secret"
    m3 = make_finding(rule="rules.vulnora-supabase-service-role-in-code",
                      asset="lib/client.ts", scanner="semgrep", line=5,
                      severity="critical")
    m3["id"] = "a001000000000003"
    m3["category"] = "secret"
    a_old = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                            stamp([m1, m2, m3], "2026-11-01T00:00:00+00:00"))
    canon = make_finding(rule="VULNORA-NEXTJS-003", asset=".env.local",
                         scanner="vulnora-check", line=3, severity="critical")
    # The canonical id is the token-computed one (sha256 of the
    # canonical key)[:16] -- the same id the live fixture's service-role
    # finding carries. A stated id that disagrees with the computed one
    # is a re-key, not the canonical id (server _compute_canonical_id).
    canon["id"] = "814ff0f2385d19cd"
    canon["canonical_id"] = "814ff0f2385d19cd"
    canon["canonical_key"] = "service-role:cd888de6e05acc80:browser-exposed"
    canon["credential_token"] = "cd888de6e05acc80"
    canon["key_name"] = "SUPABASE_SERVICE_ROLE_KEY"
    canon["contributing_rule_ids"] = sorted(
        {"jwt", "VULNORA-NEXTJS-003",
         "rules.vulnora-supabase-service-role-in-code"})
    canon["severities_by_source"] = {"gitleaks": "critical",
                                     "semgrep": "critical",
                                     "vulnora-check": "critical"}
    canon["severity_disagreement"] = False
    canon["sources"] = ["gitleaks", "semgrep", "vulnora-check"]
    canon["merged_from"] = [
        {"id": "a001000000000001", "rule_id": "jwt",
         "source_scanner": "gitleaks", "asset": ".env.local",
         "title": "jwt in .env.local", "description": "member",
         "severity": "critical"},
        {"id": "a001000000000002", "rule_id": "VULNORA-NEXTJS-003",
         "source_scanner": "vulnora-check", "asset": ".env.local",
         "title": "VULNORA-NEXTJS-003 in .env.local",
         "description": "member", "severity": "critical"},
        {"id": "a001000000000003",
         "rule_id": "rules.vulnora-supabase-service-role-in-code",
         "source_scanner": "semgrep", "asset": "lib/client.ts",
         "title": "service-role in lib/client.ts",
         "description": "member", "severity": "critical"},
    ]
    dep = make_risk_finding()
    dep_fid = dep["id"]
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-02T00:00:00+00:00"
    dep["first_seen"] = "2026-11-02T00:00:00+00:00"
    dep["last_seen"] = "2026-11-02T00:00:00+00:00"
    a_new = make_assessment(project, "112233445566", "2026-11-02T00:00:00+00:00",
                            [canon, dep])
    write_assessment_file(project, a_old)
    write_assessment_file(project, a_new)
    pid = seed_history(project, [a_old, a_new])
    _import(client, project, "aabbccddeeff")
    _import(client, project, "112233445566")
    return project, "aabbccddeeff", "112233445566", pid, dep_fid


def test_repair_preserves_dispositions_remediation_risk_and_aliases(
        client, tmp_path):
    """Forging stale values into the projection (disposition, remediation
    state, checksum) and repairing must restore the authoritative
    values, keep the alias map resolving, and leave risk columns and
    assessment ids untouched."""
    project, aid_old, aid_new, pid, dep_fid = _make_canonical_setup(
        client, tmp_path)
    canon = "814ff0f2385d19cd"
    assert client.patch(
        f"/api/assessments/{aid_new}/findings/{canon}/status",
        json={"status": "acknowledged"}).status_code == 200
    assert client.patch(
        f"/api/assessments/{aid_new}/findings/{canon}/remediation-state",
        json={"state": "in_progress"}).status_code == 200
    # Forge stale projection values (never the authoritative store).
    conn = db_mod.connect()
    try:
        with conn:
            conn.execute(
                "UPDATE finding_history SET disposition='open',"
                " remediation_state='not_started', history_checksum='stale'"
                " WHERE project_id=? AND finding_id=?", (pid, canon))
    finally:
        conn.close()
    assert db_mod.get_finding_history(pid, canon)["disposition"] == "open"
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json()["consistent"] is True
    row = db_mod.get_finding_history(pid, canon)
    assert row["disposition"] == "acknowledged"
    assert row["remediation_state"] == "in_progress"
    assert row["history_checksum"] == read_history(project)["checksum"]
    # Aliases still resolve; member rows still exist.
    conn = db_mod.connect()
    try:
        aliases = {r["old_id"]: r["canonical_id"] for r in conn.execute(
            "SELECT old_id, canonical_id FROM finding_id_aliases"
            " WHERE project_id=?", (pid,)).fetchall()}
        assert db_mod.resolve_alias(conn, pid, "a001000000000001") == canon
    finally:
        conn.close()
    assert aliases == {"a001000000000001": canon,
                       "a001000000000002": canon,
                       "a001000000000003": canon}
    assert db_mod.get_finding_history(pid, "a001000000000001") is not None
    # Risk + assessment identity untouched by the repair.
    assert _risk_columns(aid_new, dep_fid) == (90.0, "critical")
    stored = db_mod.get_assessment(aid_new)
    assert stored["id"] == aid_new
    assert stored["findings"][1]["risk"]["model_version"] == "risk-model-v1"
    assert [a["id"] for a in client.get("/api/assessments").json()] == [
        aid_new, aid_old]


def test_repair_never_overwrites_newer_authoritative_data(client, tmp_path):
    """A forged projection value must never flow back into history.json:
    repair takes the authoritative disposition, and a later re-import
    of an older snapshot (embedded status 'open') leaves it alone."""
    project = tmp_path / "proj"
    project.mkdir()
    f = make_finding()
    fid = f["id"]
    a1 = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                         stamp([dict(f)], "2026-11-01T00:00:00+00:00"))
    write_assessment_file(project, a1)
    pid = seed_history(project, [a1])
    _import(client, project, "aabbccddeeff")
    assert client.patch(
        "/api/assessments/aabbccddeeff/findings/" + fid + "/status",
        json={"status": "acknowledged"}).status_code == 200
    # Forge a conflicting value into the projection only.
    conn = db_mod.connect()
    try:
        with conn:
            conn.execute(
                "UPDATE finding_history SET disposition='false-positive',"
                " history_checksum='stale'"
                " WHERE project_id=? AND finding_id=?", (pid, fid))
    finally:
        conn.close()
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.json()["consistent"] is True
    assert read_history(project)["findings"][fid]["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "acknowledged"
    # Re-importing the older snapshot (embedded status 'open') after
    # the repair must not move the human disposition either.
    _import(client, project, "aabbccddeeff")
    assert read_history(project)["findings"][fid]["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, fid)["disposition"] == "acknowledged"
    assert client.get(
        f"/api/projects/{pid}/history-consistency").json()["consistent"] is True
