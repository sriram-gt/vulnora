"""Phase 6 Stage 7 tests: remediation-state API + migration step 10.

Covers: step 10 on a fresh DB and on a hand-built v9 DB (old rows
default correctly, data_json untouched, rerun-safe); PATCH
/api/assessments/{aid}/findings/{fid}/remediation-state (every
allowed transition, invalid transition -> 409 with allowed list,
unknown state / malformed body -> 400, alias resolution, same-state
200 no-op, 404s, 403 path confinement); GET/list overlay of the live
state; remediation_detail surfacing through the existing endpoints;
PATCH state preserved across re-import (F3-class); concurrent PATCH +
scan does not lose the PATCH.

All tests use a temp DB (monkeypatched db.DB_PATH) and temp project
dirs; the real server/data/vulnora.db and the real fixtures are never
touched.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import db as db_mod
import app as server_app
from fastapi.testclient import TestClient
from vulnora_cli.history import (
    acquire_history_lock,
    apply_scan,
    backfill_history,
    load_history,
    project_id_for,
    save_history,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity,
)
from vulnora_cli.remediation import Remediation, RemediationVerification
from vulnora_cli.scanners import STATUS_OK, ScannerResult

REPO = Path(__file__).resolve().parents[1]

TOKEN = "aabbccddeeff0011"
TOKEN_NEW = "1122334455667788"
CANON = "38e4b1abbe7e0357"
CANON_NEW = "422b49e41adbece3"
M1 = "a001000000000001"
M2 = "a002000000000002"
M3 = "a003000000000003"
MEMBERS = (M1, M2, M3)
ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner"}
ALL5 = set(ALL_SCANNERS) | {"vulnora-check"}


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


def make_member(fid: str, rule: str, asset: str, scanner: str,
                line: int | None) -> dict:
    d = make_finding(rule=rule, asset=asset, scanner=scanner, line=line,
                     severity="critical", status="open")
    d["id"] = fid
    d["category"] = "secret"
    return d


def member_entries() -> list[dict]:
    return [
        {"id": M1, "rule_id": "jwt", "source_scanner": "gitleaks",
         "asset": ".env.local", "title": "jwt in .env.local",
         "description": "member", "severity": "critical"},
        {"id": M2, "rule_id": "VULNORA-NEXTJS-003",
         "source_scanner": "vulnora-check", "asset": ".env.local",
         "title": "VULNORA-NEXTJS-003 in .env.local",
         "description": "member", "severity": "critical"},
        {"id": M3, "rule_id": "rules.vulnora-supabase-service-role-in-code",
         "source_scanner": "semgrep", "asset": "lib/client.ts",
         "title": "service-role in lib/client.ts",
         "description": "member", "severity": "critical"},
    ]


def make_canonical(cid: str = CANON, token: str = TOKEN,
                   members: list[dict] | None = None,
                   status: str = "open") -> dict:
    d = make_finding(rule="VULNORA-NEXTJS-003", asset=".env.local",
                     scanner="vulnora-check", line=3, severity="critical",
                     status=status)
    d["id"] = cid
    d["category"] = "secret"
    d["canonical_id"] = cid
    d["canonical_key"] = f"service-role:{token}:browser-exposed"
    d["credential_token"] = token
    d["key_name"] = "SUPABASE_SERVICE_ROLE_KEY"
    d["contributing_rule_ids"] = sorted(
        {"jwt", "VULNORA-NEXTJS-003",
         "rules.vulnora-supabase-service-role-in-code"})
    d["severities_by_source"] = {"gitleaks": "critical",
                                 "semgrep": "critical",
                                 "vulnora-check": "critical"}
    d["severity_disagreement"] = False
    d["sources"] = ["gitleaks", "semgrep", "vulnora-check"]
    d["merged_from"] = members if members is not None else member_entries()
    return d


def make_members() -> list[dict]:
    return [
        make_member(M1, "jwt", ".env.local", "gitleaks", 3),
        make_member(M2, "VULNORA-NEXTJS-003", ".env.local", "vulnora-check", 3),
        make_member(M3, "rules.vulnora-supabase-service-role-in-code",
                    "lib/client.ts", "semgrep", 5),
    ]


def make_assessment(project: Path, aid: str, created_at: str,
                    findings: list[dict], resolved: list[dict] | None = None,
                    with_phase4: bool = True) -> dict:
    by_sev = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("critical", "high", "medium", "low", "info")}
    data = {"id": aid, "project": str(project), "project_name": project.name,
            "target": str(project), "created_at": created_at, "discovery": {},
            "scanner_status": {"semgrep": "ok", "gitleaks": "ok",
                               "vulnora-check": "ok"},
            "findings": findings,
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


def setup_migrated(client, tmp_path: Path, name: str = "proj"):
    """Project with a pre-Phase-5 assessment (members M1..M3) and a
    Phase 5 assessment (canonical finding CANON), history.json seeded
    by backfill, both assessments imported. Returns
    (project, aid_old, aid_new, pid)."""
    project = tmp_path / name
    project.mkdir()
    a_old = make_assessment(
        project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
        stamp(make_members(), "2026-11-01T00:00:00+00:00"))
    canon = make_canonical()
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-02T00:00:00+00:00"
    a_new = make_assessment(
        project, "112233445566", "2026-11-02T00:00:00+00:00",
        [canon])
    write_assessment_file(project, a_old)
    write_assessment_file(project, a_new)
    pid = seed_history(project, [a_old, a_new])
    assert client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)}).status_code == 200
    assert client.post("/api/assessments/112233445566/import",
                       json={"path": str(project)}).status_code == 200
    return project, "aabbccddeeff", "112233445566", pid


def patch_state(client, aid: str, fid: str, state: str, note=None):
    body = {"state": state}
    if note is not None:
        body["note"] = note
    return client.patch(
        f"/api/assessments/{aid}/findings/{fid}/remediation-state",
        json=body)


# --- Step 10 migration -------------------------------------------------------

def test_step10_fresh_db(tmp_path):
    conn = db_mod.connect()
    try:
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == \
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        cols = {r[1]: r for r in conn.execute(
            "PRAGMA table_info(finding_history)")}
        assert "remediation_state" in cols
        assert "remediation_state_updated_at" in cols
        assert "remediation_state_history" in cols
        assert cols["remediation_state"][4] == "'not_started'"
        assert cols["remediation_state_history"][4] == "'[]'"
        # No destructive change: the Phase 4/5 columns are all still here.
        for col in ("disposition", "canonical_id", "history_checksum",
                    "lifecycle", "data_json"):
            assert col in cols
    finally:
        conn.close()
    # Second connect: idempotent, same versions.
    conn = db_mod.connect()
    try:
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == \
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    finally:
        conn.close()


def _v9_schema_db(path: Path, project: Path) -> str:
    """A Phase-5-shaped DB: steps 1-9 applied, no step-10 columns,
    one finding_history row whose data_json carries no remediation
    fields at all (a pre-Phase-6 row). Returns the project id."""
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
    CREATE TABLE assessments(
      id TEXT PRIMARY KEY, project_name TEXT, target TEXT, created_at TEXT,
      total INTEGER, by_severity_json TEXT, scanner_status_json TEXT, data_json TEXT,
      project_id TEXT, assessment_type TEXT, scan_mode TEXT, previous_assessment_id TEXT);
    CREATE TABLE findings(
      assessment_id TEXT, finding_id TEXT, severity TEXT, confidence TEXT,
      source_scanner TEXT, rule_id TEXT, title TEXT, category TEXT,
      asset TEXT, status TEXT, data_json TEXT, lifecycle TEXT, canonical_id TEXT,
      PRIMARY KEY (assessment_id, finding_id));
    CREATE TABLE projects(
      id TEXT PRIMARY KEY, assessment_type TEXT DEFAULT 'repository',
      path TEXT UNIQUE, name TEXT, first_seen TEXT, created_at TEXT);
    CREATE TABLE finding_history(
      project_id TEXT, finding_id TEXT, first_seen TEXT, last_seen TEXT,
      lifecycle TEXT, disposition TEXT, disposition_updated_at TEXT,
      disposition_unrecoverable INTEGER DEFAULT 0, last_assessment_id TEXT,
      resolved_at TEXT, reappeared_count INTEGER, updated_at TEXT,
      history_checksum TEXT, data_json TEXT, canonical_id TEXT,
      PRIMARY KEY (project_id, finding_id));
    CREATE TABLE finding_id_aliases(
      old_id TEXT NOT NULL, canonical_id TEXT NOT NULL,
      project_id TEXT NOT NULL, migrated_at TEXT,
      PRIMARY KEY (old_id, project_id));
    """)
    for v in range(1, 10):
        c.execute("INSERT INTO schema_version VALUES (?, ?)",
                  (v, "2026-11-01T00:00:00+00:00"))
    pid = project_id_for(project)
    rec = {"first_seen": "2026-11-01T00:00:00+00:00",
           "last_seen": "2026-11-01T00:00:00+00:00",
           "lifecycle": "existing", "disposition": "acknowledged",
           "disposition_unrecoverable": False,
           "disposition_updated_at": None,
           "last_assessment_id": "aabbccddeeff", "resolved_at": None,
           "reappeared_count": 0, "coverage_gap": False,
           "possible_previous_id": None, "scanner": "semgrep",
           "sources": ["semgrep"], "rule_id": "RULE-1",
           "asset": "app/page.ts", "severity": "high", "title": "t",
           "canonical_id": "0123456789abcdef"}
    c.execute(
        "INSERT INTO finding_history VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (pid, "0123456789abcdef", "2026-11-01T00:00:00+00:00",
         "2026-11-01T00:00:00+00:00", "existing", "acknowledged", None, 0,
         "aabbccddeeff", None, 0, "2026-11-01T00:00:00+00:00", None,
         json.dumps(rec), "0123456789abcdef"))
    c.commit()
    c.close()
    return pid


def test_step10_hand_built_v9_db(monkeypatch, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    db_path = tmp_path / "old.db"
    pid = _v9_schema_db(db_path, project)
    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    conn = db_mod.connect()
    try:
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == \
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        row = conn.execute(
            "SELECT * FROM finding_history WHERE project_id=? AND finding_id=?",
            (pid, "0123456789abcdef")).fetchone()
        # Old rows default correctly: not_started / NULL / '[]'.
        assert row["remediation_state"] == "not_started"
        assert row["remediation_state_updated_at"] is None
        assert row["remediation_state_history"] == "[]"
        # The disposition survived the migration untouched.
        assert row["disposition"] == "acknowledged"
        # data_json was NOT rewritten by the migration (no remediation
        # keys were injected into the stored record).
        stored = json.loads(row["data_json"])
        assert "remediation_state" not in stored
        assert "remediation_state_history" not in stored
    finally:
        conn.close()
    # Re-connect: idempotent, row values unchanged.
    conn = db_mod.connect()
    try:
        row = conn.execute(
            "SELECT remediation_state, remediation_state_history"
            " FROM finding_history WHERE project_id=?",
            (pid,)).fetchone()
        assert tuple(row) == ("not_started", "[]")
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == \
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    finally:
        conn.close()


def test_old_db_rows_default_via_overlay(client, tmp_path):
    """A pre-Phase-6 projection row (imported with no history.json)
    serves not_started / None through the GET overlay."""
    project = tmp_path / "proj"
    project.mkdir()
    f = make_finding()
    data = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                           stamp([dict(f)], "2026-11-01T00:00:00+00:00"),
                           with_phase4=False)
    write_assessment_file(project, data)
    assert client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)}).status_code == 200
    assert not (project / ".vulnora" / "history.json").exists()
    got = client.get(f"/api/assessments/aabbccddeeff/findings/{f['id']}")
    assert got.status_code == 200, got.text
    assert got.json()["remediation_state"] == "not_started"
    assert got.json()["remediation_state_updated_at"] is None
    row = db_mod.get_finding_history(project_id_for(project), f["id"])
    assert row["remediation_state"] == "not_started"
    assert row["remediation_state_history"] == "[]"


# --- PATCH: valid transitions -------------------------------------------------

def test_patch_all_allowed_transitions(client, tmp_path):
    """Every allowed transition from the final table succeeds through
    the API, and the response carries the canonical id + timestamp."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    transitions = [
        ("not_started", "in_progress"), ("in_progress", "not_started"),
        ("not_started", "completed"), ("completed", "reopened"),
        ("reopened", "dismissed"), ("dismissed", "in_progress"),
        ("in_progress", "completed"), ("completed", "dismissed"),
        ("dismissed", "not_started"),
    ]
    for current, target in transitions:
        got = client.get(f"/api/assessments/{aid_new}/findings/{CANON}")
        assert got.json()["remediation_state"] == current, (current, got.text)
        resp = patch_state(client, aid_new, CANON, target, note="via api")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body == {"assessment_id": aid_new, "finding_id": CANON,
                        "remediation_state": target,
                        "remediation_state_updated_at":
                            body["remediation_state_updated_at"],
                        "project_id": pid}
        assert body["remediation_state_updated_at"]
        assert read_history(project)["findings"][CANON][
            "remediation_state"] == target
        row = db_mod.get_finding_history(pid, CANON)
        assert row["remediation_state"] == target
        assert json.loads(row["remediation_state_history"])[-1][
            "to_state"] == target


def test_patch_same_state_is_200_noop(client, tmp_path):
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert patch_state(client, aid_new, CANON, "in_progress").status_code == 200
    before = read_history(project)
    resp = patch_state(client, aid_new, CANON, "in_progress")
    assert resp.status_code == 200, resp.text
    assert resp.json()["remediation_state"] == "in_progress"
    assert "resolved_from" not in resp.json()
    after = read_history(project)
    # No history event appended, timestamp untouched.
    assert after["findings"][CANON] == before["findings"][CANON]
    assert len(json.loads(
        db_mod.get_finding_history(pid, CANON)[
            "remediation_state_history"])) == 1


def test_patch_invalid_transition_409_with_allowed(client, tmp_path):
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert patch_state(client, aid_new, CANON, "completed").status_code == 200
    resp = patch_state(client, aid_new, CANON, "in_progress")
    assert resp.status_code == 409, resp.text
    body = resp.json()
    assert body["error"] == "invalid_remediation_transition"
    assert body["allowed"] == ["reopened", "dismissed"]
    assert body["current"] == "completed"
    # No write happened.
    assert read_history(project)["findings"][CANON][
        "remediation_state"] == "completed"
    assert db_mod.get_finding_history(pid, CANON)[
        "remediation_state"] == "completed"
    # completed -> not_started is likewise invalid.
    assert patch_state(client, aid_new, CANON, "not_started").status_code == 409
    assert patch_state(client, aid_new, CANON, "reopened").status_code == 200


def test_patch_alias_resolution(client, tmp_path):
    """PATCH on an old member id lands on the canonical record, with
    resolved_from in the response; the member record is untouched."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    resp = patch_state(client, aid_new, M1, "in_progress", note="old id")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["finding_id"] == CANON
    assert body["resolved_from"] == M1
    assert body["remediation_state"] == "in_progress"
    history = read_history(project)
    assert history["findings"][CANON]["remediation_state"] == "in_progress"
    assert history["findings"][CANON]["remediation_state_history"][-1][
        "note"] == "old id"
    assert history["findings"][M1]["remediation_state"] == "not_started"
    # And from the old assessment's view too.
    resp = patch_state(client, aid_old, M3, "completed")
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON
    assert resp.json()["resolved_from"] == M3


def test_patch_alias_only_in_db_table_lands_on_canonical(client, tmp_path):
    """F-R3 (review): an old member id whose alias lives only in the
    server alias table (history.json id_aliases lost it — e.g. after a
    corrupt-history rebuild, while the DB table still maps it) must
    still land on the canonical record. The handler already resolved it
    through the DB table; the state must not be written to the
    superseded member record, where no overlay would ever read it."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    # Drop the M1 alias from history.json only; the DB alias table
    # still maps M1 -> CANON.
    with acquire_history_lock(project):
        history, status = load_history(project)
        assert status == "ok"
        assert history["id_aliases"].pop(M1, None) is not None
        save_history(project, history)
    conn = db_mod.connect()
    try:
        assert db_mod._alias_map_for_project(conn, pid).get(M1) == CANON
    finally:
        conn.close()
    resp = patch_state(client, aid_new, M1, "in_progress", note="old id")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["finding_id"] == CANON
    assert body.get("resolved_from") == M1
    assert body["remediation_state"] == "in_progress"
    history = read_history(project)
    assert history["findings"][CANON]["remediation_state"] == "in_progress"
    assert history["findings"][CANON]["remediation_state_history"][-1][
        "note"] == "old id"
    assert history["findings"][M1]["remediation_state"] == "not_started"
    # And the GET overlay shows the canonical's new state.
    got = client.get(f"/api/assessments/{aid_new}/findings/{CANON}")
    assert got.status_code == 200, got.text
    assert got.json()["remediation_state"] == "in_progress"


# --- PATCH: error cases ---------------------------------------------------------

def test_patch_unknown_state_and_malformed_body_400(client, tmp_path):
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    # Unknown state value.
    assert patch_state(client, aid_new, CANON, "done").status_code == 400
    assert patch_state(client, aid_new, CANON, "").status_code == 400
    # Missing state key.
    resp = client.patch(
        f"/api/assessments/{aid_new}/findings/{CANON}/remediation-state",
        json={})
    assert resp.status_code == 400, resp.text
    # Non-dict body.
    resp = client.patch(
        f"/api/assessments/{aid_new}/findings/{CANON}/remediation-state",
        json=[{"state": "completed"}])
    assert resp.status_code == 400, resp.text
    # Unparseable JSON.
    resp = client.patch(
        f"/api/assessments/{aid_new}/findings/{CANON}/remediation-state",
        content="not json", headers={"Content-Type": "application/json"})
    assert resp.status_code == 400, resp.text
    # Non-string note.
    resp = client.patch(
        f"/api/assessments/{aid_new}/findings/{CANON}/remediation-state",
        json={"state": "completed", "note": 42})
    assert resp.status_code == 400, resp.text
    # Body validation happens before the assessment lookup: an unknown
    # state on a nonexistent assessment is still 400, not 404.
    assert patch_state(client, "000000000000", CANON, "done").status_code == 400
    # Nothing was written by any of these.
    assert read_history(project)["findings"][CANON][
        "remediation_state"] == "not_started"


def test_patch_404s(client, tmp_path):
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert patch_state(client, "000000000000", CANON, "completed").status_code == 404
    assert patch_state(client, aid_new, "b" * 16, "completed").status_code == 404
    # Bad ids are 400 (same shape as the status endpoint).
    resp = client.patch("/api/assessments/xyz/findings/%s/remediation-state"
                        % CANON, json={"state": "completed"})
    assert resp.status_code == 400


def test_patch_503_when_project_absent(client, tmp_path):
    """The remediation PATCH answers 503 (not 404/500) when the project
    directory is gone — the authoritative store is unavailable."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    shutil.rmtree(project)
    resp = patch_state(client, aid_new, CANON, "in_progress")
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"] == "disposition_store_unavailable"


def test_patch_503_when_history_missing(client, tmp_path):
    """503 when history.json is missing under an existing project dir."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    (project / ".vulnora" / "history.json").unlink()
    resp = patch_state(client, aid_new, CANON, "in_progress")
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"] == "disposition_store_unavailable"


def test_patch_500_when_projection_update_fails(client, tmp_path, monkeypatch):
    """The 500 path: the SQLite projection update fails AFTER
    history.json was written, so the endpoint reports
    projection_update_failed — and the authoritative history.json
    already carries the new state (it is never rolled back)."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated sqlite failure")

    monkeypatch.setattr(db_mod, "write_history_projection", _boom)
    resp = patch_state(client, aid_new, CANON, "in_progress")
    assert resp.status_code == 500, resp.text
    assert resp.json()["error"] == "projection_update_failed"
    assert read_history(project)["findings"][CANON][
        "remediation_state"] == "in_progress"


def test_patch_path_not_permitted_403(client, tmp_path, monkeypatch):
    """Step 0: a project outside VULNORA_SCAN_ROOTS is 403, before any
    history access."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(tmp_path / "elsewhere"))
    resp = patch_state(client, aid_new, CANON, "completed")
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"] == "project_path_not_permitted"
    assert read_history(project)["findings"][CANON][
        "remediation_state"] == "not_started"


# --- GET overlay -----------------------------------------------------------------

def test_state_persists_across_gets(client, tmp_path):
    """The live state is overlaid on the single-finding GET, the list
    GET, and the whole-assessment GET — old snapshots are never
    rewritten, only the overlay carries it."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert patch_state(client, aid_new, CANON, "in_progress").status_code == 200
    got = client.get(f"/api/assessments/{aid_new}/findings/{CANON}")
    assert got.status_code == 200
    assert got.json()["remediation_state"] == "in_progress"
    assert got.json()["remediation_state_updated_at"]
    # List view of the new assessment.
    listed = client.get("/api/findings",
                        params={"assessment_id": aid_new}).json()
    assert {r["id"] for r in listed} == {CANON}
    assert listed[0]["remediation_state"] == "in_progress"
    # List view of the OLD assessment: snapshot ids kept, but the
    # canonical state is overlaid on the member rows too.
    listed_old = client.get("/api/findings",
                            params={"assessment_id": aid_old}).json()
    assert {r["id"] for r in listed_old} == {M1, M2, M3}
    assert all(r["remediation_state"] == "in_progress" for r in listed_old)
    # Whole-assessment GET overlays as well.
    data = client.get(f"/api/assessments/{aid_new}").json()
    assert data["findings"][0]["remediation_state"] == "in_progress"
    # A second PATCH is visible on every read path immediately.
    assert patch_state(client, aid_new, CANON, "completed").status_code == 200
    assert client.get(f"/api/assessments/{aid_new}/findings/{CANON}").json()[
        "remediation_state"] == "completed"
    assert client.get("/api/findings",
                      params={"assessment_id": aid_old}).json()[0][
        "remediation_state"] == "completed"


def test_remediation_detail_surfaced(client, tmp_path):
    """The structured recommendation already stored in the assessment
    JSON (remediation_detail) is returned by the existing finding
    endpoints — no second remediation-content store on the server."""
    project = tmp_path / "proj"
    project.mkdir()
    f = make_finding(rule="CVE-2020-1", asset="package-lock.json",
                     scanner="trivy", line=None, severity="high")
    detail = Remediation(
        id=f"rem-{f['id']}", type="dependency-upgrade",
        title="Upgrade next to 14.2.25",
        explanation="14.2.25 fixes CVE-2020-1",
        applicability="next 14.0.0 installed, 14.2.25 is newer",
        verification=RemediationVerification.verified,
        affected_package="next", installed_version="14.0.0",
        recommended_fixed_version="14.2.25",
        verified_at="2026-12-01T00:00:00+00:00",
        sources=["trivy", "osv-scanner"]).model_dump(mode="json")
    f["remediation_detail"] = detail
    f["package"] = "next"
    f["installed_version"] = "14.0.0"
    f["fixed_version"] = "14.2.25"
    data = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                           stamp([dict(f)], "2026-11-01T00:00:00+00:00"),
                           with_phase4=False)
    write_assessment_file(project, data)
    assert client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)}).status_code == 200
    got = client.get(f"/api/assessments/aabbccddeeff/findings/{f['id']}")
    assert got.status_code == 200, got.text
    returned = got.json()["remediation_detail"]
    assert returned["type"] == "dependency-upgrade"
    assert returned["recommended_fixed_version"] == "14.2.25"
    assert returned["verification"] == "verified"
    assert returned["affected_package"] == "next"
    listed = client.get("/api/findings",
                        params={"assessment_id": "aabbccddeeff"}).json()
    assert listed[0]["remediation_detail"]["id"] == f"rem-{f['id']}"
    # And a finding without a recommendation has remediation_detail None.
    project2, aid_old, aid_new, pid2 = setup_migrated(
        client, tmp_path, name="proj2")
    got2 = client.get(f"/api/assessments/{aid_new}/findings/{CANON}")
    assert got2.json()["remediation_detail"] is None


# --- F3-class: PATCH survives re-import ------------------------------------------

def test_patch_preserves_state_across_reimport(client, tmp_path):
    """F3-class regression: re-importing the same assessment after a
    PATCH must preserve the PATCH-written remediation state — in
    history.json AND in the projection. An older snapshot never
    overwrites a newer human-set state."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert patch_state(client, aid_new, CANON, "in_progress",
                       note="fixing").status_code == 200
    assert patch_state(client, aid_new, CANON, "completed").status_code == 200
    assert client.post(f"/api/assessments/{aid_new}/import",
                       json={"path": str(project)}).status_code == 200
    assert client.post(f"/api/assessments/{aid_old}/import",
                       json={"path": str(project)}).status_code == 200
    assert read_history(project)["findings"][CANON][
        "remediation_state"] == "completed"
    history_events = read_history(project)["findings"][CANON][
        "remediation_state_history"]
    assert [e["to_state"] for e in history_events] == [
        "in_progress", "completed"]
    row = db_mod.get_finding_history(pid, CANON)
    assert row["remediation_state"] == "completed"
    assert [e["to_state"] for e in json.loads(
        row["remediation_state_history"])] == ["in_progress", "completed"]
    got = client.get(f"/api/assessments/{aid_new}/findings/{CANON}")
    assert got.json()["remediation_state"] == "completed"
    # Re-importing the same files again is still a no-op for the state.
    assert client.post(f"/api/assessments/{aid_new}/import",
                       json={"path": str(project)}).status_code == 200
    assert read_history(project)["findings"][CANON][
        "remediation_state"] == "completed"


# --- Concurrency ------------------------------------------------------------------

def test_concurrent_patch_and_scan_no_lost_patch(client, tmp_path):
    """Concurrent PATCH + scan (same discipline as the Phase 4
    concurrency tests): the scan never overwrites the PATCH-written
    state, whichever order the lock serialises them in."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    canon = make_canonical()
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-02T00:00:00+00:00"
    finding = Finding.model_validate(canon)
    errors: list[str] = []

    def scan_loop():
        try:
            for i in range(6):
                apply_scan(project, pid, f"cc{i:010x}", [finding],
                           {n: ScannerResult(status=STATUS_OK) for n in ALL5},
                           set(ALL5), None)
        except Exception as exc:  # pragma: no cover - failure path
            errors.append(f"scan: {exc!r}")

    def patch_once():
        try:
            time.sleep(0.01)
            resp = patch_state(client, aid_new, CANON, "completed")
            if resp.status_code != 200:
                errors.append(f"patch: {resp.status_code} {resp.text}")
        except Exception as exc:  # pragma: no cover - failure path
            errors.append(f"patch: {exc!r}")

    t_scan = threading.Thread(target=scan_loop)
    t_patch = threading.Thread(target=patch_once)
    t_scan.start()
    t_patch.start()
    t_scan.join()
    t_patch.join()
    assert not errors, errors
    # The PATCH survives regardless of interleaving: scans never
    # overwrite human state, and the completed finding is still
    # observed (not resolved) so no reopen fired either.
    assert read_history(project)["findings"][CANON][
        "remediation_state"] == "completed"
    assert db_mod.get_finding_history(pid, CANON)[
        "remediation_state"] == "completed"
    assert client.get(f"/api/assessments/{aid_new}/findings/{CANON}").json()[
        "remediation_state"] == "completed"


# --- Re-key transfer through import --------------------------------------------

def test_rekey_transfers_state_through_import(client, tmp_path):
    """Importing a re-keyed assessment transfers the remediation state
    to the new canonical id (same rule as disposition), with the event
    history preserved and no new event appended."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert patch_state(client, aid_new, CANON, "in_progress").status_code == 200
    assert patch_state(client, aid_new, CANON, "completed").status_code == 200
    canon = make_canonical(cid=CANON_NEW, token=TOKEN_NEW)
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-03T00:00:00+00:00"
    data = make_assessment(project, "223344556677", "2026-11-03T00:00:00+00:00",
                           [canon])
    write_assessment_file(project, data)
    assert client.post("/api/assessments/223344556677/import",
                       json={"path": str(project)}).status_code == 200
    history = read_history(project)
    assert history["findings"][CANON]["superseded_by"] == CANON_NEW
    new_rec = history["findings"][CANON_NEW]
    assert new_rec["remediation_state"] == "completed"
    assert [e["to_state"] for e in
            new_rec["remediation_state_history"]] == [
        "in_progress", "completed"]
    row = db_mod.get_finding_history(pid, CANON_NEW)
    assert row["remediation_state"] == "completed"
    assert [e["to_state"] for e in json.loads(
        row["remediation_state_history"])] == ["in_progress", "completed"]
    # PATCH on the original old member id now resolves to the NEW canonical.
    resp = patch_state(client, "223344556677", M1, "reopened")
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON_NEW
    assert resp.json()["resolved_from"] == M1
