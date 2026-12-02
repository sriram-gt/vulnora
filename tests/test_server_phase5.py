"""Phase 5 Stage 7 tests: server migration step 9, alias-aware
projection / consistency / repair, and alias-aware PATCH (audit §10:
T-12 server part, T-15 server part, T-16, T-24, T-44, T-45 server part).

All tests use a temp DB (monkeypatched db.DB_PATH) and temp project
dirs; the real server/data/vulnora.db and the real fixtures are never
touched. The cache half of T-15 was covered in Stage 1; this file
asserts the import half here.
"""
from __future__ import annotations

import json
import sqlite3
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
    compute_checksum,
    load_history,
    project_id_for,
    save_history,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity,
)

REPO = Path(__file__).resolve().parents[1]

# Service-role canonical ids, computed from the credential tokens
# (sha256("service-role:<token>:browser-exposed")[:16]) — the same
# computation the server's _compute_canonical_id performs, so a
# re-key (new token) is a genuinely different canonical id.
TOKEN = "aabbccddeeff0011"
TOKEN_NEW = "1122334455667788"
CANON = "38e4b1abbe7e0357"
CANON_NEW = "422b49e41adbece3"
M1 = "a001000000000001"  # gitleaks jwt, .env.local:3
M2 = "a002000000000002"  # vulnora-check 003 env, .env.local:3
M3 = "a003000000000003"  # semgrep service-role, lib/client.ts:5
MEMBERS = (M1, M2, M3)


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
    by backfill (aliases M1..M3 -> CANON), both assessments imported.
    Returns (project, aid_old, aid_new, pid)."""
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


def alias_rows(pid: str) -> dict[str, str]:
    conn = db_mod.connect()
    try:
        return {r["old_id"]: r["canonical_id"] for r in conn.execute(
            "SELECT old_id, canonical_id FROM finding_id_aliases"
            " WHERE project_id=?", (pid,)).fetchall()}
    finally:
        conn.close()


def _setup_project_with_token(client, tmp_path: Path, name: str,
                              token: str, cid: str,
                              aid_old: str, aid_new: str):
    """Like setup_migrated but with an explicit credential token /
    canonical id, so two projects can share identical member
    fingerprint ids while having different canonical ids."""
    project = tmp_path / name
    project.mkdir()
    a_old = make_assessment(
        project, aid_old, "2026-11-01T00:00:00+00:00",
        stamp(make_members(), "2026-11-01T00:00:00+00:00"))
    canon = make_canonical(cid=cid, token=token)
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-02T00:00:00+00:00"
    a_new = make_assessment(
        project, aid_new, "2026-11-02T00:00:00+00:00", [canon])
    write_assessment_file(project, a_old)
    write_assessment_file(project, a_new)
    pid = seed_history(project, [a_old, a_new])
    assert client.post(f"/api/assessments/{aid_old}/import",
                       json={"path": str(project)}).status_code == 200
    assert client.post(f"/api/assessments/{aid_new}/import",
                       json={"path": str(project)}).status_code == 200
    return project, aid_old, aid_new, pid


# --- Fix 0 (Stage 8): composite alias PK, strictly project-scoped --------

def test_fix0_aliases_are_project_scoped(client, tmp_path):
    """Fix 0 (Stage 8): two projects with the same file layout share
    identical member fingerprint ids (sha256 over relative paths).
    Each project's alias rows must resolve to its OWN canonical id,
    and a PATCH on project B's old id must update only B's canonical
    — never A's. Pre-fix the single-column (old_id) PK silently
    dropped B's alias rows and the global fallback resolved B's old
    id to A's canonical id (cross-project disposition leak)."""
    proj_a, _oa, aid_new_a, pid_a = _setup_project_with_token(
        client, tmp_path, "projA", TOKEN, CANON,
        "a10000000001", "a20000000002")
    proj_b, _ob, aid_new_b, pid_b = _setup_project_with_token(
        client, tmp_path, "projB", TOKEN_NEW, CANON_NEW,
        "b10000000001", "b20000000002")
    assert pid_a != pid_b
    assert alias_rows(pid_a) == {M1: CANON, M2: CANON, M3: CANON}
    assert alias_rows(pid_b) == {M1: CANON_NEW, M2: CANON_NEW, M3: CANON_NEW}
    conn = db_mod.connect()
    try:
        assert db_mod.resolve_alias(conn, pid_a, M1) == CANON
        assert db_mod.resolve_alias(conn, pid_b, M1) == CANON_NEW
        # Unknown project: no global fallback, id unchanged.
        assert db_mod.resolve_alias(conn, None, M1) == M1
        # Composite PK really holds both rows for the same old_id.
        assert conn.execute(
            "SELECT COUNT(*) FROM finding_id_aliases WHERE old_id=?",
            (M1,)).fetchone()[0] == 2
    finally:
        conn.close()
    # PATCH on B's old member id updates ONLY B's canonical.
    resp = client.patch(f"/api/assessments/{aid_new_b}/findings/{M1}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON_NEW
    assert resp.json()["resolved_from"] == M1
    assert read_history(proj_b)["findings"][CANON_NEW]["disposition"] == \
        "acknowledged"
    assert db_mod.get_finding_history(pid_b, CANON_NEW)["disposition"] == \
        "acknowledged"
    assert read_history(proj_a)["findings"][CANON]["disposition"] == "open"
    assert db_mod.get_finding_history(pid_a, CANON)["disposition"] == "open"


# --- T-16: migration step 9 -------------------------------------------------

def test_t16_step9_fresh_db(tmp_path):
    conn = db_mod.connect()
    try:
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == \
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert "finding_id_aliases" in tables
        assert "canonical_id" in {r[1] for r in conn.execute(
            "PRAGMA table_info(findings)")}
        assert "canonical_id" in {r[1] for r in conn.execute(
            "PRAGMA table_info(finding_history)")}
        idx = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        assert "idx_finding_history_canonical" in idx
        # No renames/drops (PD-8): findings.status keeps its name.
        assert "status" in {r[1] for r in conn.execute(
            "PRAGMA table_info(findings)")}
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


def _old_schema_db(path: Path, project: Path) -> None:
    """A pre-Phase-5-shaped DB: step-8-era tables + rows, no
    canonical_id columns and no alias table (schema_version 1-8)."""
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
      asset TEXT, status TEXT, data_json TEXT, lifecycle TEXT,
      PRIMARY KEY (assessment_id, finding_id));
    CREATE TABLE projects(
      id TEXT PRIMARY KEY, assessment_type TEXT DEFAULT 'repository',
      path TEXT UNIQUE, name TEXT, first_seen TEXT, created_at TEXT);
    CREATE TABLE finding_history(
      project_id TEXT, finding_id TEXT, first_seen TEXT, last_seen TEXT,
      lifecycle TEXT, disposition TEXT, disposition_updated_at TEXT,
      disposition_unrecoverable INTEGER DEFAULT 0, last_assessment_id TEXT,
      resolved_at TEXT, reappeared_count INTEGER, updated_at TEXT,
      history_checksum TEXT, data_json TEXT,
      PRIMARY KEY (project_id, finding_id));
    """)
    for v in range(1, 9):
        c.execute("INSERT INTO schema_version VALUES (?, ?)",
                  (v, "2026-11-01T00:00:00+00:00"))
    pid = project_id_for(project)
    a_old = make_assessment(
        project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
        stamp(make_members(), "2026-11-01T00:00:00+00:00"))
    canon = make_canonical()
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-02T00:00:00+00:00"
    a_new = make_assessment(
        project, "112233445566", "2026-11-02T00:00:00+00:00", [canon])
    for data in (a_old, a_new):
        c.execute(
            "INSERT INTO assessments VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (data["id"], data["project_name"], data["target"],
             data["created_at"], data["summary"]["total"],
             json.dumps(data["summary"]["by_severity"]),
             json.dumps(data["scanner_status"]), json.dumps(data),
             pid, "repository", "full", None))
        for f in data["findings"]:
            c.execute(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (data["id"], f["id"], f["severity"], f["confidence"],
                 f["source_scanner"], f["rule_id"], f["title"],
                 f["category"], f["asset"], f["status"], json.dumps(f),
                 f.get("lifecycle") or "existing"))
    c.execute("INSERT INTO projects VALUES (?,?,?,?,?,?)",
              (pid, "repository", str(project.resolve()), project.name,
               "2026-11-01T00:00:00+00:00", "2026-11-01T00:00:00+00:00"))
    # finding_history rows as step 7 would have backfilled them.
    for fid, created in ((M1, "2026-11-01T00:00:00+00:00"),
                         (CANON, "2026-11-02T00:00:00+00:00")):
        rec = {"first_seen": created, "last_seen": created,
               "lifecycle": "existing", "disposition": "open",
               "disposition_unrecoverable": False,
               "disposition_updated_at": None,
               "last_assessment_id": "112233445566", "resolved_at": None,
               "reappeared_count": 0, "coverage_gap": False,
               "possible_previous_id": None, "scanner": "semgrep",
               "sources": ["semgrep"], "rule_id": "RULE-1",
               "asset": "app/page.ts", "severity": "high", "title": "t"}
        if fid == CANON:
            rec["member_ids"] = list(MEMBERS)
            rec["canonical_id"] = CANON
        c.execute(
            "INSERT INTO finding_history VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, fid, created, created, "existing", "open", None, 0,
             "112233445566", None, 0, created, None, json.dumps(rec)))
    c.commit()
    c.close()


def test_t16_step9_hand_built_old_db(monkeypatch, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    db_path = tmp_path / "old.db"
    _old_schema_db(db_path, project)
    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    conn = db_mod.connect()
    try:
        assert [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")] == \
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        # Canonical ids backfilled from data_json (stated, else own id).
        rows = {r["finding_id"]: r["canonical_id"] for r in conn.execute(
            "SELECT finding_id, canonical_id FROM findings")}
        assert rows[CANON] == CANON
        assert rows[M1] == M1
        hrows = {r["finding_id"]: r["canonical_id"] for r in conn.execute(
            "SELECT finding_id, canonical_id FROM finding_history")}
        assert hrows[CANON] == CANON
        assert hrows[M1] == M1
        # Alias table populated from the embedded merged_from map.
        aliases = {r["old_id"]: r["canonical_id"] for r in conn.execute(
            "SELECT old_id, canonical_id FROM finding_id_aliases")}
        assert aliases == {M1: CANON, M2: CANON, M3: CANON}
        # Original rows intact (no destructive change).
        assert conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 4
    finally:
        conn.close()
    # Re-connect: idempotent, alias rows not duplicated.
    conn = db_mod.connect()
    try:
        assert conn.execute(
            "SELECT COUNT(*) FROM finding_id_aliases").fetchone()[0] == 3
    finally:
        conn.close()


def test_t16_consistency_after_migration_and_repair_keeps_migrated_rows(
        client, tmp_path):
    """T-16 (server part) + T-11 (server side): after migration the
    consistency endpoint is consistent; deleting the superseded
    member rows from the projection does NOT make it inconsistent
    (they resolve through the alias map to the canonical row), and
    repair re-derives them instead of deleting the migrated rows."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert client.patch(f"/api/assessments/{aid_new}/findings/{CANON}/status",
                        json={"status": "acknowledged"}).status_code == 200
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200, got.text
    assert got.json() == {"consistent": True, "mismatches": []}
    # Projection-only shape: member rows gone, canonical row present.
    conn = db_mod.connect()
    try:
        with conn:
            for mid in MEMBERS:
                conn.execute(
                    "DELETE FROM finding_history WHERE project_id=? AND finding_id=?",
                    (pid, mid))
    finally:
        conn.close()
    got = client.get(f"/api/projects/{pid}/history-consistency")
    assert got.status_code == 200, got.text
    assert got.json()["consistent"] is True, got.json()
    # Repair re-derives the member rows from history.json; the
    # canonical disposition and the alias rows survive.
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json()["consistent"] is True
    assert alias_rows(pid) == {M1: CANON, M2: CANON, M3: CANON}
    assert db_mod.get_finding_history(pid, CANON)["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, M1) is not None
    assert client.get(f"/api/projects/{pid}/history-consistency").json()[
        "consistent"] is True


def test_t16_projection_whitelist_fields(client, tmp_path):
    """T-16 (projection part, §6 item 6): the projection carries
    canonical_id / contributing_rule_ids / severities_by_source /
    severity_disagreement, and a superseded member's projection row
    is joined to its canonical id."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    row = db_mod.get_finding_history(pid, CANON)
    assert row["canonical_id"] == CANON
    rec = json.loads(row["data_json"])
    assert rec["contributing_rule_ids"] == sorted(
        {"jwt", "VULNORA-NEXTJS-003",
         "rules.vulnora-supabase-service-role-in-code"})
    assert rec["severities_by_source"] == {"gitleaks": "critical",
                                           "semgrep": "critical",
                                           "vulnora-check": "critical"}
    assert rec["severity_disagreement"] is False
    assert alias_rows(pid) == {M1: CANON, M2: CANON, M3: CANON}
    # Member projection row joins to the canonical id (§7).
    assert db_mod.get_finding_history(pid, M1)["canonical_id"] == CANON
    # findings rows carry canonical_id too (save_assessment, §7).
    conn = db_mod.connect()
    try:
        assert conn.execute(
            "SELECT canonical_id FROM findings WHERE assessment_id=? AND finding_id=?",
            (aid_new, CANON)).fetchone()[0] == CANON
        assert conn.execute(
            "SELECT canonical_id FROM findings WHERE assessment_id=? AND finding_id=?",
            (aid_old, M1)).fetchone()[0] == M1
    finally:
        conn.close()


# --- T-15: backwards compat (server part) -----------------------------------

def test_t15_server_pre_phase5_import(client, tmp_path):
    """T-15 (server part): a pre-Phase-5 assessment JSON (no canonical
    fields at all) validates and imports; its rows are self-canonical.
    The cache half (v1 entries invalidated) was covered in Stage 1."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding()
    for key in ("canonical_id", "canonical_key", "canonical_rule",
                "credential_token", "key_name", "contributing_rule_ids",
                "severities_by_source", "severity_disagreement",
                "merged_from", "member_coverage"):
        f1.pop(key, None)
    data = make_assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                           stamp([dict(f1)], "2026-11-01T00:00:00+00:00"),
                           with_phase4=False)
    write_assessment_file(project, data)
    resp = client.post("/api/assessments/aabbccddeeff/import",
                       json={"path": str(project)})
    assert resp.status_code == 200, resp.text
    pid = project_id_for(project)
    row = db_mod.get_finding_history(pid, f1["id"])
    assert row is not None
    assert row["canonical_id"] == f1["id"]
    assert row["disposition"] == "open"
    got = client.get(f"/api/assessments/aabbccddeeff/findings/{f1['id']}")
    assert got.status_code == 200
    assert got.json()["status"] == "open"
    assert got.json()["disposition"] == "open"
    # And a Phase 5 finding survives the import round-trip with its
    # new fields intact.
    project2, aid_old, aid_new, pid2 = setup_migrated(client, tmp_path, name="proj2")
    got = client.get(f"/api/assessments/{aid_new}/findings/{CANON}")
    assert got.status_code == 200
    assert got.json()["canonical_id"] == CANON
    assert got.json()["contributing_rule_ids"] == sorted(
        {"jwt", "VULNORA-NEXTJS-003",
         "rules.vulnora-supabase-service-role-in-code"})
    assert got.json()["severities_by_source"]["gitleaks"] == "critical"
    assert got.json()["credential_token"] == TOKEN


# --- T-12 (server part) + T-24: old-ID PATCH ---------------------------------

def test_t12_server_patch_old_member_id(client, tmp_path):
    """T-12 (server part): PATCH on an old member id updates the
    canonical record; old-id lookups don't 404 after migration."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    resp = client.patch(f"/api/assessments/{aid_new}/findings/{M1}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["finding_id"] == CANON
    assert body["resolved_from"] == M1
    assert body["status"] == "acknowledged"
    assert body["disposition"] == "acknowledged"
    assert read_history(project)["findings"][CANON]["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, CANON)["disposition"] == "acknowledged"
    # The old member id still resolves for reads, in both views.
    for aid in (aid_old, aid_new):
        got = client.get(f"/api/assessments/{aid}/findings/{M1}")
        assert got.status_code == 200, (aid, got.text)
        assert got.json()["id"] == CANON
        assert got.json()["resolved_from"] == M1
        assert got.json()["disposition"] == "acknowledged"


def test_t24_old_id_patch(client, tmp_path):
    """T-24: PATCH against a superseded member id returns 200 on the
    canonical finding with resolved_from; PATCH on a nonexistent id
    still 404s; a direct canonical PATCH returns 200 with no
    resolved_from key."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    resp = client.patch(f"/api/assessments/{aid_new}/findings/{M2}/status",
                        json={"status": "false-positive"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON
    assert resp.json()["resolved_from"] == M2
    assert resp.json()["status"] == "false-positive"
    assert resp.json()["disposition"] == "false-positive"
    # PATCH on the old assessment's own row also lands on the canonical.
    resp = client.patch(f"/api/assessments/{aid_old}/findings/{M3}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON
    assert resp.json()["resolved_from"] == M3
    assert read_history(project)["findings"][CANON]["disposition"] == "acknowledged"
    # Nonexistent id still 404s.
    assert client.patch(f"/api/assessments/{aid_new}/findings/{'b' * 16}/status",
                        json={"status": "open"}).status_code == 404
    # Direct canonical PATCH: 200, no resolved_from.
    resp = client.patch(f"/api/assessments/{aid_new}/findings/{CANON}/status",
                        json={"status": "open"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON
    assert "resolved_from" not in resp.json()


# --- T-44: server projection, old-id read ------------------------------------

def test_t44_server_projection_old_member_id(client, tmp_path):
    """T-44: server list/get finding addressed by an old member id
    returns the canonical finding with finding_id = canonical id and
    resolved_from = old id; the canonical-aware overlay also serves
    the live (canonical) disposition on the old snapshot rows."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert client.patch(f"/api/assessments/{aid_new}/findings/{CANON}/status",
                        json={"status": "acknowledged"}).status_code == 200
    got = client.get(f"/api/assessments/{aid_new}/findings/{M1}")
    assert got.status_code == 200, got.text
    assert got.json()["id"] == CANON
    assert got.json()["resolved_from"] == M1
    assert got.json()["disposition"] == "acknowledged"
    # Old assessment view: the old id still addresses the canonical.
    got = client.get(f"/api/assessments/{aid_old}/findings/{M2}")
    assert got.status_code == 200, got.text
    assert got.json()["id"] == CANON
    assert got.json()["resolved_from"] == M2
    # List view of the old assessment: snapshot ids are kept, but the
    # disposition is overlaid from the canonical record.
    listed = client.get("/api/findings",
                        params={"assessment_id": aid_old}).json()
    assert {r["id"] for r in listed} == {M1, M2, M3}
    assert all(r["disposition"] == "acknowledged" for r in listed)
    # Nonexistent id still 404s on the read path.
    assert client.get(f"/api/assessments/{aid_new}/findings/{'b' * 16}").status_code == 404


# --- T-45 (server part): old id after a re-key -------------------------------

def _rekey_assessment(project: Path, aid: str, created_at: str,
                      token: str = TOKEN_NEW, cid: str = CANON_NEW,
                      members: list[dict] | None = None) -> dict:
    canon = make_canonical(cid=cid, token=token, members=members)
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = created_at
    data = make_assessment(project, aid, created_at, [canon])
    write_assessment_file(project, data)
    return data


def test_t45_old_id_patch_after_rekey(client, tmp_path):
    """T-45 (server part): after a re-key re-migration, PATCH against
    the original old member id still returns 200, with finding_id =
    the NEW canonical id and resolved_from = old id; disposition and
    first_seen carried over from the superseded canonical record."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert client.patch(f"/api/assessments/{aid_new}/findings/{CANON}/status",
                        json={"status": "acknowledged"}).status_code == 200
    _rekey_assessment(project, "223344556677", "2026-11-03T00:00:00+00:00")
    assert client.post("/api/assessments/223344556677/import",
                       json={"path": str(project)}).status_code == 200
    history = read_history(project)
    assert history["findings"][CANON_NEW]["disposition"] == "acknowledged"
    assert history["findings"][CANON_NEW]["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert history["findings"][CANON]["superseded_by"] == CANON_NEW
    assert history["id_aliases"][M1] == CANON_NEW
    assert history["id_aliases"][CANON] == CANON_NEW
    assert alias_rows(pid)[M1] == CANON_NEW
    assert alias_rows(pid)[CANON] == CANON_NEW
    # The old canonical projection row is retained, never deleted.
    assert db_mod.get_finding_history(pid, CANON) is not None
    assert db_mod.get_finding_history(pid, CANON_NEW)["disposition"] == "acknowledged"
    assert db_mod.get_finding_history(pid, CANON_NEW)["first_seen"] == \
        "2026-11-01T00:00:00+00:00"
    # PATCH on the original old member id resolves to the NEW canonical.
    resp = client.patch("/api/assessments/223344556677/findings/%s/status" % M1,
                        json={"status": "false-positive"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON_NEW
    assert resp.json()["resolved_from"] == M1
    assert read_history(project)["findings"][CANON_NEW]["disposition"] == "false-positive"
    assert read_history(project)["findings"][CANON_NEW]["first_seen"] == \
        "2026-11-01T00:00:00+00:00"
    # And from the original old assessment view too.
    resp = client.patch(f"/api/assessments/{aid_old}/findings/{M2}/status",
                        json={"status": "acknowledged"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["finding_id"] == CANON_NEW
    assert resp.json()["resolved_from"] == M2
    # Repair after the re-key does not delete the superseded rows.
    repaired = client.post(f"/api/projects/{pid}/history-consistency")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json()["consistent"] is True
    assert db_mod.get_finding_history(pid, CANON) is not None
    assert db_mod.get_finding_history(pid, CANON_NEW) is not None


def test_t45_rekey_via_embedded_alias_map(client, tmp_path):
    """T-45 / §6 item 8, embedded-map variant: the imported
    assessment's top-level id_aliases map points the members at the
    new canonical id (the alias target differs from the canonical id
    computed from the old token) — the import treats it as a re-key:
    old canonical superseded, aliases re-pointed, disposition
    transferred. A map pointing at a canonical id that is NOT in the
    assessment is ignored, never silently merged."""
    project, aid_old, aid_new, pid = setup_migrated(client, tmp_path)
    assert client.patch(f"/api/assessments/{aid_new}/findings/{CANON}/status",
                        json={"status": "acknowledged"}).status_code == 200
    # Canonical finding with NO merged_from, but the assessment embeds
    # the re-keyed alias map.
    canon = make_canonical(cid=CANON_NEW, token=TOKEN_NEW, members=[])
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-03T00:00:00+00:00"
    data = make_assessment(project, "223344556677", "2026-11-03T00:00:00+00:00",
                           [canon])
    data["id_aliases"] = {M1: CANON_NEW, M2: CANON_NEW, M3: CANON_NEW}
    write_assessment_file(project, data)
    assert client.post("/api/assessments/223344556677/import",
                       json={"path": str(project)}).status_code == 200
    history = read_history(project)
    assert history["findings"][CANON]["superseded_by"] == CANON_NEW
    assert history["findings"][CANON_NEW]["disposition"] == "acknowledged"
    assert history["findings"][CANON_NEW]["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert alias_rows(pid)[M1] == CANON_NEW
    # A map entry whose target is not in the assessment is ignored.
    data2 = make_assessment(project, "334455667788", "2026-11-04T00:00:00+00:00",
                            [make_finding()])
    data2["id_aliases"] = {M1: "d001000000000001"}
    write_assessment_file(project, data2)
    assert client.post("/api/assessments/334455667788/import",
                       json={"path": str(project)}).status_code == 200
    assert read_history(project)["id_aliases"][M1] == CANON_NEW
    assert alias_rows(pid)[M1] == CANON_NEW


def test_t45_projection_only_rekey(client, tmp_path):
    """T-45 (projection-only path, no history.json): importing the
    re-keyed assessment re-points the alias table, marks the old
    canonical projection row superseded, and transfers its
    disposition / first_seen to the new canonical row."""
    project = tmp_path / "proj"
    project.mkdir()
    canon = make_canonical()
    canon["first_seen"] = "2026-11-01T00:00:00+00:00"
    canon["last_seen"] = "2026-11-02T00:00:00+00:00"
    canon["status"] = "acknowledged"
    canon["disposition"] = "acknowledged"
    a1 = make_assessment(project, "112233445566", "2026-11-02T00:00:00+00:00",
                         [canon])
    write_assessment_file(project, a1)
    assert client.post("/api/assessments/112233445566/import",
                       json={"path": str(project)}).status_code == 200
    pid = project_id_for(project)
    assert db_mod.get_finding_history(pid, CANON)["disposition"] == "acknowledged"
    assert alias_rows(pid) == {M1: CANON, M2: CANON, M3: CANON}
    assert not (project / ".vulnora" / "history.json").exists()
    _rekey_assessment(project, "223344556677", "2026-11-03T00:00:00+00:00")
    assert client.post("/api/assessments/223344556677/import",
                       json={"path": str(project)}).status_code == 200
    assert alias_rows(pid)[M1] == CANON_NEW
    assert alias_rows(pid)[CANON] == CANON_NEW
    old_row = db_mod.get_finding_history(pid, CANON)
    assert old_row is not None
    assert json.loads(old_row["data_json"])["superseded_by"] == CANON_NEW
    new_row = db_mod.get_finding_history(pid, CANON_NEW)
    assert new_row["disposition"] == "acknowledged"
    assert new_row["first_seen"] == "2026-11-01T00:00:00+00:00"
