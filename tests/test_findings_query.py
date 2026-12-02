"""Phase 8 Milestones 4-5 server tests: the server-side findings query.

GET /api/findings with any new parameter returns a paged envelope
{items, total, page, page_size, total_pages, by_severity,
by_risk_band}; the legacy plain-list shape is kept when only
assessment_id / severity (or neither) is passed. All filtering,
sorting and pagination happen in SQL (db.query_findings); the tests
assert totals, page boundaries, stable sort, each filter, search,
canonical grouping (one row per canonical, members preserved) and
alias resolution through the single-finding endpoint.

All tests use a temp DB and temp project dirs; the real
server/data/vulnora.db and the real fixtures are never touched.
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
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity
from vulnora_cli.risk import RiskEngine

CANON = "38e4b1abbe7e0357"
M1 = "a001000000000001"
M2 = "a002000000000002"
M3 = "a003000000000003"


# Phase 9: the server now requires token auth on every data route, and
# default-deny scan roots. These tests run against a temp DB with a fixed
# test token, and /tmp as the allowed root (every tmp_path project lives
# under /tmp). Tests that need different roots override VULNORA_SCAN_ROOTS
# in the test body.
_TEST_TOKEN = "vulnora_test_token_0123456789abcdef0123456789abcdef"


@pytest.fixture(autouse=True)
def _temp_db(monkeypatch, tmp_path):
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


def _finding(rule, asset, scanner, severity, category="dependency",
             title=None, with_risk=True, package=None, **extra):
    f = Finding.new(
        title=title or f"{rule}: test", description=f"test finding {rule}",
        category=category, severity=severity,
        confidence=Confidence.corroborated, source_scanner=scanner,
        rule_id=rule, cve=rule if rule.startswith("CVE-") else None,
        package=package, asset=asset, provenance=Provenance.deterministic,
        **extra)
    if with_risk:
        RiskEngine().attach_all([f])
    return f.model_dump(mode="json")


def _assessment(project, aid, created_at, findings):
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        by_sev[f["severity"]] += 1
    return {
        "id": aid, "project_name": project.name, "project": str(project),
        "target": str(project), "created_at": created_at,
        "summary": {"total": len(findings), "by_severity": by_sev,
                    "by_scanner": {}, "by_risk_band": {}},
        "scanner_status": {"trivy": "ok", "semgrep": "ok", "gitleaks": "ok"},
        "findings": findings,
    }


def _seed_two_assessments(client, tmp_path):
    """Old assessment with 3 member rows + 1 dependency finding;
    new assessment with the canonical row (merged_from M1..M3) + the
    same dependency finding + 1 unassessed secret finding."""
    project = tmp_path / "proj"
    project.mkdir()
    members = []
    for mid, scanner, rule in ((M1, "gitleaks", "jwt-token"),
                               (M2, "vulnora-check", "SUPABASE-003"),
                               (M3, "semgrep", "service-role")):
        m = _finding(rule, ".env.local", scanner, Severity.critical,
                     category="secret", title=f"service-role leak {mid}")
        m["id"] = mid
        m["canonical_id"] = CANON
        members.append(m)
    dep = _finding("CVE-2020-1", "package-lock.json", "trivy",
                   Severity.high, package="next")
    old = _assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                      members + [dep])
    db_mod.save_assessment(old)
    canon = _finding("service-role", "lib/client.ts", "semgrep",
                     Severity.critical, category="secret",
                     title="service-role key in browser code")
    canon["id"] = CANON
    canon["canonical_id"] = CANON
    canon["merged_from"] = [
        {"id": M1, "rule_id": "jwt-token", "source_scanner": "gitleaks",
         "asset": ".env.local", "title": "jwt token", "severity": "critical"},
        {"id": M2, "rule_id": "SUPABASE-003", "source_scanner": "vulnora-check",
         "asset": ".env.local", "title": "env exposure", "severity": "critical"},
        {"id": M3, "rule_id": "service-role", "source_scanner": "semgrep",
         "asset": "lib/client.ts", "title": "service role", "severity": "critical"},
    ]
    canon["severities_by_source"] = {"gitleaks": "critical",
                                     "semgrep": "critical",
                                     "vulnora-check": "high"}
    canon["severity_disagreement"] = True
    dep2 = _finding("CVE-2020-1", "package-lock.json", "trivy",
                    Severity.high, package="next")
    unassessed = _finding("hardcoded-password", "config.py", "semgrep",
                          Severity.medium, category="secret",
                          title="hardcoded password in config",
                          with_risk=False)
    new = _assessment(project, "bbccddeeff00", "2026-11-02T00:00:00+00:00",
                      [canon, dep2, unassessed])
    db_mod.save_assessment(new)
    return project, old, new, canon, dep, unassessed


def _query(client, **params):
    r = client.get("/api/findings", params=params)
    assert r.status_code == 200, r.text
    return r.json()


# --- canonical grouping ------------------------------------------------------

def test_canonical_grouping_one_row_per_canonical(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    body = _query(client, page=1, page_size=100)
    # Canonical group (3 old members + 1 new canonical row) is ONE
    # row; the dependency finding appears in both assessments and is
    # one row; the unassessed secret is one row: 3 total, not 7.
    assert body["total"] == 3, body
    assert body["total_pages"] == 1
    by_id = {f["id"]: f for f in body["items"]}
    assert len(by_id) == 3
    dep_id = next(f["id"] for f in body["items"] if f["rule_id"] == "CVE-2020-1")
    canon = by_id[CANON]
    assert canon["assessment_id"] == "bbccddeeff00"  # latest wins
    assert canon["assessments_seen"] == 2
    assert canon["member_count"] == 3
    member_ids = {m["id"] for m in canon["merged_from"]}
    assert member_ids == {M1, M2, M3}
    assert canon["severities_by_source"]["vulnora-check"] == "high"
    assert canon["severity_disagreement"] is True
    # The representative row keeps its risk (never recomputed here).
    assert canon["risk"]["score"] is not None
    assert canon["risk"]["model_version"] == "risk-model-v1"


def test_canonical_grouping_assessment_scoped(client, tmp_path):
    """Within one assessment the rows are shown exactly as stored:
    the old assessment still lists its 3 member rows + the
    dependency finding (snapshot ids kept, no collapsing)."""
    _seed_two_assessments(client, tmp_path)
    body = _query(client, assessment_id="aabbccddeeff", page=1, page_size=100)
    assert body["total"] == 4
    assert {M1, M2, M3} <= {f["id"] for f in body["items"]}
    assert all(f["assessments_seen"] == 1 for f in body["items"])


def test_alias_resolution_old_member_id(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    r = client.get(f"/api/assessments/bbccddeeff00/findings/{M1}")
    assert r.status_code == 200, r.text
    assert r.json()["id"] == CANON
    assert r.json()["resolved_from"] == M1
    # And the old member id in the OLD assessment resolves too.
    r2 = client.get(f"/api/assessments/aabbccddeeff/findings/{M1}")
    assert r2.status_code == 200, r2.text
    assert r2.json()["id"] == CANON or r2.json()["id"] == M1


# --- pagination --------------------------------------------------------------

def test_pagination_totals_and_boundaries(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    p1 = _query(client, page=1, page_size=2, sort_by="severity")
    p2 = _query(client, page=2, page_size=2, sort_by="severity")
    assert p1["total"] == 3
    assert p1["total_pages"] == 2
    assert p1["page"] == 1 and p1["page_size"] == 2
    assert len(p1["items"]) == 2 and len(p2["items"]) == 1
    assert p1["items"][0]["id"] != p2["items"][0]["id"]
    assert {f["id"] for f in p1["items"]} | {f["id"] for f in p2["items"]} \
        == {f["id"] for f in _query(client, page=1, page_size=100)["items"]}
    # Past the last page: empty items, total still honest.
    p3 = _query(client, page=3, page_size=2, sort_by="severity")
    assert p3["items"] == [] and p3["total"] == 3


def test_stable_sort_by_risk_score(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    desc = _query(client, page=1, page_size=100, sort_by="risk_score",
                  sort_dir="desc")["items"]
    scores = [(f["risk"]["score"] if f.get("risk") else None) for f in desc]
    scored = [s for s in scores if s is not None]
    assert scored == sorted(scored, reverse=True)
    assert scores[-1] is None  # unassessed sorts last in both directions
    asc = _query(client, page=1, page_size=100, sort_by="risk_score",
                 sort_dir="asc")["items"]
    scores_asc = [(f["risk"]["score"] if f.get("risk") else None) for f in asc]
    assert [s for s in scores_asc if s is not None] == sorted(
        [s for s in scores_asc if s is not None])
    # Same query twice gives the same order (stable tiebreak).
    again = _query(client, page=1, page_size=100, sort_by="risk_score",
                   sort_dir="desc")["items"]
    assert [f["id"] for f in again] == [f["id"] for f in desc]


def test_default_sort_is_severity_then_risk(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    items = _query(client, page=1, page_size=100)["items"]
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    assert [rank[f["severity"]] for f in items] == sorted(
        rank[f["severity"]] for f in items)
    assert items[0]["severity"] == "critical"


# --- filters -----------------------------------------------------------------

def test_filter_severity(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    body = _query(client, severity="high", page=1, page_size=100)
    assert body["total"] == 1
    assert body["items"][0]["severity"] == "high"
    assert body["by_severity"]["high"] == 1


def test_filter_risk_band_and_unassessed(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    all_body = _query(client, page=1, page_size=100)
    assert sum(all_body["by_risk_band"].values()) == 3
    assert all_body["by_risk_band"]["unassessed"] == 1
    un = _query(client, risk_band="unassessed", page=1, page_size=100)
    assert un["total"] == 1
    assert un["items"][0]["risk"] is None
    crit = _query(client, risk_band="critical", page=1, page_size=100)
    assert all(f["risk_band"] if "risk_band" in f else f["risk"]["band"] == "critical"
               for f in crit["items"])
    assert crit["total"] >= 1


def test_filter_scanner_and_category(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    trivy = _query(client, scanner="trivy", page=1, page_size=100)
    assert trivy["total"] == 1
    assert trivy["items"][0]["source_scanner"] == "trivy"
    secret = _query(client, category="secret", page=1, page_size=100)
    assert secret["total"] == 2
    assert all(f["category"] == "secret" for f in secret["items"])
    both = _query(client, scanner="semgrep", category="secret",
                  page=1, page_size=100)
    assert both["total"] == 2


def test_filter_applicability_and_reachability(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    # Dependency findings are applicable + unproven reachability;
    # the unassessed secret has no risk at all -> "unknown".
    app = _query(client, applicability="applicable", page=1, page_size=100)
    assert app["total"] >= 1
    assert all((f.get("risk") or {}).get("applicability", {}).get("status")
               == "applicable" for f in app["items"])
    unp = _query(client, reachability="unproven", page=1, page_size=100)
    assert unp["total"] >= 1
    unknown = _query(client, applicability="unknown", page=1, page_size=100)
    # The unassessed secret (no risk field) plus the canonical
    # service-role finding, whose risk applicability is unknown.
    assert unknown["total"] == 2
    assert all((f.get("risk") is None
                or f["risk"]["applicability"]["status"] == "unknown")
               for f in unknown["items"])


def test_filter_remediation_state(client, tmp_path):
    project, old, new, canon, dep, unassessed = _seed_two_assessments(
        client, tmp_path)
    conn = db_mod.connect()
    try:
        conn.execute(
            "UPDATE finding_history SET remediation_state='in_progress'"
            " WHERE finding_id=?", (CANON,))
        conn.commit()
    finally:
        conn.close()
    body = _query(client, remediation_state="in_progress",
                  page=1, page_size=100)
    assert body["total"] == 1
    assert body["items"][0]["id"] == CANON
    assert body["items"][0]["remediation_state"] == "in_progress"
    none_body = _query(client, remediation_state="completed",
                       page=1, page_size=100)
    assert none_body["total"] == 0


def test_filter_assessment_selection(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    body = _query(client, assessment_id="bbccddeeff00", page=1, page_size=100)
    assert body["total"] == 3
    assert all(f["assessment_id"] == "bbccddeeff00" for f in body["items"])


# --- search ------------------------------------------------------------------

def test_search_matches_title_rule_asset_and_id(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    assert _query(client, q="CVE-2020-1", page=1, page_size=100)["total"] == 1
    assert _query(client, q="package-lock", page=1, page_size=100)["total"] == 1
    assert _query(client, q="hardcoded password", page=1, page_size=100)["total"] == 1
    assert _query(client, q=CANON, page=1, page_size=100)["total"] == 1
    assert _query(client, q="no-such-finding-xyz", page=1, page_size=100)["total"] == 0
    # A LIKE wildcard in the query is literal text, not a pattern.
    assert _query(client, q="%", page=1, page_size=100)["total"] == 0


# --- validation + backward compatibility -------------------------------------

def test_invalid_values_are_400(client, tmp_path):
    _seed_two_assessments(client, tmp_path)
    for params in ({"severity": "bogus"}, {"risk_band": "bogus"},
                   {"applicability": "bogus"}, {"reachability": "bogus"},
                   {"remediation_state": "bogus"}, {"sort_by": "bogus"},
                   {"sort_dir": "sideways"}, {"page": 0}, {"page_size": 0},
                   {"page_size": 101}):
        r = client.get("/api/findings", params=params)
        assert r.status_code == 400, (params, r.text)


def test_legacy_plain_list_shape_preserved(client, tmp_path):
    """No new parameter -> the old plain JSON list (existing callers
    and the Phase 4-6 tests keep working)."""
    _seed_two_assessments(client, tmp_path)
    r = client.get("/api/findings")
    assert r.status_code == 200
    assert isinstance(r.json(), list)
    assert len(r.json()) == 7  # every stored row, ungrouped, as before
    r2 = client.get("/api/findings", params={"assessment_id": "bbccddeeff00"})
    assert isinstance(r2.json(), list) and len(r2.json()) == 3


# --- F1 (Phase 8 review): resolved rows are not live findings ---------------

def _seed_resolved(client, tmp_path):
    """Assessment A: f1 + f2 live. Assessment B (later): f1 live, f2 in
    the `resolved` array. Assessment C (latest): f2 live again
    (reappeared)."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = _finding("RULE-KEEP", "app/keep.ts", "semgrep", Severity.high)
    f2 = _finding("RULE-GONE", "app/gone.ts", "trivy", Severity.medium)
    a = _assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                    [f1, f2])
    db_mod.save_assessment(a)
    f2r = dict(f2)
    f2r["lifecycle"] = "resolved"
    b = _assessment(project, "bbccddeeff00", "2026-11-02T00:00:00+00:00",
                    [f1])
    b["resolved"] = [f2r]
    db_mod.save_assessment(b)
    c = _assessment(project, "ccddeeff0011", "2026-11-03T00:00:00+00:00",
                    [f1, f2])
    db_mod.save_assessment(c)
    return project, f1, f2


def test_resolved_finding_not_listed_as_live(client, tmp_path):
    """F1: a finding resolved in the latest assessment must not appear
    on the Findings page (paged or assessment-scoped, new or legacy
    shape) as if it were still live. Before the fix the paged query
    returned total 2 (f1 + the resolved f2) and the assessment-B
    listing returned 2 rows for a 1-finding assessment."""
    project, f1, f2 = _seed_resolved(client, tmp_path)
    # Latest assessment C has f2 live again, so the global list is 2.
    body = _query(client, page=1, page_size=100)
    assert body["total"] == 2, body
    # But scoped to B — where f2 is resolved, not live — it is 1.
    scoped_b = _query(client, assessment_id="bbccddeeff00",
                      page=1, page_size=100)
    assert scoped_b["total"] == 1, scoped_b
    assert scoped_b["items"][0]["id"] == f1["id"]
    # Scoped to A — where f2 was live — it is still 2.
    scoped_a = _query(client, assessment_id="aabbccddeeff",
                      page=1, page_size=100)
    assert scoped_a["total"] == 2, scoped_a
    # Legacy shape agrees: B's list is 1 row, and the global legacy
    # list carries f2 exactly once (its live row in A/C), never the
    # resolved row from B.
    legacy_b = client.get("/api/findings",
                          params={"assessment_id": "bbccddeeff00"}).json()
    assert isinstance(legacy_b, list) and len(legacy_b) == 1
    assert legacy_b[0]["id"] == f1["id"]
    legacy_all = client.get("/api/findings").json()
    assert [r["id"] for r in legacy_all].count(f2["id"]) == 2  # A + C
    assert all(r.get("lifecycle") != "resolved" for r in legacy_all)


def test_resolved_in_latest_assessment_drops_the_group(client, tmp_path):
    """F1, second half: with only A and B seeded (no reappearance),
    the resolved canonical's group is dropped from the global list
    entirely — it must not survive via its older live row."""
    project = tmp_path / "proj"
    project.mkdir()
    f1 = _finding("RULE-KEEP", "app/keep.ts", "semgrep", Severity.high)
    f2 = _finding("RULE-GONE", "app/gone.ts", "trivy", Severity.medium)
    a = _assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                    [f1, f2])
    db_mod.save_assessment(a)
    f2r = dict(f2)
    f2r["lifecycle"] = "resolved"
    b = _assessment(project, "bbccddeeff00", "2026-11-02T00:00:00+00:00",
                    [f1])
    b["resolved"] = [f2r]
    db_mod.save_assessment(b)
    body = _query(client, page=1, page_size=100)
    assert body["total"] == 1, body
    assert body["items"][0]["id"] == f1["id"]
    assert body["by_severity"]["medium"] == 0


# --- F3 (Phase 8 review): duplicate member id in merged_from ----------------

def test_duplicate_merged_from_member_counted_once(client, tmp_path):
    """F3: two scanners can produce identical L1 fingerprints, so one
    canonical's merged_from can list the same member id twice. The
    member is one finding: member_count is 1, the merged_from list
    served is deduped, and the stored assessment is untouched."""
    project = tmp_path / "proj"
    project.mkdir()
    member = _finding("CVE-2020-1", "package-lock.json", "trivy",
                      Severity.high, package="next")
    canon = _finding("CVE-2020-1", "package-lock.json", "trivy",
                     Severity.high, package="next")
    canon["merged_from"] = [
        {"id": member["id"], "rule_id": "CVE-2020-1",
         "source_scanner": "trivy", "asset": "package-lock.json",
         "title": "t", "severity": "high"},
        {"id": member["id"], "rule_id": "CVE-2020-1",
         "source_scanner": "osv-scanner", "asset": "package-lock.json",
         "title": "t", "severity": "high"},
    ]
    canon["sources"] = ["osv-scanner", "trivy"]
    a = _assessment(project, "aabbccddeeff", "2026-11-01T00:00:00+00:00",
                    [canon])
    db_mod.save_assessment(a)
    body = _query(client, page=1, page_size=100)
    assert body["total"] == 1, body
    row = body["items"][0]
    assert row["member_count"] == 1, row
    assert len(row["merged_from"]) == 1, row
    assert row["sources"] == ["osv-scanner", "trivy"]
    # The single-finding read agrees, and the stored row still
    # carries the duplicate (the dedupe is a read-time display fix).
    got = client.get(
        f"/api/assessments/aabbccddeeff/findings/{canon['id']}").json()
    assert len(got["merged_from"]) == 1
    stored = db_mod.get_assessment("aabbccddeeff")
    assert len(stored["findings"][0]["merged_from"]) == 1  # overlay
    conn = db_mod.connect()
    try:
        raw = conn.execute(
            "SELECT data_json FROM findings WHERE assessment_id=?",
            ("aabbccddeeff",)).fetchone()[0]
    finally:
        conn.close()
    assert len(json.loads(raw)["merged_from"]) == 2
