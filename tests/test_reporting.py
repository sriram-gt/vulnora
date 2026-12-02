"""Phase 8 Milestones 6–7 tests: exports, history data, comparison.

Exports (HTML/JSON) must come from the same stored assessment the
dashboard shows — the tests compare the export against
GET /api/assessments/{id} and GET /api/findings directly. The PDF
route is the browser's print-to-PDF on the HTML export (print
stylesheet + instruction in the page); the test asserts exactly
that, not a fabricated PDF. Comparison must never call a finding
absent under incomplete coverage "resolved", and must never compare
risk scores across different risk-model versions as if equivalent.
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
from vulnora_cli.history import project_id_for
from vulnora_cli.normalize import Confidence, Evidence, Finding, Provenance, Severity

REPO = Path(__file__).resolve().parents[1]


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
                 severity: str = "high", risk_score: float | None = 75.0,
                 risk_band: str = "high", model: str = "risk-model-v1",
                 applicability: str = "applicable",
                 reachability: str = "unproven") -> dict:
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
    d["canonical_id"] = d["id"]
    if risk_score is not None:
        d["risk"] = {"model_version": model, "score": risk_score,
                     "band": risk_band, "severity": severity,
                     "applicability": {"status": applicability},
                     "reachability": {"status": reachability},
                     "confidence": {"level": "corroborated"},
                     "exposure": {"level": "unknown"}}
    return d


def _scanner_details(statuses: dict[str, str]) -> dict:
    return {n: {"status": s, "detail": "", "duration_s": 0.5,
                "report_bytes": 123, "retries": 0, "findings": 0,
                "cached": False, "cache_status": "miss",
                "cache_key": "0123456789abcdef", "scoped": False}
            for n, s in statuses.items()}


def make_assessment(project: Path, aid: str, findings: list[dict],
                    created_at: str = "2026-12-01T00:00:00+00:00",
                    scanner_statuses: dict[str, str] | None = None,
                    incomplete_scanners: list[str] | None = None,
                    scan_mode: str = "full",
                    resolved: list[dict] | None = None,
                    lifecycle_summary: dict | None = None,
                    previous_assessment_id: str | None = None) -> dict:
    by_sev = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("critical", "high", "medium", "low", "info")}
    by_band: dict[str, int] = {}
    for f in findings:
        band = (f.get("risk") or {}).get("band")
        if band:
            by_band[band] = by_band.get(band, 0) + 1
    statuses = scanner_statuses or {"semgrep": "ok", "gitleaks": "ok"}
    data = {"id": aid, "project": str(project), "project_name": project.name,
            "target": str(project), "created_at": created_at,
            "discovery": {}, "findings": findings,
            "scanner_status": statuses,
            "scanner_details": _scanner_details(statuses),
            "summary": {"total": len(findings), "by_severity": by_sev,
                        "by_scanner": {}, "by_risk_band": by_band},
            "project_id": project_id_for(project),
            "assessment_type": "repository", "scan_mode": scan_mode,
            "previous_assessment_id": previous_assessment_id,
            "incomplete_scanners": incomplete_scanners or [],
            "lifecycle_summary": lifecycle_summary or
            {"new": len(findings), "existing": 0, "resolved": len(resolved or []),
             "reappeared": 0, "coverage_gap": 0},
            "resolved": resolved or []}
    return data


def seed_remediation_event(project: Path, finding_id: str, event: dict) -> None:
    """Insert a finding_history row carrying one append-only
    remediation-state event (the projection shape the comparison
    reads)."""
    conn = sqlite3.connect(db_mod.DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO finding_history"
            "(project_id, finding_id, remediation_state, remediation_state_history)"
            " VALUES (?,?,?,?)",
            (project_id_for(project), finding_id, event["to_state"],
             json.dumps([event])))
        conn.commit()
    finally:
        conn.close()


# --- Exports ---------------------------------------------------------------

def test_html_export_matches_dashboard_data(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding("RULE-1", severity="critical", risk_score=100.0, risk_band="critical")
    f2 = make_finding("RULE-2", severity="high", risk_score=70.0, risk_band="high")
    data = make_assessment(project, "aabbccddeeff", [f1, f2])
    db_mod.save_assessment(data)
    dash = client.get("/api/assessments/aabbccddeeff").json()
    assert dash["summary"]["total"] == 2
    r = client.get("/api/assessments/aabbccddeeff/export/html")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    html = r.text
    # Same counts as the dashboard data.
    assert "Total findings: <b>2</b>" in html
    assert f1["title"] in html and f2["title"] in html
    assert "100.0 (critical)" in html and "70.0 (high)" in html
    assert "risk-model-v1" in html
    assert "semgrep: ok" in html
    # Lifecycle section from the stored summary.
    assert "Finding lifecycle" in html
    assert "New: <b>2</b>" in html
    # PDF route: print stylesheet + the honest print instruction.
    assert "@media print" in html
    assert "Print" in html and "Save as PDF" in html


def test_html_export_partial_labels_incomplete_scanners(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding("RULE-1")
    data = make_assessment(project, "aabbccddeeff", [f1],
                           scanner_statuses={"semgrep": "ok", "trivy": "unavailable"},
                           incomplete_scanners=["trivy"])
    db_mod.save_assessment(data)
    r = client.get("/api/assessments/aabbccddeeff/export/html")
    assert r.status_code == 200
    assert "PARTIAL SCAN" in r.text
    assert "trivy" in r.text
    assert "did not complete" in r.text


def test_json_export_matches_dashboard_data(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding("RULE-1", severity="critical", risk_band="critical")
    f2 = make_finding("RULE-2", severity="medium")
    data = make_assessment(project, "aabbccddeeff", [f1, f2])
    db_mod.save_assessment(data)
    dash = client.get("/api/assessments/aabbccddeeff").json()
    listed = client.get("/api/findings?assessment_id=aabbccddeeff").json()
    r = client.get("/api/assessments/aabbccddeeff/export/json")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    exported = r.json()
    # Same data the dashboard renders: same counts, same bands, same ids.
    assert exported["summary"] == dash["summary"]
    assert exported["scanner_status"] == dash["scanner_status"]
    assert exported["lifecycle_summary"] == dash["lifecycle_summary"]
    assert {f["id"] for f in exported["findings"]} == {f["id"] for f in dash["findings"]}
    assert {f["id"] for f in exported["findings"]} == {f["id"] for f in listed}
    assert exported["findings"][0]["risk"]["model_version"] == "risk-model-v1"


def test_export_unknown_and_bad_ids(client):
    assert client.get("/api/assessments/0123456789ab/export/html").status_code == 404
    assert client.get("/api/assessments/0123456789ab/export/json").status_code == 404
    assert client.get("/api/assessments/bad!id/export/html").status_code == 400
    assert client.get("/api/assessments/bad!id/export/json").status_code == 400


# --- History data ----------------------------------------------------------

def test_list_assessments_carries_history_fields(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    f1 = make_finding("RULE-1", severity="critical", risk_band="critical")
    data = make_assessment(project, "aabbccddeeff", [f1],
                           scanner_statuses={"semgrep": "ok", "trivy": "unavailable"},
                           incomplete_scanners=["trivy"],
                           lifecycle_summary={"new": 1, "existing": 0,
                                              "resolved": 0, "reappeared": 0,
                                              "coverage_gap": 0})
    db_mod.save_assessment(data)
    seed_remediation_event(project, f1["id"], {
        "from_state": "not_started", "to_state": "in_progress",
        "at": "2026-12-01T01:00:00+00:00", "reason": "manual",
        "assessment_id": "aabbccddeeff"})
    rows = client.get("/api/assessments").json()
    assert len(rows) == 1
    row = rows[0]
    assert row["project_id"] == project_id_for(project)
    assert row["by_risk_band"] == {"critical": 1}
    assert row["lifecycle_summary"]["new"] == 1
    assert row["incomplete_scanners"] == ["trivy"]
    assert row["scan_mode"] == "full"
    assert row["remediation_changes"] == 1


# --- Comparison ------------------------------------------------------------

def _two_assessments(client, tmp_path, a_findings, b_findings, **kw):
    project = tmp_path / "proj"
    project.mkdir()
    a = make_assessment(project, "aaaaaaaaaaaa", a_findings,
                        created_at="2026-12-01T00:00:00+00:00", **kw.get("a", {}))
    b = make_assessment(project, "bbbbbbbbbbbb", b_findings,
                        created_at="2026-12-02T00:00:00+00:00", **kw.get("b", {}))
    db_mod.save_assessment(a)
    db_mod.save_assessment(b)
    return project, a, b


def test_compare_introduced_resolved_and_changed(client, tmp_path):
    f_old = make_finding("RULE-OLD", severity="high", risk_score=70.0)
    f_same = make_finding("RULE-SAME", severity="medium", risk_score=50.0,
                          risk_band="high")
    f_same_b = make_finding("RULE-SAME", severity="critical", risk_score=90.0,
                            risk_band="critical", applicability="not_applicable_in_config",
                            reachability="proven")
    f_new = make_finding("RULE-NEW", severity="low", risk_score=20.0, risk_band="low")
    project, a, b = _two_assessments(
        client, tmp_path, [f_old, f_same], [f_same_b, f_new])
    r = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb")
    assert r.status_code == 200
    out = r.json()
    assert out["baseline"]["id"] == "aaaaaaaaaaaa"
    assert out["comparison"]["id"] == "bbbbbbbbbbbb"
    assert out["swapped"] is False
    assert [f["rule_id"] for f in out["introduced"]] == ["RULE-NEW"]
    # RULE-OLD's scanner (semgrep) completed ok on a full later scan:
    # genuinely resolved, not merely absent.
    assert [f["rule_id"] for f in out["resolved"]] == ["RULE-OLD"]
    assert out["not_observed"] == []
    sev = out["severity_changed"]
    assert len(sev) == 1 and sev[0]["rule_id"] == "RULE-SAME"
    assert sev[0]["severity_before"] == "medium" and sev[0]["severity_after"] == "critical"
    risk = out["risk_changed"]
    assert len(risk) == 1 and risk[0]["risk_before"]["score"] == 50.0
    assert risk[0]["risk_after"]["score"] == 90.0
    assert out["risk_scores_comparable"] is True
    assert out["risk_model_warning"] is None
    assert len(out["applicability_changed"]) == 1
    assert len(out["reachability_changed"]) == 1
    assert out["scanner_coverage"]["differences"] == []


def test_compare_incomplete_coverage_is_not_observed_not_resolved(client, tmp_path):
    f_old = make_finding("RULE-OLD", scanner="trivy")
    f_same = make_finding("RULE-SAME")
    project, a, b = _two_assessments(
        client, tmp_path, [f_old, f_same], [f_same],
        b={"scanner_statuses": {"semgrep": "ok", "trivy": "unavailable"},
           "incomplete_scanners": ["trivy"]})
    r = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb")
    assert r.status_code == 200
    out = r.json()
    assert out["resolved"] == []
    assert len(out["not_observed"]) == 1
    assert out["not_observed"][0]["rule_id"] == "RULE-OLD"
    assert "trivy" in out["not_observed"][0]["reason"]
    # Both scanner sets differ between the two synthetic assessments
    # (baseline ran gitleaks, later ran trivy instead): both show.
    assert out["scanner_coverage"]["differences"] == [
        {"scanner": "gitleaks", "baseline": "ok", "comparison": None},
        {"scanner": "trivy", "baseline": None, "comparison": "unavailable"}]


def test_compare_incremental_scan_never_resolves(client, tmp_path):
    f_old = make_finding("RULE-OLD")
    f_same = make_finding("RULE-SAME")
    project, a, b = _two_assessments(
        client, tmp_path, [f_old, f_same], [f_same],
        b={"scan_mode": "incremental"})
    out = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").json()
    assert out["resolved"] == []
    assert len(out["not_observed"]) == 1
    assert "incremental" in out["not_observed"][0]["reason"]


def test_compare_resolved_array_corroborates_resolution(client, tmp_path):
    f_old = make_finding("RULE-OLD")
    f_same = make_finding("RULE-SAME")
    project, a, b = _two_assessments(
        client, tmp_path, [f_old, f_same], [f_same],
        b={"resolved": [f_old]})
    out = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").json()
    assert [f["rule_id"] for f in out["resolved"]] == ["RULE-OLD"]
    assert out["resolved"][0]["resolved_by_history"] is True


def test_compare_model_version_mismatch_refuses_score_comparison(client, tmp_path):
    f_a = make_finding("RULE-1", risk_score=70.0, model="risk-model-v1")
    f_b = make_finding("RULE-1", risk_score=40.0, model="risk-model-v2")
    project, a, b = _two_assessments(client, tmp_path, [f_a], [f_b])
    out = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").json()
    assert out["risk_scores_comparable"] is False
    assert out["risk_model_warning"] is not None
    assert "risk-model-v1" in out["risk_model_warning"]
    assert "risk-model-v2" in out["risk_model_warning"]
    # Scores differ (70 vs 40) but are NOT reported as a change.
    assert out["risk_changed"] == []
    assert out["risk_models"] == {"baseline": ["risk-model-v1"],
                                  "comparison": ["risk-model-v2"]}


def test_compare_no_risk_engine_assessment_is_incomparable(client, tmp_path):
    f_a = make_finding("RULE-1", risk_score=None)
    f_b = make_finding("RULE-1", risk_score=70.0)
    project, a, b = _two_assessments(client, tmp_path, [f_a], [f_b])
    out = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").json()
    assert out["risk_scores_comparable"] is False
    assert "predates the risk engine" in out["risk_model_warning"]
    assert out["risk_changed"] == []


def test_compare_remediation_changes_from_event_window(client, tmp_path):
    f1 = make_finding("RULE-1")
    f2 = make_finding("RULE-2")
    project, a, b = _two_assessments(client, tmp_path, [f1, f2], [f1, f2])
    # In-window event (between the two scans): counted.
    seed_remediation_event(project, f1["id"], {
        "from_state": "not_started", "to_state": "in_progress",
        "at": "2026-12-01T12:00:00+00:00", "reason": "manual",
        "assessment_id": "bbbbbbbbbbbb"})
    # Before the baseline: not counted.
    seed_remediation_event(project, f2["id"], {
        "from_state": "not_started", "to_state": "dismissed",
        "at": "2026-11-30T12:00:00+00:00", "reason": "manual"})
    out = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").json()
    changes = out["remediation_changed"]
    assert len(changes) == 1
    assert changes[0]["finding_id"] == f1["id"]
    assert changes[0]["from_state"] == "not_started"
    assert changes[0]["to_state"] == "in_progress"
    assert changes[0]["assessment_id"] == "bbbbbbbbbbbb"


def test_compare_reversed_order_swaps_and_reports(client, tmp_path):
    f1 = make_finding("RULE-1")
    project, a, b = _two_assessments(client, tmp_path, [f1], [f1])
    out = client.get("/api/assessments/compare?a=bbbbbbbbbbbb&b=aaaaaaaaaaaa").json()
    assert out["swapped"] is True
    assert out["baseline"]["id"] == "aaaaaaaaaaaa"
    assert out["comparison"]["id"] == "bbbbbbbbbbbb"


def test_compare_rejects_bad_pairs(client, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    f1 = make_finding("RULE-1")
    db_mod.save_assessment(make_assessment(project, "aaaaaaaaaaaa", [f1]))
    db_mod.save_assessment(make_assessment(other, "bbbbbbbbbbbb", [f1]))
    assert client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=aaaaaaaaaaaa").status_code == 400
    assert client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").status_code == 400
    assert client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=0123456789ab").status_code == 404
    assert client.get("/api/assessments/compare?a=bad!&b=aaaaaaaaaaaa").status_code == 400


def _multi_scanner_canonical() -> dict:
    """A canonical finding merged from three scanners (the Phase 8
    fixture shape: sources + merged_from span gitleaks, semgrep and
    vulnora-check; its single source_scanner is gitleaks)."""
    canon = make_finding("SERVICE", scanner="gitleaks", severity="critical")
    canon["sources"] = ["gitleaks", "semgrep", "vulnora-check"]
    canon["merged_from"] = [
        {"id": "aabbccddeeff0011", "rule_id": "jwt-token",
         "source_scanner": "gitleaks", "asset": "app/page.ts",
         "title": "jwt", "severity": "critical"},
        {"id": "bbccddeeff001122", "rule_id": "service-role",
         "source_scanner": "semgrep", "asset": "app/page.ts",
         "title": "service role", "severity": "critical"},
        {"id": "ccddeeff00112233", "rule_id": "SUPABASE-003",
         "source_scanner": "vulnora-check", "asset": "app/page.ts",
         "title": "env exposure", "severity": "critical"},
    ]
    return canon


def test_compare_multi_scanner_canonical_needs_all_scanners_ok(client, tmp_path):
    """F2 (Phase 8 review): a canonical merged from several scanners
    is NOT resolved when one contributing scanner failed in the later
    scan — even though its single source_scanner (gitleaks) ran ok.
    The CLI's own lifecycle rule (PD-13) marks that a coverage gap,
    never a resolution; the comparison must agree. Before the fix
    this returned resolved=[canon] and not_observed=[]."""
    canon = _multi_scanner_canonical()
    f_same = make_finding("RULE-SAME")
    project, a, b = _two_assessments(
        client, tmp_path, [canon, f_same], [f_same],
        b={"scanner_statuses": {"gitleaks": "ok", "semgrep": "ok",
                                "vulnora-check": "failed",
                                "trivy": "ok", "osv-scanner": "ok"},
           "incomplete_scanners": ["vulnora-check"]})
    out = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").json()
    assert out["resolved"] == [], out
    assert len(out["not_observed"]) == 1, out
    assert out["not_observed"][0]["canonical_id"] == canon["id"]
    assert "vulnora-check" in out["not_observed"][0]["reason"]


def test_compare_multi_scanner_canonical_resolves_when_all_ok(client, tmp_path):
    """F2, positive control: the same canonical IS resolved when
    every contributing scanner completed ok in the later full scan."""
    canon = _multi_scanner_canonical()
    f_same = make_finding("RULE-SAME")
    project, a, b = _two_assessments(
        client, tmp_path, [canon, f_same], [f_same],
        b={"scanner_statuses": {"gitleaks": "ok", "semgrep": "ok",
                                "vulnora-check": "ok",
                                "trivy": "ok", "osv-scanner": "ok"}})
    out = client.get("/api/assessments/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb").json()
    assert [f["canonical_id"] for f in out["resolved"]] == [canon["id"]], out
    assert out["not_observed"] == []
