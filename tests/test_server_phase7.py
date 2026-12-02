"""Phase 7 server tests: migration step 11 (risk columns) and risk
surfacing through the existing API endpoints.

All tests use a temp DB (monkeypatched db.DB_PATH) and temp project
dirs; the real server/data/vulnora.db and the real fixtures are never
touched.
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
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity
from vulnora_cli.risk import RiskEngine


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


def _make_assessment(project: Path, with_risk: bool = True) -> dict:
    f = Finding.new(
        title="CVE-2020-1: test", description="test finding",
        category="dependency", severity=Severity.critical,
        confidence=Confidence.corroborated, source_scanner="trivy",
        rule_id="CVE-2020-1", cve="CVE-2020-1", package="next",
        installed_version="14.2.32", asset="package-lock.json",
        provenance=Provenance.deterministic)
    if with_risk:
        RiskEngine().attach_all([f])
    d = f.model_dump(mode="json")
    return {
        "id": "aabbccddeeff", "project_name": project.name,
        "project": str(project), "target": str(project),
        "created_at": "2026-12-01T00:00:00+00:00",
        "summary": {"total": 1,
                    "by_severity": {"critical": 1, "high": 0, "medium": 0,
                                    "low": 0, "info": 0},
                    "by_scanner": {"trivy": 1},
                    "by_risk_band": {"critical": 1 if with_risk else 0,
                                     "high": 0, "medium": 0, "low": 0,
                                     "minimal": 0,
                                     "unassessed": 0 if with_risk else 1}},
        "scanner_status": {"trivy": "ok"},
        "findings": [d],
    }


def test_step11_on_fresh_db(tmp_path):
    conn = db_mod.connect()
    try:
        versions = [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")]
        assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        assert "risk_score" in cols and "risk_band" in cols
        # Rerun-safe: connecting again is a no-op.
        conn2 = db_mod.connect()
        conn2.close()
        versions = [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")]
        assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    finally:
        conn.close()


def _v10_schema_db(path: Path, project: Path) -> None:
    """Hand-built v10 DB (steps 1-10 applied, step 11 not): the live
    DB's shape at Phase 7 start, modulo the v8 live version."""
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
      remediation_state TEXT DEFAULT 'not_started',
      remediation_state_updated_at TEXT,
      remediation_state_history TEXT DEFAULT '[]',
      PRIMARY KEY (project_id, finding_id));
    CREATE TABLE finding_id_aliases(
      old_id TEXT NOT NULL, canonical_id TEXT NOT NULL,
      project_id TEXT NOT NULL, migrated_at TEXT,
      PRIMARY KEY (old_id, project_id));
    """)
    for v in range(1, 11):
        c.execute("INSERT INTO schema_version VALUES (?, ?)",
                  (v, "2026-11-01T00:00:00+00:00"))
    c.commit()
    c.close()


def test_step11_hand_built_v10_db(monkeypatch, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    db_path = tmp_path / "old.db"
    _v10_schema_db(db_path, project)
    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    conn = db_mod.connect()
    try:
        versions = [r[0] for r in conn.execute(
            "SELECT version FROM schema_version ORDER BY version")]
        assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        assert "risk_score" in cols and "risk_band" in cols
    finally:
        conn.close()


def test_save_assessment_writes_risk_columns_and_api_returns_risk(
        tmp_path, client):
    project = tmp_path / "proj"
    project.mkdir()
    data = _make_assessment(project, with_risk=True)
    db_mod.save_assessment(data)
    conn = db_mod.connect()
    try:
        row = conn.execute(
            "SELECT risk_score, risk_band FROM findings "
            "WHERE assessment_id=?", ("aabbccddeeff",)).fetchone()
        assert row["risk_score"] == 90.0  # critical dep, corroborated: 100 - 10 (unproven reachability)
        assert row["risk_band"] == "critical"
    finally:
        conn.close()
    r = client.get("/api/assessments/aabbccddeeff")
    assert r.status_code == 200
    finding = r.json()["findings"][0]
    assert finding["risk"]["score"] == 90.0
    assert finding["risk"]["band"] == "critical"
    assert finding["risk"]["model_version"] == "risk-model-v1"
    assert finding["risk"]["applicability"]["status"] == "applicable"
    assert finding["risk"]["reachability"]["status"] == "unproven"
    assert finding["severity"] == "critical"  # severity separate, unchanged
    r2 = client.get("/api/assessments/aabbccddeeff/findings/" + finding["id"])
    assert r2.status_code == 200
    assert r2.json()["risk"]["score"] == 90.0


def test_pre_phase7_assessment_without_risk_reads_back_null(
        tmp_path, client):
    project = tmp_path / "proj"
    project.mkdir()
    data = _make_assessment(project, with_risk=False)
    db_mod.save_assessment(data)
    conn = db_mod.connect()
    try:
        row = conn.execute(
            "SELECT risk_score, risk_band FROM findings "
            "WHERE assessment_id=?", ("aabbccddeeff",)).fetchone()
        assert row["risk_score"] is None
        assert row["risk_band"] is None
    finally:
        conn.close()
    r = client.get("/api/assessments/aabbccddeeff")
    assert r.status_code == 200
    finding = r.json()["findings"][0]
    assert finding.get("risk") is None  # unassessed, never a fake score
