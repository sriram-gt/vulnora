"""SQLite storage for the prototype server (sqlite3 stdlib, no ORM).

Tables mirror the CLI JSON contract so Postgres can replace this later:
  assessments(id, project_name, target, created_at, data_json)
  findings(assessment_id, finding_id, severity, confidence, source_scanner,
           rule_id, title, category, asset, status, data_json)
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "data" / "vulnora.db"


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS assessments(
      id TEXT PRIMARY KEY, project_name TEXT, target TEXT, created_at TEXT,
      total INTEGER, by_severity_json TEXT, scanner_status_json TEXT, data_json TEXT);
    CREATE TABLE IF NOT EXISTS findings(
      assessment_id TEXT, finding_id TEXT, severity TEXT, confidence TEXT,
      source_scanner TEXT, rule_id TEXT, title TEXT, category TEXT,
      asset TEXT, status TEXT, data_json TEXT,
      PRIMARY KEY (assessment_id, finding_id));
    CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
    CREATE INDEX IF NOT EXISTS idx_findings_scanner ON findings(source_scanner);
    """)
    return conn


def save_assessment(data: dict) -> None:
    # Defence-in-depth: re-redact before storage, so an imported JSON
    # that bypassed the CLI cannot persist a raw secret in SQLite.
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
    from vulnora_cli.privacy import redact_finding_dict
    data = redact_finding_dict(data)
    conn = connect()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO assessments VALUES (?,?,?,?,?,?,?,?)",
            (data["id"], data["project_name"], data["target"], data["created_at"],
             data["summary"]["total"], json.dumps(data["summary"]["by_severity"]),
             json.dumps(data["scanner_status"]), json.dumps(data)))
        for f in data["findings"]:
            conn.execute(
                "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (data["id"], f["id"], f["severity"], f["confidence"], f["source_scanner"],
                 f["rule_id"], f["title"], f["category"], f["asset"], f["status"],
                 json.dumps(f)))
        conn.commit()
    finally:
        conn.close()


def list_assessments() -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT id, project_name, target, created_at, total, by_severity_json, scanner_status_json "
            "FROM assessments ORDER BY created_at DESC").fetchall()
        return [{"id": r["id"], "project_name": r["project_name"], "target": r["target"],
                 "created_at": r["created_at"], "total": r["total"],
                 "by_severity": json.loads(r["by_severity_json"]),
                 "scanner_status": json.loads(r["scanner_status_json"])} for r in rows]
    finally:
        conn.close()


def get_assessment(aid: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute("SELECT data_json FROM assessments WHERE id=?", (aid,)).fetchone()
        return json.loads(row["data_json"]) if row else None
    finally:
        conn.close()


def list_findings(assessment_id: str | None = None, severity: str | None = None) -> list[dict]:
    conn = connect()
    try:
        q = "SELECT data_json, assessment_id FROM findings"
        cond, params = [], []
        if assessment_id:
            cond.append("assessment_id=?"); params.append(assessment_id)
        if severity:
            cond.append("severity=?"); params.append(severity)
        if cond:
            q += " WHERE " + " AND ".join(cond)
        q += " ORDER BY assessment_id DESC"
        return [{"assessment_id": r["assessment_id"], **json.loads(r["data_json"])}
                for r in conn.execute(q, params).fetchall()]
    finally:
        conn.close()


def get_finding(assessment_id: str, finding_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute(
            "SELECT data_json FROM findings WHERE assessment_id=? AND finding_id=?",
            (assessment_id, finding_id)).fetchone()
        return json.loads(row["data_json"]) if row else None
    finally:
        conn.close()

