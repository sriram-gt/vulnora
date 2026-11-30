"""Vulnora prototype FastAPI backend — local only, SQLite, no auth (prototype).

Every finding served here came from a real CLI scan stored in SQLite.
POST /api/scans runs the real CLI (subprocess) — it does not invent findings.

Hardening (validation pass, 2026-11-29): scan targets are resolved and
confined (no system dirs; optional VULNORA_SCAN_ROOTS allowlist), only one
scan runs at a time, assessment ids are validated, imports are schema-
validated and re-redacted, scanner stderr/stdout returned to clients is
redacted, and the scan imports the exact file it just wrote (not the
newest file by mtime, which was plantable/racy). This is still NOT
production security: no auth, no sandbox isolation — see VALIDATION.md.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import db as store
from schemas import ScanRequest
from vulnora_cli.normalize import Finding
from vulnora_cli.privacy import redact_finding_dict, redact_text

REPO = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "vulnora_cli"]
SCAN_LOCK = threading.Semaphore(1)
_AID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_DENIED = (Path("/etc"), Path("/proc"), Path("/sys"), Path("/dev"), Path("/root"))


def _check_target(raw: str) -> Path:
    target = Path(raw).expanduser().resolve()
    if not target.is_dir():
        raise HTTPException(400, "not a directory")
    if any(target == d or d in target.parents for d in _DENIED):
        raise HTTPException(400, "scan target not allowed")
    roots = os.environ.get("VULNORA_SCAN_ROOTS")
    if roots:
        allowed = [Path(r).expanduser().resolve() for r in roots.split(os.pathsep) if r.strip()]
        if not any(target == a or a in target.parents for a in allowed):
            raise HTTPException(400, "scan target outside allowed roots")
    return target


def _validate_assessment(data: dict) -> dict:
    """Validate imported JSON against the Finding model and re-redact it.
    A pre-made JSON must not bypass privacy.py by being imported verbatim."""
    if not isinstance(data, dict) or not _AID_RE.match(str(data.get("id", ""))):
        raise HTTPException(400, "invalid assessment id")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise HTTPException(400, "invalid assessment: findings missing")
    for f in findings:
        Finding.model_validate(f)  # raises on a malformed finding
    return redact_finding_dict(data)


app = FastAPI(title="Vulnora Prototype API", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
                   allow_methods=["*"], allow_headers=["*"])


@app.get("/api/health")
def health():
    return {"status": "ok", "version": "0.1.0", "mode": "local-prototype"}


@app.get("/api/assessments")
def assessments():
    return store.list_assessments()


@app.get("/api/assessments/{aid}")
def assessment(aid: str):
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    return data


@app.get("/api/findings")
def findings(assessment_id: str | None = None, severity: str | None = None):
    if assessment_id and not _AID_RE.match(assessment_id):
        raise HTTPException(400, "invalid assessment id")
    return store.list_findings(assessment_id, severity)


@app.get("/api/assessments/{aid}/findings/{fid}")
def finding(aid: str, fid: str):
    if not _AID_RE.match(aid or "") or not _AID_RE.match(fid or ""):
        raise HTTPException(400, "invalid id")
    data = store.get_finding(aid, fid)
    if not data:
        raise HTTPException(404, "finding not found")
    return data


@app.post("/api/scans")
def run_scan(req: ScanRequest):
    target = _check_target(req.path)
    if not SCAN_LOCK.acquire(blocking=False):
        raise HTTPException(429, "a scan is already running")
    try:
        before = {p.name for p in (target / ".vulnora" / "assessments").glob("*.json")} \
            if (target / ".vulnora" / "assessments").exists() else set()
        # Explicit keys last: the old code put **os.environ last, so the
        # inherited PATH/PYTHONPATH overrode the intended values, and the
        # full server env (possibly holding secrets) went to the scanners.
        env = {**os.environ, "PATH": str(REPO / "tools") + ":" + os.environ.get("PATH", ""),
               "PYTHONPATH": str(REPO / "cli")}
        try:
            r = subprocess.run([sys.executable, "-m", "vulnora_cli", "scan", str(target)],
                               capture_output=True, text=True, timeout=900, cwd=REPO, env=env)
        except subprocess.TimeoutExpired:
            raise HTTPException(504, "scan timed out")
        # Phase 2 exit codes: 0 = all scanners ok; 3 = assessment
        # completed but one or more scanners failed. Exit 3 is a PARTIAL
        # success — the assessment is imported and returned with its
        # scanner failure information, never presented as a clean scan.
        # Any other non-zero code (e.g. 2 = unusable environment) is a
        # real failure with no assessment to import.
        if r.returncode not in (0, 3):
            raise HTTPException(500, f"scan failed: {redact_text(r.stderr[-500:])}")
        # Import the exact file this scan wrote (new files only), not the
        # newest file by mtime — the old behaviour was plantable/racy.
        adir = target / ".vulnora" / "assessments"
        after = sorted(adir.glob("*.json"), key=lambda p: p.stat().st_mtime) if adir.exists() else []
        new = [p for p in after if p.name not in before]
        newest = new[-1] if new else (after[-1] if after else None)
        if newest is None:
            raise HTTPException(500, "scan produced no assessment")
        data = _validate_assessment(json.loads(newest.read_text()))
        store.save_assessment(data)
        return {"id": data["id"], "summary": data["summary"], "scanner_status": data["scanner_status"],
                "partial": r.returncode == 3,
                "incomplete_scanners": data.get("incomplete_scanners", []),
                "log": redact_text(r.stdout[-2000:])}
    finally:
        SCAN_LOCK.release()


@app.post("/api/assessments/{aid}/import")
def import_assessment(aid: str, req: ScanRequest):
    """Import an existing CLI assessment JSON (written by `vulnora scan`) into SQLite."""
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    target = _check_target(req.path)
    p = (target / ".vulnora" / "assessments" / f"{aid}.json").resolve()
    if not p.is_relative_to((target / ".vulnora" / "assessments").resolve()):
        raise HTTPException(400, "invalid assessment path")
    if not p.exists():
        raise HTTPException(404, "assessment file not found")
    data = _validate_assessment(json.loads(p.read_text()))
    store.save_assessment(data)
    return {"id": data["id"], "summary": data["summary"]}

