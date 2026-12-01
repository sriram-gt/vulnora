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
import logging
import os
import re
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import db as store
from schemas import ScanRequest
from vulnora_cli.history import (
    REMEDIATION_STATES,
    InvalidRemediationTransition,
    acquire_history_lock,
    compute_checksum,
    load_history,
    project_id_for,
    resolve_canonical_id,
    save_history,
    transition_remediation_state,
)
from vulnora_cli.normalize import Finding
from vulnora_cli.privacy import redact_text

logger = logging.getLogger(__name__)

REPO = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "vulnora_cli"]
SCAN_LOCK = threading.Semaphore(1)
_AID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_AID12_RE = re.compile(r"^[0-9a-f]{12}$")
_FID16_RE = re.compile(r"^[0-9a-f]{16}$")
_PROJECT_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_STATUSES = frozenset({"acknowledged", "false-positive", "resolved", "open"})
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
    # The resolved array must not bypass validation/redaction either.
    resolved = data.get("resolved")
    if resolved is not None:
        if not isinstance(resolved, list):
            raise HTTPException(400, "invalid assessment: resolved must be a list")
        for f in resolved:
            Finding.model_validate(f)
    # Re-redact the finding payloads only (db.redact_assessment_payload):
    # whole-dict redaction would destroy long project paths and the
    # 64-hex project_id that PATCH and identity depend on.
    return store.redact_assessment_payload(data)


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


@app.patch("/api/assessments/{aid}/findings/{fid}/status")
def patch_finding_status(aid: str, fid: str, payload: dict):
    """PATCH a finding's human disposition (audit §7.3/§14d, D5).

    Steps run in this exact order: (0) validate the project path and
    identity BEFORE touching history; (1) acquire the stable project
    lock; (2) write the authoritative `.vulnora/history.json` first;
    (3) only on success, update the SQLite projection; (4) only on
    success of both, return 200. The lock is never held across the
    HTTP response. A PATCH on a disposition of "unknown" returns 409
    (re-set only via `vulnora history acknowledge-recovery`).

    Phase 5 Stage 7 (PD-14/§4.1a/§8): an old member id resolves
    through the alias map to the canonical finding — the disposition
    lands on the canonical record and the response is 200 with
    ``finding_id`` = the canonical id and ``resolved_from`` naming
    the old id (present only when an alias was resolved). 404 only
    if neither the old id nor any canonical id exists."""
    if not _AID12_RE.match(aid or "") or not _FID16_RE.match(fid or ""):
        raise HTTPException(400, "invalid id")
    status = payload.get("status") if isinstance(payload, dict) else None
    if status not in _VALID_STATUSES:
        raise HTTPException(400, "invalid status")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    # Alias-aware existence is decided inside the lock, against
    # history.json: get_finding resolves an old member id to the
    # canonical row (same or another assessment of the project), and
    # a canonical record may live in history.json with no findings
    # row in this assessment at all — the 404 is "neither the old id
    # nor any canonical id exists", checked below.
    project_raw = data.get("project")
    if not project_raw:
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "assessment has no project path"}, status_code=503)
    project_path = Path(str(project_raw))
    if not project_path.is_dir():
        # Project directory absent: authoritative-store failure (§14d).
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "project directory absent"}, status_code=503)
    # Step 0: path confinement (same validator as POST /api/scans).
    try:
        target = _check_target(str(project_path))
    except HTTPException:
        return JSONResponse(content={"error": "project_path_not_permitted"}, status_code=403)
    expected_pid = (data.get("project_id")
                    or store.get_assessment_project_id(aid)
                    or project_id_for(target))
    recomputed_pid = project_id_for(target)
    if recomputed_pid != expected_pid:
        return JSONResponse(content={"error": "project_identity_mismatch",
                                          "detail": "recomputed project_id does not match "
                                                    "the assessment record"}, status_code=409)
    disposition_updated_at: str | None = None
    canonical_id = fid
    try:
        # Steps 1-3 under the stable project lock.
        with acquire_history_lock(target):
            history, load_status = load_history(target)
            if history is None:
                return JSONResponse(content={"error": "disposition_store_unavailable",
                                  "detail": f"history.json {load_status}"},
                                  status_code=503)
            if history.get("project_id") and history["project_id"] != recomputed_pid:
                return JSONResponse(content={
                    "error": "project_identity_mismatch",
                    "detail": "history.json belongs to a different project identity"},
                    status_code=409)
            # Phase 5 Stage 7: resolve the addressed id through the
            # alias map (history.json first, then the server alias
            # table) to the canonical id; the disposition lives on
            # the canonical record.
            canonical_id = resolve_canonical_id(history, fid)
            if canonical_id == fid:
                try:
                    alias_conn = store.connect()
                    try:
                        canonical_id = store.resolve_alias(
                            alias_conn, recomputed_pid, fid)
                    finally:
                        alias_conn.close()
                except Exception:
                    canonical_id = fid
            record = (history.get("findings") or {}).get(canonical_id)
            if record is None and canonical_id != fid:
                record = (history.get("findings") or {}).get(fid)
                if record is not None:
                    canonical_id = fid
            if record is None:
                return JSONResponse(content={"error": "finding not found in history"}, status_code=404)
            if record.get("disposition") == "unknown":
                return JSONResponse(content={
                    "error": "disposition_unrecoverable",
                    "detail": "disposition is 'unknown' after corrupt-history recovery; "
                              "re-set it with 'vulnora history acknowledge-recovery'"},
                    status_code=409)
            # Step 2: authoritative store first (atomic temp+os.replace).
            disposition_updated_at = datetime.now(timezone.utc).isoformat()
            record["disposition"] = status
            record["disposition_updated_at"] = disposition_updated_at
            save_history(target, history)
            checksum = history.get("checksum") or compute_checksum(
                history.get("findings") or {})
            # Step 3: only on success, update the projection.
            try:
                conn = store.connect()
                try:
                    with conn:
                        store.write_history_projection(conn, recomputed_pid,
                                                       history, checksum)
                        # Update the addressed row and the canonical
                        # row in the named assessment, if present.
                        # A row missing in this assessment is not an
                        # error: the disposition lives in history and
                        # the projection is updated; the canonical row
                        # may live in another assessment of the
                        # project (get_finding resolves it there).
                        for target_id in {fid, canonical_id}:
                            try:
                                store.update_finding_status(
                                    conn, aid, target_id, status)
                            except ValueError:
                                pass
                        store._sync_aliases(
                            conn, recomputed_pid,
                            history.get("id_aliases") or {})
                finally:
                    conn.close()
            except Exception as exc:
                # Authoritative write committed, projection stale -- 5xx,
                # divergence detectable via history_checksum and repairable
                # by reconciliation (§14d).
                logger.exception("PATCH %s/%s: SQLite projection update failed "
                                 "after committed history.json write", aid, fid)
                return JSONResponse(content={
                    "error": "projection_update_failed",
                    "detail": f"authoritative disposition is {status!r}; "
                              f"projection update failed: {exc}"}, status_code=500)
    except OSError as exc:
        # Authoritative store failure (I/O, lock): SQLite untouched,
        # disposition unchanged, never report success.
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": str(exc)}, status_code=503)
    # Step 4: only on success of both. PD-8: status and disposition
    # are identical; resolved_from is present only when an alias was
    # resolved (PD-14, §8).
    response = {"assessment_id": aid, "finding_id": canonical_id, "status": status,
                "disposition": status, "disposition_updated_at": disposition_updated_at,
                "project_id": recomputed_pid}
    if canonical_id != fid:
        response["resolved_from"] = fid
    return response


@app.patch("/api/assessments/{aid}/findings/{fid}/remediation-state")
async def patch_finding_remediation_state(aid: str, fid: str, request: Request):
    """PATCH a finding's human remediation state (Phase 6 Stage 7).

    Same step order as PATCH .../status: (0) validate the project
    path and identity BEFORE touching history; (1) acquire the stable
    project lock; (2) write the authoritative `.vulnora/history.json`
    first; (3) only on success, update the SQLite projection; (4)
    only on success of both, return 200. The lock is never held
    across the HTTP response.

    Body: {"state": "<state>", "note": "<optional string>"}. Unknown
    state values and malformed bodies are 400; an invalid transition
    is 409 {"error": "invalid_remediation_transition", "allowed":
    [...]}; a same-state request is a 200 no-op (no history event
    appended). An old member id resolves through the alias map to the
    canonical finding — the state lands on the canonical record and
    the response is 200 with ``finding_id`` = the canonical id and
    ``resolved_from`` naming the old id (present only when an alias
    was resolved). 404 only if neither the old id nor any canonical
    id exists. Remediation state and finding resolution are distinct:
    this endpoint never resolves (or un-resolves) a finding, and a
    rescan never overwrites the state written here."""
    if not _AID12_RE.match(aid or "") or not _FID16_RE.match(fid or ""):
        raise HTTPException(400, "invalid id")
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(400, "malformed body")
    if not isinstance(payload, dict):
        raise HTTPException(400, "malformed body")
    state = payload.get("state")
    if state not in REMEDIATION_STATES:
        raise HTTPException(400, "invalid remediation state")
    note = payload.get("note")
    if note is not None and not isinstance(note, str):
        raise HTTPException(400, "invalid note")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    project_raw = data.get("project")
    if not project_raw:
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "assessment has no project path"}, status_code=503)
    project_path = Path(str(project_raw))
    if not project_path.is_dir():
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": "project directory absent"}, status_code=503)
    # Step 0: path confinement (same validator as POST /api/scans).
    try:
        target = _check_target(str(project_path))
    except HTTPException:
        return JSONResponse(content={"error": "project_path_not_permitted"}, status_code=403)
    expected_pid = (data.get("project_id")
                    or store.get_assessment_project_id(aid)
                    or project_id_for(target))
    recomputed_pid = project_id_for(target)
    if recomputed_pid != expected_pid:
        return JSONResponse(content={"error": "project_identity_mismatch",
                                          "detail": "recomputed project_id does not match "
                                                    "the assessment record"}, status_code=409)
    remediation_state: str | None = None
    remediation_state_updated_at: str | None = None
    canonical_id = fid
    changed = False
    try:
        # Steps 1-3 under the stable project lock.
        with acquire_history_lock(target):
            history, load_status = load_history(target)
            if history is None:
                return JSONResponse(content={"error": "disposition_store_unavailable",
                                  "detail": f"history.json {load_status}"},
                                  status_code=503)
            if history.get("project_id") and history["project_id"] != recomputed_pid:
                return JSONResponse(content={
                    "error": "project_identity_mismatch",
                    "detail": "history.json belongs to a different project identity"},
                    status_code=409)
            # Resolve the addressed id through the alias map
            # (history.json first, then the server alias table) to
            # the canonical id; the state lives on the canonical record.
            canonical_id = resolve_canonical_id(history, fid)
            if canonical_id == fid:
                try:
                    alias_conn = store.connect()
                    try:
                        canonical_id = store.resolve_alias(
                            alias_conn, recomputed_pid, fid)
                    finally:
                        alias_conn.close()
                except Exception:
                    canonical_id = fid
            record = (history.get("findings") or {}).get(canonical_id)
            if record is None and canonical_id != fid:
                record = (history.get("findings") or {}).get(fid)
                if record is not None:
                    canonical_id = fid
            if record is None:
                return JSONResponse(content={"error": "finding not found in history"}, status_code=404)
            current = record.get("remediation_state") or "not_started"
            if current == state:
                # Same-state PATCH is a 200 no-op: no write, no event.
                remediation_state = current
                remediation_state_updated_at = record.get(
                    "remediation_state_updated_at")
                changed = False
            else:
                try:
                    # F-R3 (review): pass the ALREADY-RESOLVED canonical
                    # id, not the raw addressed id. transition_*
                    # re-resolves through history.json's id_aliases
                    # only; when the alias lives only in the server
                    # alias table (history.json lost it, e.g. after a
                    # corrupt-history rebuild) the raw id would resolve
                    # to the superseded member record — which exists in
                    # history.json — and the state would be written
                    # there, silently, instead of on the canonical
                    # record. The handler resolved canonical_id above
                    # (history aliases, then the DB alias table), and
                    # verified the record exists, so it is authoritative
                    # here. The status PATCH does not have this bug: it
                    # mutates the resolved record directly.
                    canonical_id, record, changed = \
                        transition_remediation_state(
                            history, canonical_id, state, note=note,
                            assessment_id=aid)
                except InvalidRemediationTransition as exc:
                    return JSONResponse(content={
                        "error": "invalid_remediation_transition",
                        "detail": str(exc),
                        "allowed": exc.allowed,
                        "current": exc.current}, status_code=409)
                # Step 2: authoritative store first (atomic temp+os.replace).
                save_history(target, history)
                checksum = history.get("checksum") or compute_checksum(
                    history.get("findings") or {})
                remediation_state = record["remediation_state"]
                remediation_state_updated_at = record.get(
                    "remediation_state_updated_at")
                # Step 3: only on success, update the projection.
                try:
                    conn = store.connect()
                    try:
                        with conn:
                            store.write_history_projection(
                                conn, recomputed_pid, history, checksum)
                            store._sync_aliases(
                                conn, recomputed_pid,
                                history.get("id_aliases") or {})
                    finally:
                        conn.close()
                except Exception as exc:
                    logger.exception("PATCH %s/%s remediation-state: SQLite projection "
                                     "update failed after committed history.json write",
                                     aid, fid)
                    return JSONResponse(content={
                        "error": "projection_update_failed",
                        "detail": f"authoritative remediation state is {state!r}; "
                                  f"projection update failed: {exc}"}, status_code=500)
    except OSError as exc:
        # Authoritative store failure (I/O, lock): SQLite untouched,
        # remediation state unchanged, never report success.
        return JSONResponse(content={"error": "disposition_store_unavailable",
                                          "detail": str(exc)}, status_code=503)
    # Step 4: only on success of both (or a same-state no-op, which
    # wrote nothing and reports the current state).
    response = {"assessment_id": aid, "finding_id": canonical_id,
                "remediation_state": remediation_state,
                "remediation_state_updated_at": remediation_state_updated_at,
                "project_id": recomputed_pid}
    if canonical_id != fid:
        response["resolved_from"] = fid
    return response


@app.get("/api/projects/{project_id}/history-consistency")
def history_consistency(project_id: str):
    """Load history.json and check it against the projection with the
    history lock held throughout — a concurrent PATCH interleaved
    between the load and the check could otherwise produce a transient
    false mismatch (the repair endpoint already holds the lock this
    way)."""
    if not _PROJECT_ID_RE.match(project_id or ""):
        raise HTTPException(400, "invalid project id")
    project = store.get_project(project_id)
    if not project:
        return JSONResponse(content={"error": "project not found"}, status_code=404)
    root = Path(str(project["path"]))
    if not root.is_dir():
        return JSONResponse(content={
            "error": "disposition_store_unavailable",
            "detail": "project directory absent"}, status_code=503)
    try:
        with acquire_history_lock(root):
            history, load_status = load_history(root)
            if history is None:
                return JSONResponse(content={
                    "error": "disposition_store_unavailable",
                    "detail": f"history.json {load_status}"}, status_code=503)
            conn = store.connect()
            try:
                return store.check_history_consistency(conn, project_id, history)
            finally:
                conn.close()
    except OSError as exc:
        return JSONResponse(content={
            "error": "disposition_store_unavailable", "detail": str(exc)},
            status_code=503)


@app.post("/api/projects/{project_id}/history-consistency")
def repair_history_consistency(project_id: str):
    """Repair by re-deriving the SQLite finding_history rows from
    history.json (history.json always wins; never the reverse), then
    return the consistency result (consistent after repair). The whole
    load+repair+re-check runs under the history lock so a concurrent
    writer cannot interleave a newer history between the load and the
    repair."""
    if not _PROJECT_ID_RE.match(project_id or ""):
        raise HTTPException(400, "invalid project id")
    project = store.get_project(project_id)
    if not project:
        raise HTTPException(404, "project not found")
    root = Path(str(project["path"]))
    if not root.is_dir():
        return JSONResponse(content={
            "error": "disposition_store_unavailable",
            "detail": "project directory absent"}, status_code=503)
    try:
        with acquire_history_lock(root):
            history, load_status = load_history(root)
            if history is None:
                return JSONResponse(content={
                    "error": "disposition_store_unavailable",
                    "detail": f"history.json {load_status}"}, status_code=503)
            conn = store.connect()
            try:
                with conn:
                    store.repair_history_projection(conn, project_id, history)
                return store.check_history_consistency(conn, project_id, history)
            finally:
                conn.close()
    except OSError as exc:
        return JSONResponse(content={
            "error": "disposition_store_unavailable", "detail": str(exc)},
            status_code=503)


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

