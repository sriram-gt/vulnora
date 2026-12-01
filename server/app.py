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
import signal
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import db as store
import scan_jobs
from schemas import ScanRequest
from vulnora_cli.__main__ import PROGRESS_PREFIX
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
from vulnora_cli.report import render_html

logger = logging.getLogger(__name__)

REPO = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "vulnora_cli"]
_SCAN_TIMEOUT_S = 900
_AID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_JOBID_RE = re.compile(r"^[0-9a-f]{12}$")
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


@app.get("/api/assessments/compare")
def compare_assessments(a: str, b: str):
    """Compare two assessments of the same project (Phase 8 Milestone 7).

    Defined before /api/assessments/{aid} so "compare" is not read as
    an assessment id. The earlier assessment (by created_at) is the
    baseline; a reversed request is swapped and the response says so
    (``swapped``). See store.compare_assessments for the rules: a
    finding absent from the later scan is "resolved" only under full
    coverage of its source, otherwise "not_observed"; risk scores are
    compared only when both assessments share one risk-model version.
    400 for a same-id or different-project pair, 404 for an unknown id."""
    if not _AID_RE.match(a or "") or not _AID_RE.match(b or ""):
        raise HTTPException(400, "invalid assessment id")
    try:
        return store.compare_assessments(a, b)
    except KeyError as exc:
        raise HTTPException(404, f"assessment not found: {exc.args[0]}")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/assessments/{aid}/export/html")
def export_html(aid: str):
    """HTML export (Phase 8 Milestone 6): the existing CLI report
    renderer (cli/vulnora_cli/report.py render_html) run over the same
    stored assessment the dashboard shows (GET /api/assessments/{aid}
    data, live dispositions overlaid) — the rendering is reused, not
    reimplemented. The report carries a print stylesheet, so the PDF
    route is the browser's Print → Save as PDF on this page; there is
    no separate PDF file, and the page says so."""
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    return HTMLResponse(content=render_html(data), media_type="text/html")


@app.get("/api/assessments/{aid}/export/json")
def export_json(aid: str):
    """JSON export (Phase 8 Milestone 6): the same assessment JSON the
    dashboard renders (GET /api/assessments/{aid} — canonical
    findings, risk, remediation, scanner status, lifecycle) — one
    source of truth, so the export cannot drift from the dashboard.
    Served as a download."""
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    return JSONResponse(
        content=data,
        headers={"Content-Disposition":
                 f'attachment; filename="vulnora-assessment-{aid}.json"'})


@app.get("/api/assessments/{aid}")
def assessment(aid: str):
    if not _AID_RE.match(aid or ""):
        raise HTTPException(400, "invalid assessment id")
    data = store.get_assessment(aid)
    if not data:
        raise HTTPException(404, "assessment not found")
    return data


@app.get("/api/findings")
def findings(assessment_id: str | None = None, severity: str | None = None,
             risk_band: str | None = None, scanner: str | None = None,
             category: str | None = None, applicability: str | None = None,
             reachability: str | None = None, remediation_state: str | None = None,
             q: str | None = None, sort_by: str | None = None,
             sort_dir: str | None = None, page: int | None = None,
             page_size: int | None = None):
    """Findings list, two shapes (Phase 8 Milestone 4).

    Legacy shape — called with only ``assessment_id`` / ``severity``
    (or neither): a plain JSON list of findings, as before, so
    existing callers keep working. New shape — any of the query
    parameters below is present: a paged envelope
    ``{"items", "total", "page", "page_size", "total_pages",
    "by_severity", "by_risk_band"}`` from ``store.query_findings``:
    server-side filtering (severity, risk band incl. "unassessed",
    scanner, category, applicability, reachability, remediation
    state, assessment), full-text search ``q`` (title / rule / asset
    / category / id / description), stable sorting (``sort_by`` in
    severity | risk_score | risk_band | title | created_at, default
    severity critical-first; ``sort_dir`` asc | desc), and
    pagination (``page`` 1-based, default 1; ``page_size`` 1–100,
    default 20). ``items`` is one row per canonical finding per
    project (latest assessment wins). Invalid values are 400."""
    if assessment_id and not _AID_RE.match(assessment_id):
        raise HTTPException(400, "invalid assessment id")
    if severity and severity not in ("critical", "high", "medium", "low", "info"):
        raise HTTPException(400, f"invalid severity: {severity!r}")
    new_params = (risk_band is not None or scanner is not None or category is not None
                  or applicability is not None or reachability is not None
                  or remediation_state is not None or q is not None
                  or sort_by is not None or sort_dir is not None
                  or page is not None or page_size is not None)
    if not new_params:
        return store.list_findings(assessment_id, severity)
    try:
        return store.query_findings(
            assessment_id=assessment_id, severity=severity,
            risk_band=risk_band, scanner=scanner, category=category,
            applicability=applicability, reachability=reachability,
            remediation_state=remediation_state, q=q,
            sort_by=sort_by or "severity", sort_dir=sort_dir or "asc",
            page=page if page is not None else 1,
            page_size=page_size if page_size is not None else 20)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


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
    return the consistency result (consistent after repair) plus a
    `repair` report of what was done. Phase 8 Milestone 1: before
    re-deriving, any stored assessment whose findings history.json does
    not know about is re-merged into history.json with the import-time
    merge (the same merge a successful import would have run -- a
    snapshot never sources a disposition, remediation state, or risk
    assessment), so a repair converges even after an import interrupted
    between the assessment commit and the history merge. The whole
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
                    report = store.repair_history_projection(
                        conn, project_id, history, root)
                result = store.check_history_consistency(conn, project_id, history)
                # Phase 8 Milestone 1: the repair report is part of the
                # response so a caller can see what the repair did
                # (which assessments were re-merged, whether history
                # changed, how many orphan rows were removed) instead
                # of only learning that the check now passes.
                result["repair"] = report
                return result
            finally:
                conn.close()
    except OSError as exc:
        return JSONResponse(content={
            "error": "disposition_store_unavailable", "detail": str(exc)},
            status_code=503)


def _run_cli_streaming(target: Path, line_cb) -> tuple[int | None, str, str, bool]:
    """Run the CLI scan as a subprocess, calling ``line_cb`` with each
    stdout line as it arrives (the CLI's VULNORA-PROGRESS lines are
    how the job learns per-scanner state live).

    Returns ``(returncode, stdout, stderr, timed_out)``. ``-u`` makes
    the child unbuffered so progress lines arrive promptly; the child
    runs in its own process group (``start_new_session``) so a timeout
    can kill the whole scanner tree, not just the Python wrapper.
    ``returncode`` is None when the run timed out. Stderr is read
    after the process exits; stdout is accumulated by the reader
    thread (``proc.stdout`` iteration blocks until a line arrives,
    which is what we want — the reader never spins)."""
    # Explicit keys last: the old code put **os.environ last, so the
    # inherited PATH/PYTHONPATH overrode the intended values, and the
    # full server env (possibly holding secrets) went to the scanners.
    env = {**os.environ, "PATH": str(REPO / "tools") + ":" + os.environ.get("PATH", ""),
           "PYTHONPATH": str(REPO / "cli")}
    proc = subprocess.Popen(
        [sys.executable, "-u", "-m", "vulnora_cli", "scan", str(target)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=REPO, env=env, start_new_session=True)
    stdout_lines: list[str] = []

    def _reader() -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                stdout_lines.append(line)
                try:
                    line_cb(line)
                except Exception:
                    # A bad progress consumer must never kill the scan.
                    pass
        except Exception:
            pass

    reader = threading.Thread(target=_reader, daemon=True,
                              name="vulnora-scan-stdout-reader")
    reader.start()
    timed_out = False
    try:
        returncode = proc.wait(timeout=_SCAN_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        timed_out = True
        returncode = None
        # Terminate the whole process group (the CLI + its scanner
        # children), then escalate if it does not die promptly.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait(timeout=10)
    reader.join(timeout=10)
    stderr = ""
    try:
        if proc.stderr is not None:
            stderr = proc.stderr.read()
    except Exception:
        pass
    return returncode, "".join(stdout_lines), stderr, timed_out


def _run_scan_job(job_id: str, target_raw: str) -> None:
    """Background-thread worker for one scan job (see scan_jobs.py).

    Runs the CLI streaming, then imports the exact assessment file
    the scan wrote — the same import the old synchronous endpoint
    did, with the same rules: exit 0 = completed, exit 3 = PARTIAL
    (assessment stored with its scanner failure information, never
    presented as a clean scan), any other non-zero exit = failed with
    no assessment. The job dict is the only shared state; every
    update goes through the registry."""
    target = Path(target_raw)
    jobs = scan_jobs.JOBS
    jobs.update(job_id, status="running", stage="starting",
                started_at=datetime.now(timezone.utc).isoformat())
    try:
        before = {p.name for p in (target / ".vulnora" / "assessments").glob("*.json")} \
            if (target / ".vulnora" / "assessments").exists() else set()

        def on_line(line: str) -> None:
            if not line.startswith(PROGRESS_PREFIX):
                return
            try:
                event = json.loads(line[len(PROGRESS_PREFIX):])
            except (json.JSONDecodeError, ValueError):
                return
            if not isinstance(event, dict):
                return
            if event.get("kind") == "plan":
                scanners = event.get("scanners")
                if isinstance(scanners, list):
                    jobs.set_scanners_planned(
                        job_id, [str(s) for s in scanners])
                    jobs.update(job_id, stage="scanning")
            elif event.get("kind") == "scanner":
                jobs.set_scanner(job_id, event)

        returncode, stdout, stderr, timed_out = _run_cli_streaming(target, on_line)
        jobs.update(job_id, log=redact_text(stdout[-2000:]))
        if timed_out:
            jobs.finish(job_id, "failed",
                        error=f"scan timed out after {_SCAN_TIMEOUT_S}s; "
                              "still-running scanners were terminated")
            return
        # Phase 2 exit codes: 0 = all scanners ok; 3 = assessment
        # completed but one or more scanners failed. Exit 3 is a PARTIAL
        # success — the assessment is imported and returned with its
        # scanner failure information, never presented as a clean scan.
        # Any other non-zero code (e.g. 2 = unusable environment) is a
        # real failure with no assessment to import.
        if returncode not in (0, 3):
            jobs.finish(job_id, "failed",
                        error=f"scan failed: {redact_text(stderr[-500:])}")
            return
        # Import the exact file this scan wrote (new files only), not the
        # newest file by mtime — the old behaviour was plantable/racy.
        # F4 (Phase 8 review): there is NO fallback to the newest old
        # file. The CLI writes a fresh assessment file on every exit
        # 0/3, so no new file means this scan produced nothing — and
        # importing a stale assessment and reporting it as this scan's
        # result would be a phantom success.
        jobs.update(job_id, stage="importing")
        adir = target / ".vulnora" / "assessments"
        after = sorted(adir.glob("*.json"), key=lambda p: p.stat().st_mtime) if adir.exists() else []
        new = [p for p in after if p.name not in before]
        if not new:
            jobs.finish(job_id, "failed", error="scan produced no assessment")
            return
        newest = new[-1]
        data = _validate_assessment(json.loads(newest.read_text()))
        sync = store.save_assessment(data)
        jobs.apply_scanner_details(job_id, data.get("scanner_details") or {})
        jobs.finish(job_id, "partial" if returncode == 3 else "completed",
                    assessment_id=data["id"], summary=data["summary"],
                    scanner_status=data["scanner_status"],
                    project_name=data.get("project_name") or data.get("target", ""),
                    partial=returncode == 3,
                    incomplete_scanners=data.get("incomplete_scanners", []),
                    # Phase 8 Milestone 1: the projection-sync outcome is
                    # part of the job — a failed sync is visible here
                    # (and via history-consistency), never a silent
                    # success. The assessment itself is stored regardless.
                    projection_sync=sync)
    except Exception as exc:
        logger.exception("scan job %s failed", job_id)
        jobs.finish(job_id, "failed", error=f"scan job failed: {exc}")


@app.post("/api/scans", status_code=202)
def run_scan(req: ScanRequest):
    """Start a scan as a background job and return its id immediately.

    Phase 8 Milestone 3: this endpoint used to block until the CLI
    finished and return the assessment. It now returns 202
    ``{"job_id", "status", "stage", "path"}``; poll
    ``GET /api/scan-jobs/{job_id}`` for the stage, per-scanner state,
    and (when terminal) the assessment id. A second scan while one is
    running is 409 ``scan_already_running`` naming the running job —
    the single-scan semaphore is preserved, only the status code
    changed (429 → 409: this is a conflict with the running scan, not
    rate limiting). A bad path is still 400, before any job exists."""
    target = _check_target(req.path)
    try:
        job = scan_jobs.start_scan(str(target), _run_scan_job)
    except scan_jobs.ScanBusy as exc:
        detail = "a scan is already running"
        if exc.running_job_id:
            detail += f" (job {exc.running_job_id})"
        return JSONResponse(content={"error": "scan_already_running",
                                     "detail": detail,
                                     "job_id": exc.running_job_id},
                            status_code=409)
    return {"job_id": job["id"], "status": job["status"],
            "stage": job["stage"], "path": job["path"]}


@app.get("/api/scan-jobs")
def scan_jobs_list():
    """All known scan jobs, newest first (capped at 50, in-memory —
    jobs do not survive a server restart; see scan_jobs.py)."""
    return scan_jobs.JOBS.list()


@app.get("/api/scan-jobs/{job_id}")
def scan_job(job_id: str):
    if not _JOBID_RE.match(job_id or ""):
        raise HTTPException(400, "invalid scan job id")
    job = scan_jobs.JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "scan job not found")
    return job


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
    sync = store.save_assessment(data)
    # Phase 8 Milestone 1: the projection-sync outcome is part of the
    # response -- a failed sync (corrupt history.json, a crash between
    # the history write and the projection write) is visible here as
    # {"status": "failed", ...} instead of a silent 200. The
    # assessment itself is stored regardless; the projection is
    # repairable via POST /api/projects/{id}/history-consistency.
    return {"id": data["id"], "summary": data["summary"],
            "projection_sync": sync}

