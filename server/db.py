"""SQLite storage for the prototype server (sqlite3 stdlib, no ORM).

Tables mirror the CLI JSON contract so Postgres can replace this later:
  assessments(id, project_name, target, created_at, data_json)
  findings(assessment_id, finding_id, severity, confidence, source_scanner,
           rule_id, title, category, asset, status, data_json)

Phase 4 (audit §5.4/§14g): safe, non-destructive migrations tracked in
`schema_version`, plus `projects` and `finding_history` (a projection of
the authoritative CLI `.vulnora/history.json`, never a source of truth
for disposition -- see §7.3/§14d). No migration ever drops, deletes
user data, or removes a column.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "data" / "vulnora.db"

logger = logging.getLogger(__name__)

# Migration versions, in order (audit §14g). Each step is idempotent and
# guarded; a failed step rolls back that step only and surfaces the error.
_MIGRATION_VERSIONS = (1, 2, 3, 4, 5, 6, 7, 8)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _history():
    """Lazy import of the CLI history module (Stream 1, fixed interface)."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
    from vulnora_cli import history as history_mod
    return history_mod


def _project_id_for(path_str: str) -> str:
    return _history().project_id_for(Path(path_str))


# --- migration helpers -----------------------------------------------------

def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,)).fetchone() is not None


def _applied_versions(conn: sqlite3.Connection) -> set[int]:
    if not _has_table(conn, "schema_version"):
        return set()
    return {r[0] for r in conn.execute("SELECT version FROM schema_version").fetchall()}


def _run_step(conn: sqlite3.Connection, version: int, fn) -> None:
    """Run one migration step in its own transaction, guarded by the
    schema_version record. A failed step rolls back and surfaces."""
    if version in _applied_versions(conn):
        return
    try:
        with conn:
            fn(conn)
            conn.execute("INSERT INTO schema_version VALUES (?, ?)",
                         (version, _now()))
    except Exception:
        logger.exception("Phase 4 migration step %d failed", version)
        raise


def _create_base_tables(conn: sqlite3.Connection) -> None:
    """Pre-Phase-4 baseline tables (unchanged shape). Created before the
    migration steps, which assume they exist."""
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


def _step1_create_schema_version(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS schema_version("
                 "version INTEGER PRIMARY KEY, applied_at TEXT)")


def _step2_create_projects(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS projects("
                 "id TEXT PRIMARY KEY, assessment_type TEXT DEFAULT 'repository', "
                 "path TEXT UNIQUE, name TEXT, first_seen TEXT, created_at TEXT)")


def _step3_create_finding_history(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS finding_history("
                 "project_id TEXT, finding_id TEXT, first_seen TEXT, last_seen TEXT, "
                 "lifecycle TEXT, disposition TEXT, disposition_updated_at TEXT, "
                 "disposition_unrecoverable INTEGER DEFAULT 0, last_assessment_id TEXT, "
                 "resolved_at TEXT, reappeared_count INTEGER, updated_at TEXT, "
                 "history_checksum TEXT, data_json TEXT, "
                 "PRIMARY KEY (project_id, finding_id))")


def _step4_assessment_columns(conn: sqlite3.Connection) -> None:
    cols = _table_columns(conn, "assessments")
    for col in ("project_id", "assessment_type", "scan_mode",
                "previous_assessment_id"):
        if col not in cols:
            conn.execute(f"ALTER TABLE assessments ADD COLUMN {col} TEXT")


def _step5_findings_lifecycle(conn: sqlite3.Connection) -> None:
    if "lifecycle" not in _table_columns(conn, "findings"):
        conn.execute("ALTER TABLE findings ADD COLUMN lifecycle TEXT")


# Dispositions a snapshot may carry that count as usable when rebuilding
# history from snapshots. Mirrors the CLI's _USABLE_DISPOSITIONS.
_USABLE_DISPOSITIONS = frozenset(
    {"open", "acknowledged", "false-positive", "resolved", "unknown"})


def _validated_disposition(entry: dict, *, allow_human: bool) -> tuple[str, bool]:
    """Validate an embedded disposition/status value from an imported
    assessment snapshot. Returns (disposition, unrecoverable_flag).
    Values outside the usable set are never trusted — they land "open".
    With allow_human=False (an authoritative history exists) even valid
    human values are NOT copied: disposition lives only in history.json
    / PATCH (D4) — a new record has no human disposition history, so it
    starts "open". "unknown" is always preserved: it is recovery state,
    not a human value, and resetting it to "open" would silently erase
    an unrecoverable disposition."""
    for key in ("disposition", "status"):
        value = entry.get(key)
        if isinstance(value, str) and value in _USABLE_DISPOSITIONS:
            if value == "unknown":
                return "unknown", True
            return (value, False) if allow_human else ("open", False)
    return "open", False


def _reconstructed_sources(entry: dict, scanners_ran: list[str] | None = None) -> list[str]:
    """Conservative sources reconstruction, shared with the CLI
    (history.reconstruct_sources): explicit sources win; otherwise
    [source_scanner] expanded for corroborated records. Never narrows."""
    return _history().reconstruct_sources(entry, scanners_ran)


def _step6_backfill_projects(conn: sqlite3.Connection) -> None:
    """Backfill `projects` from existing assessments (§5.4/§14g step 6):
    project_id = §6 hash of the `project` path in data_json, deduped by
    path; first_seen/created_at from the earliest assessment. Also fills
    the new assessments.project_id / assessment_type columns (derived
    data, never user input)."""
    for row in conn.execute(
            "SELECT id, project_name, created_at, data_json FROM assessments").fetchall():
        try:
            data = json.loads(row["data_json"])
        except Exception:
            continue
        project_path = data.get("project")
        if not project_path:
            continue
        try:
            # Always recompute from the resolved path: a stale embedded
            # project_id must never win (it would 500 on the
            # projects.id UNIQUE constraint or poison the table, and
            # could wedge this migration). Log when it disagrees.
            embedded = data.get("project_id")
            pid = _project_id_for(str(project_path))
            if embedded and embedded != pid:
                logger.warning(
                    "migration step 6: assessment %s carries stale embedded "
                    "project_id %s; recomputed %s from path %s",
                    row["id"], embedded, pid, project_path)
        except Exception:
            continue
        assessment_type = data.get("assessment_type") or "repository"
        conn.execute(
            "INSERT INTO projects(id, assessment_type, path, name, first_seen, created_at)"
            " VALUES (?,?,?,?,?,?)"
            " ON CONFLICT(path) DO UPDATE SET"
            " first_seen=min(first_seen, excluded.first_seen),"
            " created_at=min(created_at, excluded.created_at)",
            (pid, assessment_type, str(project_path), row["project_name"],
             row["created_at"], row["created_at"]))
        conn.execute(
            "UPDATE assessments SET project_id=?, assessment_type=? WHERE id=?",
            (pid, assessment_type, row["id"]))


def _history_record_from_finding_row(finding: dict, created_at: str,
                                     assessment_id: str,
                                     scanners_ran: list[str] | None = None) -> dict:
    """One finding_history record built from the newest findings row for
    an id (migration step 7 / projection-only import). Mirrors the CLI
    history record shape (§5.2). Sources are reconstructed
    conservatively (never a guessed subset); the disposition is
    validated (an unusable embedded value lands "open"). This path
    runs only where no authoritative history exists, so the latest
    snapshot's (validated) status is the best available value."""
    sources = _reconstructed_sources(finding, scanners_ran)
    disposition, unrecoverable = _validated_disposition(finding, allow_human=True)
    return {
        "first_seen": created_at,
        "last_seen": created_at,
        "lifecycle": finding.get("lifecycle") or "existing",
        "disposition": disposition,
        "disposition_unrecoverable": unrecoverable,
        "disposition_updated_at": finding.get("disposition_updated_at"),
        "last_assessment_id": assessment_id,
        "resolved_at": finding.get("resolved_at"),
        "reappeared_count": 0,
        "coverage_gap": False,
        "possible_previous_id": finding.get("possible_previous_id"),
        "scanner": finding.get("source_scanner") or "",
        "sources": sorted(sources),
        "rule_id": finding.get("rule_id") or "",
        "asset": finding.get("asset") or "",
        "severity": finding.get("severity") or "medium",
        "title": finding.get("title") or "",
    }


def _step7_backfill_finding_history(conn: sqlite3.Connection) -> None:
    """Backfill `finding_history` from existing `findings` rows grouped
    by (project_id, finding_id) (§5.4/§14g step 7): first_seen = min
    created_at, last_seen = max created_at -- historical approximations
    for pre-Phase-4 data (scan time, not true first observation);
    disposition from the latest row's status; lifecycle "existing"."""
    grouped: dict[tuple[str, str], list[tuple[str, str, str, dict]]] = {}
    for row in conn.execute(
            "SELECT f.assessment_id, f.finding_id, f.data_json, a.created_at,"
            " a.project_id FROM findings f"
            " JOIN assessments a ON a.id = f.assessment_id").fetchall():
        if not row["project_id"]:
            continue
        try:
            finding = json.loads(row["data_json"])
        except Exception:
            continue
        key = (row["project_id"], row["finding_id"])
        grouped.setdefault(key, []).append(
            (row["created_at"], row["assessment_id"], row["finding_id"], finding))
    for (pid, fid), occurrences in grouped.items():
        occurrences.sort(key=lambda t: (t[0], t[1]))
        first_created = occurrences[0][0]
        last_created, last_aid, _, last_finding = occurrences[-1]
        record = _history_record_from_finding_row(last_finding, last_created, last_aid)
        record["first_seen"] = first_created
        record["last_seen"] = last_created
        record["lifecycle"] = "existing"
        conn.execute(
            "INSERT OR IGNORE INTO finding_history"
            "(project_id, finding_id, first_seen, last_seen, lifecycle, disposition,"
            " disposition_updated_at, disposition_unrecoverable, last_assessment_id,"
            " resolved_at, reappeared_count, updated_at, history_checksum, data_json)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, fid, record["first_seen"], record["last_seen"], record["lifecycle"],
             record["disposition"], record["disposition_updated_at"],
             1 if record["disposition_unrecoverable"] else 0,
             record["last_assessment_id"], record["resolved_at"],
             record["reappeared_count"], last_created, None, json.dumps(record)))


def _step8_history_projection_columns(conn: sqlite3.Connection) -> None:
    """Guarded no-op for the fresh-table case: step 3 already creates
    finding_history WITH history_checksum and disposition_unrecoverable.
    Kept as its own step so a table created by an older partial
    migration still gains the columns (§14g step 8)."""
    cols = _table_columns(conn, "finding_history")
    if "history_checksum" not in cols:
        conn.execute("ALTER TABLE finding_history ADD COLUMN history_checksum TEXT")
    if "disposition_unrecoverable" not in cols:
        conn.execute("ALTER TABLE finding_history ADD COLUMN "
                     "disposition_unrecoverable INTEGER DEFAULT 0")


def _migrate(conn: sqlite3.Connection) -> None:
    """Run migration steps 1-8 in version order, each in its own
    transaction, before any other statement reads the DB."""
    _run_step(conn, 1, _step1_create_schema_version)
    _run_step(conn, 2, _step2_create_projects)
    _run_step(conn, 3, _step3_create_finding_history)
    _run_step(conn, 4, _step4_assessment_columns)
    _run_step(conn, 5, _step5_findings_lifecycle)
    _run_step(conn, 6, _step6_backfill_projects)
    _run_step(conn, 7, _step7_backfill_finding_history)
    _run_step(conn, 8, _step8_history_projection_columns)


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    _create_base_tables(conn)
    conn.commit()
    _migrate(conn)
    return conn


# --- finding_history projection --------------------------------------------

def write_history_projection(conn: sqlite3.Connection, project_id: str,
                             history: dict, checksum: str) -> None:
    """Upsert one finding_history row per finding in the AUTHORITATIVE
    history state (§14d/§14g). Records the history checksum alongside
    the rows so a crash between the authoritative write and this
    projection update is detectable by the consistency check. Does NOT
    commit -- the caller owns the transaction. This is the single
    fault-injection point for the crash-between-writes test: PATCH and
    import both go through it."""
    updated_at = history.get("updated_at") or _now()
    for fid, rec in (history.get("findings") or {}).items():
        conn.execute(
            "INSERT INTO finding_history"
            "(project_id, finding_id, first_seen, last_seen, lifecycle, disposition,"
            " disposition_updated_at, disposition_unrecoverable, last_assessment_id,"
            " resolved_at, reappeared_count, updated_at, history_checksum, data_json)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(project_id, finding_id) DO UPDATE SET"
            " first_seen=excluded.first_seen, last_seen=excluded.last_seen,"
            " lifecycle=excluded.lifecycle, disposition=excluded.disposition,"
            " disposition_updated_at=excluded.disposition_updated_at,"
            " disposition_unrecoverable=excluded.disposition_unrecoverable,"
            " last_assessment_id=excluded.last_assessment_id,"
            " resolved_at=excluded.resolved_at,"
            " reappeared_count=excluded.reappeared_count,"
            " updated_at=excluded.updated_at,"
            " history_checksum=excluded.history_checksum,"
            " data_json=excluded.data_json",
            (project_id, fid, rec.get("first_seen"), rec.get("last_seen"),
             rec.get("lifecycle"), rec.get("disposition"),
             rec.get("disposition_updated_at"),
             1 if rec.get("disposition_unrecoverable") else 0,
             rec.get("last_assessment_id"), rec.get("resolved_at"),
             int(rec.get("reappeared_count") or 0), updated_at, checksum,
             json.dumps(rec)))


def _merge_assessment_into_history(history: dict, data: dict) -> bool:
    """Merge one imported assessment's findings + `resolved` array into
    the in-memory AUTHORITATIVE history (caller holds the history lock).
    Per finding: if absent, add it from the assessment record; if
    present, update last_seen/lifecycle ONLY when the incoming
    last_seen is strictly newer -- and NEVER touch disposition from the
    assessment (disposition lives only in history.json / PATCH, §14d).
    Returns True when the history changed."""
    records = history.setdefault("findings", {})
    created_at = data.get("created_at") or _now()
    # Scanners that ran in this assessment (superset fallback for
    # corroborated records whose class is not in the reconstruction
    # table). The assessment's scanner_status keys are the runner names.
    scanners_ran = sorted((data.get("scanner_status") or {}).keys())
    changed = False
    for key, default_lifecycle in (("findings", None), ("resolved", "resolved")):
        for f in data.get(key) or []:
            if not isinstance(f, dict) or not f.get("id"):
                continue
            fid = f["id"]
            incoming_last = f.get("last_seen") or created_at
            incoming_first = f.get("first_seen") or created_at
            lifecycle = f.get("lifecycle") or default_lifecycle or "existing"
            sources = _reconstructed_sources(f, scanners_ran)
            rec = records.get(fid)
            if rec is None:
                # New to this history: the embedded disposition is NEVER
                # copied (D4 — disposition lives only in history.json /
                # PATCH). A new record starts "open"; only "unknown"
                # (recovery state) is preserved verbatim.
                disposition, unrecoverable = _validated_disposition(
                    f, allow_human=False)
                records[fid] = {
                    "first_seen": incoming_first,
                    "last_seen": incoming_last,
                    "lifecycle": lifecycle,
                    "disposition": disposition,
                    "disposition_unrecoverable": unrecoverable,
                    "disposition_updated_at": f.get("disposition_updated_at"),
                    "last_assessment_id": data["id"],
                    "resolved_at": f.get("resolved_at") if lifecycle == "resolved" else None,
                    "reappeared_count": 0,
                    "coverage_gap": False,
                    "possible_previous_id": f.get("possible_previous_id"),
                    "scanner": f.get("source_scanner") or "",
                    "sources": sorted(sources),
                    "rule_id": f.get("rule_id") or "",
                    "asset": f.get("asset") or "",
                    "severity": f.get("severity") or "medium",
                    "title": f.get("title") or "",
                }
                changed = True
                continue
            stored_last = rec.get("last_seen") or ""
            if incoming_last and incoming_last > stored_last:
                was_resolved = rec.get("lifecycle") == "resolved"
                rec["last_seen"] = incoming_last
                rec["lifecycle"] = lifecycle
                rec["last_assessment_id"] = data["id"]
                rec["scanner"] = f.get("source_scanner") or rec.get("scanner")
                # Sources only ever WIDEN (union): an incoming snapshot
                # without a sources list must never narrow a correct
                # multi-source record back to a singleton.
                rec["sources"] = sorted(
                    set(rec.get("sources") or []) | set(sources))
                rec["rule_id"] = f.get("rule_id") or rec.get("rule_id")
                rec["asset"] = f.get("asset") or rec.get("asset")
                rec["severity"] = f.get("severity") or rec.get("severity")
                rec["title"] = f.get("title") or rec.get("title")
                rec["coverage_gap"] = False
                if lifecycle == "resolved" and not rec.get("resolved_at"):
                    rec["resolved_at"] = incoming_last
                if was_resolved and lifecycle != "resolved":
                    rec["resolved_at"] = None
                    rec["reappeared_count"] = int(rec.get("reappeared_count") or 0) + 1
                changed = True
            # Older-or-equal incoming record: no change (out-of-order
            # safe, idempotent). Disposition is never touched here.
    if changed:
        history["updated_by_assessment"] = data["id"]
    return changed


def _upsert_projection_from_assessment(conn: sqlite3.Connection,
                                       data: dict, project_id: str) -> None:
    """Projection-only import path (no history.json exists -- e.g. a
    pre-Phase-4 assessment). Same per-finding rules as migration step 7:
    first_seen=min, last_seen=max across imports, disposition from the
    latest row's status. NEVER creates history.json -- the CLI owns
    history creation. Records history_checksum as NULL."""
    created_at = data.get("created_at") or _now()
    scanners_ran = sorted((data.get("scanner_status") or {}).keys())
    for key, default_lifecycle in (("findings", None), ("resolved", "resolved")):
        for f in data.get(key) or []:
            if not isinstance(f, dict) or not f.get("id"):
                continue
            fid = f["id"]
            incoming_last = f.get("last_seen") or created_at
            incoming_first = f.get("first_seen") or created_at
            lifecycle = f.get("lifecycle") or default_lifecycle or "existing"
            row = conn.execute(
                "SELECT * FROM finding_history WHERE project_id=? AND finding_id=?",
                (project_id, fid)).fetchone()
            if row is None:
                record = _history_record_from_finding_row(
                    f, incoming_last, data["id"], scanners_ran)
                record["first_seen"] = incoming_first
                record["last_seen"] = incoming_last
                record["lifecycle"] = lifecycle
                if lifecycle == "resolved" and not record.get("resolved_at"):
                    record["resolved_at"] = incoming_last
                conn.execute(
                    "INSERT INTO finding_history"
                    "(project_id, finding_id, first_seen, last_seen, lifecycle, disposition,"
                    " disposition_updated_at, disposition_unrecoverable, last_assessment_id,"
                    " resolved_at, reappeared_count, updated_at, history_checksum, data_json)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (project_id, fid, record["first_seen"], record["last_seen"],
                     record["lifecycle"], record["disposition"],
                     record["disposition_updated_at"],
                     1 if record["disposition_unrecoverable"] else 0,
                     record["last_assessment_id"], record["resolved_at"],
                     record["reappeared_count"], created_at, None, json.dumps(record)))
                continue
            stored_last = row["last_seen"] or ""
            if incoming_last and incoming_last > stored_last:
                # Strictly newer snapshot wins (disposition included:
                # with no authoritative history, the latest snapshot's
                # status is the best available value) — but the value
                # is validated first, and sources only ever widen.
                disposition, unrecoverable = _validated_disposition(
                    f, allow_human=True)
                record = json.loads(row["data_json"]) if row["data_json"] else {}
                record.update({
                    "first_seen": min(row["first_seen"] or incoming_first, incoming_first),
                    "last_seen": incoming_last,
                    "lifecycle": lifecycle,
                    "disposition": disposition,
                    "disposition_unrecoverable": unrecoverable,
                    "disposition_updated_at": f.get("disposition_updated_at"),
                    "last_assessment_id": data["id"],
                    "resolved_at": (f.get("resolved_at") or incoming_last)
                    if lifecycle == "resolved" else None,
                })
                record["sources"] = sorted(
                    set(record.get("sources") or [])
                    | set(_reconstructed_sources(f, scanners_ran)))
                conn.execute(
                    "UPDATE finding_history SET first_seen=?, last_seen=?, lifecycle=?,"
                    " disposition=?, disposition_updated_at=?,"
                    " disposition_unrecoverable=?, last_assessment_id=?, resolved_at=?,"
                    " updated_at=?, history_checksum=?, data_json=?"
                    " WHERE project_id=? AND finding_id=?",
                    (record["first_seen"], record["last_seen"], record["lifecycle"],
                     record["disposition"], record["disposition_updated_at"],
                     1 if record["disposition_unrecoverable"] else 0,
                     record["last_assessment_id"], record["resolved_at"],
                     created_at, None, json.dumps(record), project_id, fid))
            # Older-or-equal: no-op (idempotent, out-of-order safe).


def _sync_projection_for_import(conn: sqlite3.Connection, data: dict,
                                project_id: str | None) -> None:
    """D4 mirror-on-import (§14g): upsert the finding_history projection
    from the AUTHORITATIVE history state, never by copying an embedded
    assessment `status` directly. Corrupt history.json -> log and skip
    the projection upsert for this import, leaving existing projection
    rows untouched. A failure here must not fail the import itself --
    the projection is repairable via the consistency endpoint."""
    if not project_id:
        return
    project_path = data.get("project")
    if not project_path:
        _upsert_projection_from_assessment(conn, data, project_id)
        conn.commit()
        return
    history_mod = _history()
    root = Path(str(project_path)).resolve()
    hist_file = history_mod.history_path(root)
    if hist_file.is_file():
        try:
            with history_mod.acquire_history_lock(root):
                history, status = history_mod.load_history(root)
                if status == "corrupt":
                    logger.warning(
                        "import %s: history.json corrupt, skipping finding_history"
                        " projection upsert (existing rows untouched)",
                        data.get("id"))
                    return
                if status == "ok":
                    changed = _merge_assessment_into_history(history, data)
                    if changed:
                        history_mod.save_history(root, history)
                    checksum = history.get("checksum") or history_mod.compute_checksum(
                        history.get("findings") or {})
                    write_history_projection(conn, project_id, history, checksum)
                    conn.commit()
                    return
                # "missing" (raced deletion between the is_file check
                # and the load): fall through to the projection-only path.
        except Exception:
            logger.exception("import %s: history merge failed; projection not updated",
                             data.get("id"))
            return
    try:
        _upsert_projection_from_assessment(conn, data, project_id)
        conn.commit()
    except Exception:
        logger.exception("import %s: projection-only upsert failed",
                         data.get("id"))


def redact_assessment_payload(data: dict) -> dict:
    """Re-redact ONLY the payloads that can carry a secret (findings,
    resolved, scanner_details, history_recovery). Structural fields
    (project/target paths, project_id, ids, summary, discovery) must
    survive verbatim: whole-dict redaction destroys long filesystem
    paths -- the generic high-entropy rule treats a long '/'-separated
    path as a token whenever it contains a digit -- and the 64-hex
    project_id, which PATCH and project identity depend on (the same
    reason history.save_history does not redact its header)."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
    from vulnora_cli.privacy import redact_finding_dict
    out = dict(data)
    for key in ("findings", "resolved", "scanner_details", "history_recovery"):
        if key in data and data[key] is not None:
            out[key] = redact_finding_dict(data[key])
    return out


def _preserve_patched_status(conn: sqlite3.Connection, assessment_id: str,
                             f: dict) -> dict:
    """Re-import must not clobber a PATCH-written findings row: if the
    stored row's status differs from the incoming snapshot, the stored
    (PATCH-maintained) status wins in the written row. The incoming
    snapshot is, by construction, older than the PATCH. Returns the
    (possibly status-preserved) finding dict; never mutates its input."""
    row = conn.execute(
        "SELECT data_json FROM findings WHERE assessment_id=? AND finding_id=?",
        (assessment_id, f["id"])).fetchone()
    if row is None:
        return f
    try:
        stored = json.loads(row["data_json"])
    except Exception:
        return f
    if stored.get("status") and stored.get("status") != f.get("status"):
        f = dict(f)
        f["status"] = stored["status"]
        f["disposition"] = stored.get("disposition", stored["status"])
    return f


def save_assessment(data: dict) -> None:
    # Defence-in-depth: re-redact the finding payloads before storage,
    # so an imported JSON that bypassed the CLI cannot persist a raw
    # secret in SQLite. Structural fields are preserved verbatim (see
    # redact_assessment_payload).
    data = redact_assessment_payload(data)
    project_path = data.get("project")
    try:
        # Always recompute from the resolved path — never trust the
        # embedded value (a stale embedded project_id would 500 on the
        # projects.id UNIQUE constraint or poison the table). Overwrite
        # data["project_id"] so the stored data_json is self-consistent
        # with its `project` field.
        project_id = _project_id_for(str(Path(project_path).resolve())) \
            if project_path else None
    except Exception:
        project_id = None
    if project_id:
        data["project_id"] = project_id
    assessment_type = data.get("assessment_type") or "repository"
    conn = connect()
    try:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO assessments VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (data["id"], data["project_name"], data["target"], data["created_at"],
                 data["summary"]["total"], json.dumps(data["summary"]["by_severity"]),
                 json.dumps(data["scanner_status"]), json.dumps(data),
                 project_id, assessment_type, data.get("scan_mode"),
                 data.get("previous_assessment_id")))
            for f in data["findings"]:
                f = _preserve_patched_status(conn, data["id"], f)
                conn.execute(
                    "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (data["id"], f["id"], f["severity"], f["confidence"], f["source_scanner"],
                     f["rule_id"], f["title"], f["category"], f["asset"], f["status"],
                     json.dumps(f), f.get("lifecycle") or "existing"))
            for f in data.get("resolved") or []:
                f = _preserve_patched_status(conn, data["id"], f)
                conn.execute(
                    "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (data["id"], f["id"], f["severity"], f["confidence"], f["source_scanner"],
                     f["rule_id"], f["title"], f["category"], f["asset"], f["status"],
                     json.dumps(f), "resolved"))
            if project_id and project_path:
                conn.execute(
                    "INSERT INTO projects(id, assessment_type, path, name, first_seen, created_at)"
                    " VALUES (?,?,?,?,?,?)"
                    " ON CONFLICT(path) DO UPDATE SET"
                    " first_seen=min(first_seen, excluded.first_seen),"
                    " created_at=min(created_at, excluded.created_at)",
                    (project_id, assessment_type, str(project_path),
                     data["project_name"], data["created_at"], data["created_at"]))
        # D4 mirror-on-import (own transaction; see _sync_projection_for_import).
        _sync_projection_for_import(conn, data, project_id)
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
    """The stored assessment with LIVE dispositions overlaid from the
    finding_history projection (Correction C): the raw snapshot's
    embedded statuses are scan-time values and go stale after a PATCH.
    Without the overlay this endpoint is the one read path where a
    stale embedded disposition reaches a response unmediated."""
    conn = connect()
    try:
        row = conn.execute(
            "SELECT data_json, project_id FROM assessments WHERE id=?",
            (aid,)).fetchone()
        if not row:
            return None
        data = json.loads(row["data_json"])
        pid = row["project_id"]
        if pid:
            for key in ("findings", "resolved"):
                items = data.get(key)
                if isinstance(items, list):
                    raw = [{**f, "_project_id": pid}
                           for f in items if isinstance(f, dict)]
                    data[key] = _overlay_dispositions(conn, raw)
        return data
    finally:
        conn.close()


def get_assessment_project_id(aid: str) -> str | None:
    """The stored project_id column for an assessment (backfilled by
    migration step 6 for pre-Phase-4 rows)."""
    conn = connect()
    try:
        row = conn.execute("SELECT project_id FROM assessments WHERE id=?",
                           (aid,)).fetchone()
        return row["project_id"] if row else None
    finally:
        conn.close()


def get_project(project_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_finding_history(project_id: str, finding_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute(
            "SELECT * FROM finding_history WHERE project_id=? AND finding_id=?",
            (project_id, finding_id)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_finding_history(project_id: str) -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM finding_history WHERE project_id=? ORDER BY finding_id",
            (project_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _history_checksum_for_project(conn: sqlite3.Connection,
                                  project_id: str):
    """Current history.json checksum for a project: the hex string, None
    when history.json does not exist, False when it exists but cannot
    be read/parsed. Read-only (no lock, no recovery trigger) — a
    concurrent atomic replace can only yield the old or the new
    checksum, both valid values."""
    row = conn.execute("SELECT path FROM projects WHERE id=?",
                       (project_id,)).fetchone()
    if not row or not row["path"]:
        return None
    hp = Path(str(row["path"])) / ".vulnora" / "history.json"
    if not hp.is_file():
        return None
    try:
        return json.loads(hp.read_text()).get("checksum")
    except Exception:
        return False


def _overlay_dispositions(conn: sqlite3.Connection,
                          findings: list[dict]) -> list[dict]:
    """Correction C: resolve each finding's live status/disposition from
    the project-level finding_history record when one exists; the
    embedded per-assessment value is only a scan-time snapshot. Adds a
    `disposition` key mirroring the resolved status (plus
    `disposition_unrecoverable` when true) and a `projection_stale`
    flag: True when the projection's recorded history_checksum no
    longer matches history.json — i.e. a crash between the
    authoritative write and the projection update left readers seeing
    the pre-PATCH disposition (§4-D4). The checksum is compared once
    per project per call, not per finding; history.json itself is
    never used as the disposition source here."""
    pairs = {(f.get("_project_id"), f["id"]) for f in findings if f.get("_project_id")}
    overlay: dict[tuple[str, str], sqlite3.Row] = {}
    if pairs:
        pids = sorted({p for p, _ in pairs})
        q = ("SELECT project_id, finding_id, disposition, disposition_unrecoverable,"
             " history_checksum FROM finding_history WHERE project_id IN (%s)" %
             ",".join("?" * len(pids)))
        for r in conn.execute(q, pids).fetchall():
            overlay[(r["project_id"], r["finding_id"])] = r
    stale_by_pid: dict[str, bool] = {}
    for pid in sorted({p for p, _ in pairs}):
        current = _history_checksum_for_project(conn, pid)
        recorded = [r[0] for r in conn.execute(
            "SELECT DISTINCT history_checksum FROM finding_history"
            " WHERE project_id=?", (pid,)).fetchall()]
        if current is None:
            # No history.json: stale only if the projection claims a
            # checksum (the authoritative file vanished after an
            # update). All-NULL checksums are the projection-only
            # state — nothing to be stale against.
            stale_by_pid[pid] = any(c is not None for c in recorded)
        elif current is False:
            stale_by_pid[pid] = True
        else:
            stale_by_pid[pid] = any(c != current for c in recorded)
    out = []
    for f in findings:
        f = dict(f)
        pid = f.pop("_project_id", None)
        rec = overlay.get((pid, f["id"])) if pid else None
        if rec is not None and rec["disposition"]:
            f["status"] = rec["disposition"]
        f["disposition"] = f.get("status") or "open"
        if rec is not None and rec["disposition_unrecoverable"]:
            f["disposition_unrecoverable"] = True
        f["projection_stale"] = bool(pid and stale_by_pid.get(pid, False))
        out.append(f)
    return out


def list_findings(assessment_id: str | None = None, severity: str | None = None) -> list[dict]:
    conn = connect()
    try:
        # §14g: order by created_at (chronological), assessment_id as a
        # deterministic tiebreak -- NOT by random-hex assessment_id.
        q = ("SELECT f.data_json, f.assessment_id, a.project_id AS _project_id"
             " FROM findings f JOIN assessments a ON a.id = f.assessment_id")
        cond, params = [], []
        if assessment_id:
            cond.append("f.assessment_id=?"); params.append(assessment_id)
        if severity:
            cond.append("f.severity=?"); params.append(severity)
        if cond:
            q += " WHERE " + " AND ".join(cond)
        q += " ORDER BY a.created_at ASC, f.assessment_id ASC, f.finding_id ASC"
        raw = [{"assessment_id": r["assessment_id"], "_project_id": r["_project_id"],
                **json.loads(r["data_json"])}
               for r in conn.execute(q, params).fetchall()]
        return _overlay_dispositions(conn, raw)
    finally:
        conn.close()


def get_finding(assessment_id: str, finding_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute(
            "SELECT f.data_json, a.project_id AS _project_id FROM findings f"
            " JOIN assessments a ON a.id = f.assessment_id"
            " WHERE f.assessment_id=? AND f.finding_id=?",
            (assessment_id, finding_id)).fetchone()
        if not row:
            return None
        raw = [{"_project_id": row["_project_id"], **json.loads(row["data_json"])}]
        return _overlay_dispositions(conn, raw)[0]
    finally:
        conn.close()


def update_finding_status(conn: sqlite3.Connection, assessment_id: str,
                          finding_id: str, status: str) -> None:
    """PATCH step 3: update the stored finding row's `status` in the
    named assessment (column + embedded data_json). Does NOT commit --
    the caller owns the transaction."""
    row = conn.execute(
        "SELECT data_json FROM findings WHERE assessment_id=? AND finding_id=?",
        (assessment_id, finding_id)).fetchone()
    if row is None:
        raise ValueError(f"finding {finding_id} not found in assessment {assessment_id}")
    finding = json.loads(row["data_json"])
    finding["status"] = status
    finding["disposition"] = status
    conn.execute(
        "UPDATE findings SET status=?, data_json=? WHERE assessment_id=? AND finding_id=?",
        (status, json.dumps(finding), assessment_id, finding_id))


def check_history_consistency(conn: sqlite3.Connection, project_id: str,
                              history: dict) -> dict:
    """Compare history.json against the SQLite finding_history projection
    (§7.3/§14d): per finding `disposition`, `last_assessment_id`,
    `updated_at`, plus the projection's recorded `history_checksum`
    against the current checksum of history.json. Returns
    {consistent, mismatches: [{finding_id, field, history_value,
    sqlite_value}]}. A checksum mismatch is reported with finding_id
    None (the projection as a whole)."""
    history_mod = _history()
    current_checksum = history_mod.compute_checksum(history.get("findings") or {})
    mismatches: list[dict] = []
    rows = conn.execute(
        "SELECT * FROM finding_history WHERE project_id=?", (project_id,)).fetchall()
    by_id = {r["finding_id"]: r for r in rows}
    hist_findings = history.get("findings") or {}
    hist_updated_at = history.get("updated_at")
    for fid, rec in hist_findings.items():
        row = by_id.get(fid)
        if row is None:
            mismatches.append({"finding_id": fid, "field": "missing_in_sqlite",
                               "history_value": rec.get("disposition"),
                               "sqlite_value": None})
            continue
        if (rec.get("disposition") or "open") != (row["disposition"] or "open"):
            mismatches.append({"finding_id": fid, "field": "disposition",
                               "history_value": rec.get("disposition"),
                               "sqlite_value": row["disposition"]})
        if (rec.get("last_assessment_id") or None) != (row["last_assessment_id"] or None):
            mismatches.append({"finding_id": fid, "field": "last_assessment_id",
                               "history_value": rec.get("last_assessment_id"),
                               "sqlite_value": row["last_assessment_id"]})
        if hist_updated_at != row["updated_at"]:
            mismatches.append({"finding_id": fid, "field": "updated_at",
                               "history_value": hist_updated_at,
                               "sqlite_value": row["updated_at"]})
    for fid, row in by_id.items():
        if fid not in hist_findings:
            mismatches.append({"finding_id": fid, "field": "missing_in_history",
                               "history_value": None,
                               "sqlite_value": row["disposition"]})
    if hist_findings:
        bad = sorted({r["history_checksum"] for r in rows
                      if r["history_checksum"] != current_checksum})
        if not rows or bad:
            mismatches.append({"finding_id": None, "field": "history_checksum",
                               "history_value": current_checksum,
                               "sqlite_value": bad[0] if len(bad) == 1 else (bad or None)})
    return {"consistent": not mismatches, "mismatches": mismatches}


def repair_history_projection(conn: sqlite3.Connection, project_id: str,
                              history: dict) -> None:
    """Repair by re-deriving the SQLite finding_history rows from
    history.json (history.json always wins; never the reverse). Removes
    projection rows for the project that have no history record, then
    upserts every history finding with the current checksum. Does NOT
    commit -- the caller owns the transaction."""
    history_mod = _history()
    checksum = history.get("checksum") or history_mod.compute_checksum(
        history.get("findings") or {})
    keep = set((history.get("findings") or {}).keys())
    if keep:
        conn.execute(
            "DELETE FROM finding_history WHERE project_id=? AND finding_id NOT IN (%s)"
            % ",".join("?" * len(keep)), (project_id, *sorted(keep)))
    else:
        conn.execute("DELETE FROM finding_history WHERE project_id=?", (project_id,))
    write_history_projection(conn, project_id, history, checksum)
