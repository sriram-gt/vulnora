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

import hashlib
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
_MIGRATION_VERSIONS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)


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
        # Phase 5 Stage 7 (§6 item 6): projection whitelist extension.
        # canonical_id is the new join key (self-canonical when the
        # finding carries none); contributing_rule_ids /
        # severities_by_source / severity_disagreement are copied so
        # the projection can answer merge questions without reading
        # data_json. Evidence / CVSS-by-source stay in findings
        # .data_json only.
        "canonical_id": _canonical_id_for_finding(finding),
        "contributing_rule_ids": sorted(set(
            finding.get("contributing_rule_ids") or []
            ) | ({finding["rule_id"]} if finding.get("rule_id") else set())),
        "severities_by_source": dict(finding.get("severities_by_source") or {}),
        "severity_disagreement": bool(finding.get("severity_disagreement")),
        "member_ids": sorted({m["id"] for m in finding.get("merged_from") or []
                              if isinstance(m, dict) and m.get("id")}),
        # Phase 6 Stage 7: remediation state defaults (a projection-only
        # record has no human state to preserve; the authoritative
        # history, when it exists, overwrites these via
        # write_history_projection). The finding dict itself never
        # carries remediation state — the Finding model has no such
        # field, by design: it lives in history.json / finding_history.
        "remediation_state": "not_started",
        "remediation_state_updated_at": None,
        "remediation_state_history": [],
    }


def _remediation_columns(record: dict) -> tuple[str, str | None, str]:
    """(remediation_state, remediation_state_updated_at,
    remediation_state_history_json) for a history/projection record,
    defaulted the Phase 6 way. An invalid stored state fails closed
    to not_started; a non-list history fails closed to '[]'."""
    history_mod = _history()
    state = record.get("remediation_state")
    if state not in history_mod.REMEDIATION_STATES:
        state = history_mod.REMEDIATION_STATE_DEFAULT
    updated_at = record.get("remediation_state_updated_at")
    hist = record.get("remediation_state_history")
    hist_json = json.dumps(hist) if isinstance(hist, list) else "[]"
    return state, updated_at, hist_json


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


# --- Phase 5 Stage 7: alias map (server mirror of history.json id_aliases) --

def _has_alias_table(conn: sqlite3.Connection) -> bool:
    return _has_table(conn, "finding_id_aliases")


def _alias_map_for_project(conn: sqlite3.Connection,
                           project_id: str | None = None) -> dict[str, str]:
    """Raw old_id -> canonical_id map from finding_id_aliases, scoped
    to one project. A project_id is required: finding-id
    fingerprints are sha256(rule|asset|line) over a RELATIVE asset,
    so two projects with the same file layout share member ids, and
    the table's PRIMARY KEY is (old_id, project_id) (Fix 0, Stage 8
    — the original §6 item 4 single-column PK silently dropped the
    second project's alias and leaked resolutions across projects).
    With no project_id there is no safe map to return, so {}."""
    if not _has_alias_table(conn) or not project_id:
        return {}
    rows = conn.execute(
        "SELECT old_id, canonical_id FROM finding_id_aliases"
        " WHERE project_id=?", (project_id,)).fetchall()
    return {r["old_id"]: r["canonical_id"] for r in rows
            if r["old_id"] and r["canonical_id"]}


def resolve_alias(conn: sqlite3.Connection, project_id: str | None,
                  finding_id: str) -> str:
    """Resolve an old member id through the server alias table to its
    canonical id (PD-6/§4.1a, server side). Follows chains (old
    canonical -> new canonical after a re-key) with a cycle guard;
    ids with no alias resolve to themselves. STRICTLY project-scoped
    (Fix 0, Stage 8): there is no global fallback — the same member
    id in another project must never resolve to this project's
    canonical id. When project_id is unknown the id is returned
    unchanged; every real call site passes a known project."""
    if not finding_id or not project_id:
        return finding_id
    scoped = _alias_map_for_project(conn, project_id)
    current = finding_id
    seen: set[str] = set()
    while current in scoped and current not in seen:
        seen.add(current)
        nxt = scoped.get(current)
        if not isinstance(nxt, str) or not nxt:
            break
        current = nxt
    return current


def _upsert_alias(conn: sqlite3.Connection, old_id: str, canonical_id: str,
                  project_id: str, *, force: bool = False) -> bool:
    """Write one alias row. Returns False when nothing was written.
    Non-force population (step 9 / import of a merged_from map) uses
    INSERT OR IGNORE: it must never silently re-point an alias that
    already belongs to a different canonical id — a re-point is a
    re-key and goes through _repoint_alias, which marks the old
    canonical superseded. Force upserts only ever re-point an alias
    that already belongs to the same project (or has no row yet).
    Rows are keyed by (old_id, project_id) (Fix 0, Stage 8): the
    same member id in another project is a different row, never a
    conflict."""
    if not old_id or not canonical_id or old_id == canonical_id or not project_id:
        return False
    if not _has_alias_table(conn):
        return False
    existing = conn.execute(
        "SELECT canonical_id FROM finding_id_aliases"
        " WHERE old_id=? AND project_id=?",
        (old_id, project_id)).fetchone()
    if existing is not None:
        if existing["canonical_id"] == canonical_id:
            return False
        if not force:
            return False
    conn.execute(
        "INSERT INTO finding_id_aliases(old_id, canonical_id, project_id, migrated_at)"
        " VALUES (?,?,?,?)"
        " ON CONFLICT(old_id, project_id) DO UPDATE SET"
        " canonical_id=excluded.canonical_id,"
        " migrated_at=excluded.migrated_at",
        (old_id, canonical_id, project_id, _now()))
    return True


def _repoint_alias(conn: sqlite3.Connection, old_id: str, canonical_id: str,
                   project_id: str) -> None:
    """Re-key re-point (PD-6 step 7 / §6 item 8): the alias for old_id
    now targets canonical_id. Force-upsert (same project only)."""
    _upsert_alias(conn, old_id, canonical_id, project_id, force=True)


def _sync_aliases(conn: sqlite3.Connection, project_id: str,
                  aliases: dict) -> None:
    """Mirror an alias map (history.json id_aliases, or the map derived
    from an imported assessment) into finding_id_aliases. Re-points
    are allowed here because the source map is authoritative for this
    project — a re-keyed CLI migration has already marked the old
    canonical superseded in history.json before this runs."""
    if not project_id or not _has_alias_table(conn):
        return
    for old_id, canonical_id in (aliases or {}).items():
        if isinstance(old_id, str) and isinstance(canonical_id, str):
            _upsert_alias(conn, old_id, canonical_id, project_id, force=True)


def _aliases_from_assessment(data: dict) -> dict[str, str]:
    """Alias map embedded in an imported assessment (§6 item 4): every
    canonical finding's merged_from member ids point at its canonical
    id, plus any top-level id_aliases map the assessment carries.
    Old snapshots keep old ids in data_json; this map is what lets
    step 9 / import resolve them without rewriting the snapshots."""
    aliases: dict[str, str] = {}
    for key in ("findings", "resolved"):
        for f in data.get(key) or []:
            if not isinstance(f, dict) or not f.get("id"):
                continue
            canonical_id = f.get("canonical_id")
            if canonical_id and canonical_id != f["id"]:
                aliases[f["id"]] = canonical_id
            if canonical_id:
                for m in f.get("merged_from") or []:
                    if isinstance(m, dict) and m.get("id") and m["id"] != canonical_id:
                        aliases[m["id"]] = canonical_id
    top = data.get("id_aliases")
    if isinstance(top, dict):
        for old_id, canonical_id in top.items():
            if isinstance(old_id, str) and isinstance(canonical_id, str) \
                    and old_id != canonical_id:
                aliases[old_id] = canonical_id
    return aliases


def _compute_canonical_id(finding: dict) -> str | None:
    """Canonical id computed from a finding's credential_token (§6
    item 8, re-key case): sha256(canonical key)[:16] via the CLI's
    canonical_key_for. Only service-role / secret keys are
    token-derived — dependency keys are alias-set derived and a
    singleton dependency finding's computed key is its fingerprint,
    so they are deliberately NOT treated as re-key evidence here.
    Returns None when the finding carries no token-derived key."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
        from vulnora_cli.normalize import Finding, canonical_key_for
        obj = Finding.model_validate(dict(finding))
        key = canonical_key_for(obj)
    except Exception:
        return None
    if not key or not key.startswith(("service-role:", "secret:")):
        return None
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _canonical_id_for_finding(finding: dict) -> str:
    """The canonical_id a history/projection record for this finding
    should carry: the finding's stated canonical_id when present,
    else its own id (self-canonical, §6 item 2 backfill rule)."""
    canonical_id = finding.get("canonical_id")
    if isinstance(canonical_id, str) and canonical_id:
        return canonical_id
    return finding.get("id") or ""


def _step9_finding_normalization(conn: sqlite3.Connection) -> None:
    """Migration step 9 (Phase 5 §6): (a) nullable canonical_id on
    findings + finding_history; (b) backfill from data_json (stated
    canonical id, else the finding's own id); (c) index on
    finding_history(project_id, canonical_id); (d) the
    finding_id_aliases mirror table, populated from any alias map
    embedded in imported assessments (merged_from member ids, and any
    top-level id_aliases) and from canonical history records'
    member_ids / superseded_by. (e) No PK is rebuilt: finding_id
    stays the stored key, canonical_id is the new join key; old
    snapshots keep old ids in data_json. Idempotent: guarded by
    PRAGMA table_info / IF NOT EXISTS / only-NULL backfill /
    INSERT OR IGNORE alias population."""
    for table in ("findings", "finding_history"):
        if "canonical_id" not in _table_columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN canonical_id TEXT")
    conn.execute("CREATE TABLE IF NOT EXISTS finding_id_aliases("
                 "old_id TEXT NOT NULL, canonical_id TEXT NOT NULL, "
                 "project_id TEXT NOT NULL, migrated_at TEXT, "
                 "PRIMARY KEY (old_id, project_id))")
    # (b) Backfill findings.canonical_id from data_json.
    for row in conn.execute(
            "SELECT assessment_id, finding_id, data_json FROM findings"
            " WHERE canonical_id IS NULL").fetchall():
        try:
            finding = json.loads(row["data_json"])
        except Exception:
            continue
        canonical_id = _canonical_id_for_finding(finding) or row["finding_id"]
        conn.execute("UPDATE findings SET canonical_id=? WHERE assessment_id=?"
                     " AND finding_id=?",
                     (canonical_id, row["assessment_id"], row["finding_id"]))
    # (b) Backfill finding_history.canonical_id from its record data_json.
    for row in conn.execute(
            "SELECT project_id, finding_id, data_json FROM finding_history"
            " WHERE canonical_id IS NULL").fetchall():
        try:
            record = json.loads(row["data_json"]) if row["data_json"] else {}
        except Exception:
            record = {}
        canonical_id = record.get("canonical_id") or row["finding_id"]
        conn.execute("UPDATE finding_history SET canonical_id=? WHERE project_id=?"
                     " AND finding_id=?",
                     (canonical_id, row["project_id"], row["finding_id"]))
    # (c) Index on the new join key.
    conn.execute("CREATE INDEX IF NOT EXISTS idx_finding_history_canonical"
                 " ON finding_history(project_id, canonical_id)")
    # (d) Populate the alias table from imported assessments.
    for row in conn.execute(
            "SELECT id, project_id, data_json FROM assessments").fetchall():
        try:
            data = json.loads(row["data_json"])
        except Exception:
            continue
        project_id = row["project_id"]
        if not project_id:
            project_path = data.get("project")
            if not project_path:
                continue
            try:
                project_id = _project_id_for(str(project_path))
            except Exception:
                continue
        for old_id, canonical_id in _aliases_from_assessment(data).items():
            _upsert_alias(conn, old_id, canonical_id, project_id)
    # (d) ... and from canonical history records (member_ids, superseded_by).
    for row in conn.execute(
            "SELECT project_id, finding_id, data_json FROM finding_history").fetchall():
        try:
            record = json.loads(row["data_json"]) if row["data_json"] else {}
        except Exception:
            continue
        for mid in record.get("member_ids") or []:
            if isinstance(mid, str) and mid != row["finding_id"]:
                _upsert_alias(conn, mid, row["finding_id"], row["project_id"])
        superseded_by = record.get("superseded_by")
        if isinstance(superseded_by, str) and superseded_by \
                and superseded_by != row["finding_id"]:
            _upsert_alias(conn, row["finding_id"], superseded_by,
                          row["project_id"])


def _step10_remediation_state(conn: sqlite3.Connection) -> None:
    """Migration step 10 (Phase 6 Stage 7): finding_history gains the
    remediation-state projection columns — remediation_state TEXT
    DEFAULT 'not_started', remediation_state_updated_at TEXT,
    remediation_state_history TEXT DEFAULT '[]' (JSON). Additive only:
    no renames, no drops, no data deletion. Guarded by PRAGMA
    table_info so a re-run is a no-op, and rerun-safe by construction
    (each ALTER is guarded individually). SQLite fills existing rows
    with the column defaults on ALTER TABLE ADD COLUMN, so pre-Phase-6
    rows read back as not_started / NULL / '[]' — the same defaults
    the CLI applies to old history.json records. The per-record
    data_json is deliberately NOT rewritten here: the overlay defaults
    (see _overlay_dispositions) and the next write_history_projection
    upsert — which writes data_json from the authoritative history —
    bring it up to date without a destructive bulk rewrite."""
    cols = _table_columns(conn, "finding_history")
    if "remediation_state" not in cols:
        conn.execute("ALTER TABLE finding_history ADD COLUMN "
                     "remediation_state TEXT DEFAULT 'not_started'")
    if "remediation_state_updated_at" not in cols:
        conn.execute("ALTER TABLE finding_history ADD COLUMN "
                     "remediation_state_updated_at TEXT")
    if "remediation_state_history" not in cols:
        conn.execute("ALTER TABLE finding_history ADD COLUMN "
                     "remediation_state_history TEXT DEFAULT '[]'")


def _step11_risk_columns(conn: sqlite3.Connection) -> None:
    """Migration step 11 (Phase 7): findings gains the queryable risk
    columns — risk_score REAL, risk_band TEXT. Additive only, guarded
    by PRAGMA table_info so a re-run is a no-op. The full structured
    risk assessment already lives in findings.data_json (saved
    verbatim by save_assessment); these columns only make risk
    filterable without parsing JSON. Pre-Phase-7 rows read back as
    NULL / NULL — the same "unassessed" the CLI applies to old
    assessments. The live DB (schema v8 at Phase 7 start) gains this
    step along with steps 9 and 10 on its next server start."""
    cols = _table_columns(conn, "findings")
    if "risk_score" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN risk_score REAL")
    if "risk_band" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN risk_band TEXT")


def _risk_columns(finding: dict) -> tuple:
    """(risk_score, risk_band) for a finding dict, or (None, None)
    when the finding carries no risk assessment (pre-Phase-7 rows)."""
    risk = finding.get("risk") or {}
    if not isinstance(risk, dict):
        return None, None
    score = risk.get("score")
    band = risk.get("band")
    return (float(score) if isinstance(score, (int, float)) else None,
            str(band) if isinstance(band, str) else None)


def _migrate(conn: sqlite3.Connection) -> None:
    """Run migration steps 1-11 in version order, each in its own
    transaction, before any other statement reads the DB."""
    _run_step(conn, 1, _step1_create_schema_version)
    _run_step(conn, 2, _step2_create_projects)
    _run_step(conn, 3, _step3_create_finding_history)
    _run_step(conn, 4, _step4_assessment_columns)
    _run_step(conn, 5, _step5_findings_lifecycle)
    _run_step(conn, 6, _step6_backfill_projects)
    _run_step(conn, 7, _step7_backfill_finding_history)
    _run_step(conn, 8, _step8_history_projection_columns)
    _run_step(conn, 9, _step9_finding_normalization)
    _run_step(conn, 10, _step10_remediation_state)
    _run_step(conn, 11, _step11_risk_columns)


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
    history_mod = _history()
    for fid, rec in (history.get("findings") or {}).items():
        # Phase 5 Stage 7 (§6 item 6 / §7): the projection row's
        # canonical_id is the id this record resolves to through
        # id_aliases — the canonical record itself, a superseded
        # member's canonical, or (after a re-key) the new canonical.
        # A record that carries an explicit canonical_id and has no
        # alias entry keeps it; otherwise it is self-canonical.
        canonical_id = history_mod.resolve_canonical_id(history, fid)
        if canonical_id == fid and rec.get("canonical_id"):
            canonical_id = rec["canonical_id"]
        # Phase 6 Stage 7: the projection carries the live remediation
        # state alongside the disposition (same upsert, same checksum).
        # ensure_remediation_state fills pre-Phase-6 defaults in
        # memory only; the authoritative history.json is written by
        # the caller, never from here.
        history_mod.ensure_remediation_state(rec)
        rem_state, rem_updated_at, rem_history_json = _remediation_columns(rec)
        conn.execute(
            "INSERT INTO finding_history"
            "(project_id, finding_id, canonical_id, first_seen, last_seen, lifecycle, disposition,"
            " disposition_updated_at, disposition_unrecoverable, last_assessment_id,"
            " resolved_at, reappeared_count, updated_at, history_checksum, data_json,"
            " remediation_state, remediation_state_updated_at, remediation_state_history)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(project_id, finding_id) DO UPDATE SET"
            " canonical_id=excluded.canonical_id,"
            " first_seen=excluded.first_seen, last_seen=excluded.last_seen,"
            " lifecycle=excluded.lifecycle, disposition=excluded.disposition,"
            " disposition_updated_at=excluded.disposition_updated_at,"
            " disposition_unrecoverable=excluded.disposition_unrecoverable,"
            " last_assessment_id=excluded.last_assessment_id,"
            " resolved_at=excluded.resolved_at,"
            " reappeared_count=excluded.reappeared_count,"
            " updated_at=excluded.updated_at,"
            " history_checksum=excluded.history_checksum,"
            " data_json=excluded.data_json,"
            " remediation_state=excluded.remediation_state,"
            " remediation_state_updated_at=excluded.remediation_state_updated_at,"
            " remediation_state_history=excluded.remediation_state_history",
            (project_id, fid, canonical_id, rec.get("first_seen"), rec.get("last_seen"),
             rec.get("lifecycle"), rec.get("disposition"),
             rec.get("disposition_updated_at"),
             1 if rec.get("disposition_unrecoverable") else 0,
             rec.get("last_assessment_id"), rec.get("resolved_at"),
             int(rec.get("reappeared_count") or 0), updated_at, checksum,
             json.dumps(rec), rem_state, rem_updated_at, rem_history_json))


def _merge_assessment_into_history(history: dict, data: dict,
                                   db_aliases: dict | None = None) -> bool:
    """Merge one imported assessment's findings + `resolved` array into
    the in-memory AUTHORITATIVE history (caller holds the history lock).
    Per finding: if absent, add it from the assessment record; if
    present, update last_seen/lifecycle ONLY when the incoming
    last_seen is strictly newer -- and NEVER touch disposition from the
    assessment (disposition lives only in history.json / PATCH, §14d).
    Returns True when the history changed.

    Phase 5 Stage 7 (§6 items 6, 8): the new Phase 5 fields are copied
    into the record (canonical_id, contributing_rule_ids,
    severities_by_source, severity_disagreement, member_ids), and a
    re-key is detected and handled here — when a member id's alias
    target differs from the canonical id of the incoming finding (the
    alias target, or the canonical id computed from the finding's
    credential_token), the old canonical record is marked
    `superseded_by` the new id (never deleted), the alias map is
    re-pointed (members and the old canonical id itself, so old ids
    keep resolving — now to the new canonical), and the new canonical
    record is created with disposition / first_seen transferred per
    §4.7 step 4 (most-recent human disposition, PD-14 tie-break via
    the CLI's _transfer_disposition). Two different canonical ids for
    the same member set are never silently merged: a re-point only
    happens when the new canonical finding is present in this
    assessment."""
    history_mod = _history()
    records = history.setdefault("findings", {})
    aliases = history.setdefault("id_aliases", {})
    created_at = data.get("created_at") or _now()
    # Scanners that ran in this assessment (superset fallback for
    # corroborated records whose class is not in the reconstruction
    # table). The assessment's scanner_status keys are the runner names.
    scanners_ran = sorted((data.get("scanner_status") or {}).keys())
    changed = False
    pending_rekey: dict[str, dict] = {}

    def _apply_rekey(old_cid: str, new_cid: str, member_ids: list[str]) -> None:
        """Mark old_cid superseded by new_cid, re-point aliases, and
        stage (or apply) the §4.7 step 4 disposition/first_seen
        transfer for the new canonical record."""
        nonlocal changed
        if not old_cid or old_cid == new_cid:
            return
        old_rec = records.get(old_cid)
        candidates: list[tuple] = []
        first_seens: list[str] = []
        if old_rec is not None:
            candidates.append((old_cid, old_rec.get("disposition") or "open",
                               old_rec.get("disposition_updated_at"),
                               bool(old_rec.get("disposition_unrecoverable"))))
            if old_rec.get("first_seen"):
                first_seens.append(old_rec["first_seen"])
        for mid in member_ids:
            mrec = records.get(mid)
            if mrec is not None:
                candidates.append((mid, mrec.get("disposition") or "open",
                                   mrec.get("disposition_updated_at"),
                                   bool(mrec.get("disposition_unrecoverable"))))
                if mrec.get("first_seen"):
                    first_seens.append(mrec["first_seen"])
        if old_rec is not None:
            old_rec["superseded_by"] = new_cid
        for mid in member_ids:
            aliases[mid] = new_cid
        aliases[old_cid] = new_cid
        changed = True
        if not candidates:
            return
        disposition, disp_ts, unrecoverable, conflict = \
            history_mod._transfer_disposition(candidates)
        if old_rec is not None:
            for c in old_rec.get("disposition_conflict") or []:
                if c not in conflict:
                    conflict.append(c)
        transfer = {
            "disposition": disposition,
            "disposition_updated_at": disp_ts,
            "disposition_unrecoverable": unrecoverable,
            "disposition_conflict": conflict,
            "first_seen": min(first_seens) if first_seens else None,
        }
        # Phase 6 Stage 7: remediation state transfers with the
        # disposition on a re-key (same rule — the human state follows
        # the finding across the identity change). No state-change
        # event is appended: the state did not change, only its key
        # did. The old canonical record's state is the source; when
        # the old record has none (pre-Phase-6), the default applies.
        if old_rec is not None:
            history_mod.ensure_remediation_state(old_rec)
            transfer["remediation_state"] = old_rec.get("remediation_state")
            transfer["remediation_state_updated_at"] = \
                old_rec.get("remediation_state_updated_at")
            transfer["remediation_state_history"] = list(
                old_rec.get("remediation_state_history") or [])
        existing_new = records.get(new_cid)
        if existing_new is not None:
            existing_new["disposition"] = disposition
            existing_new["disposition_updated_at"] = disp_ts
            existing_new["disposition_unrecoverable"] = unrecoverable
            existing_new["disposition_conflict"] = conflict
            if "remediation_state" in transfer:
                existing_new["remediation_state"] = \
                    transfer["remediation_state"]
                existing_new["remediation_state_updated_at"] = \
                    transfer["remediation_state_updated_at"]
                existing_new["remediation_state_history"] = list(
                    transfer["remediation_state_history"])
            if transfer["first_seen"] and (
                    not existing_new.get("first_seen")
                    or transfer["first_seen"] < existing_new["first_seen"]):
                existing_new["first_seen"] = transfer["first_seen"]
        else:
            pending_rekey[new_cid] = transfer

    def _old_targets_for(member_ids: list[str], new_cid: str) -> set[str]:
        """Alias targets the members already point at, other than the
        incoming canonical id — the re-key signal. A member with no
        alias entry has no old target (its resolved id is itself)."""
        targets: set[str] = set()
        for mid in member_ids:
            if mid in aliases:
                target = history_mod.resolve_canonical_id(history, mid)
                if target and target != new_cid:
                    targets.add(target)
            if db_aliases and mid in db_aliases:
                target = mid
                seen: set[str] = set()
                while target in db_aliases and target not in seen:
                    seen.add(target)
                    target = db_aliases[target]
                if target and target != new_cid:
                    targets.add(target)
        return targets

    for key, default_lifecycle in (("findings", None), ("resolved", "resolved")):
        for f in data.get(key) or []:
            if not isinstance(f, dict) or not f.get("id"):
                continue
            stated = f.get("canonical_id")
            computed = _compute_canonical_id(f)
            is_canonical_finding = bool(
                (stated and f["id"] == stated)
                or (computed and computed == f["id"]))
            # §6 item 8: the canonical id computed from the
            # credential_token is authoritative for a token-derived
            # finding — if it disagrees with the stated id, the
            # computed id is the new canonical id.
            hist_id = f["id"]
            if is_canonical_finding and computed and computed != f["id"]:
                hist_id = computed
            fid = hist_id
            member_ids = sorted({m["id"] for m in f.get("merged_from") or []
                                 if isinstance(m, dict) and m.get("id")})
            if is_canonical_finding and member_ids:
                for old_cid in sorted(_old_targets_for(member_ids, fid)):
                    _apply_rekey(old_cid, fid, member_ids)
            incoming_last = f.get("last_seen") or created_at
            incoming_first = f.get("first_seen") or created_at
            lifecycle = f.get("lifecycle") or default_lifecycle or "existing"
            sources = _reconstructed_sources(f, scanners_ran)
            rec = records.get(fid)
            if rec is None:
                # New to this history: the embedded disposition is NEVER
                # copied (D4 — disposition lives only in history.json /
                # PATCH). A new record starts "open"; only "unknown"
                # (recovery state) is preserved verbatim — unless a
                # re-key transfer was staged for this canonical id.
                disposition, unrecoverable = _validated_disposition(
                    f, allow_human=False)
                transfer = pending_rekey.pop(fid, None)
                if transfer is not None:
                    disposition = transfer["disposition"]
                    unrecoverable = transfer["disposition_unrecoverable"]
                    if transfer["first_seen"]:
                        incoming_first = min(incoming_first, transfer["first_seen"])
                new_rec = {
                    "first_seen": incoming_first,
                    "last_seen": incoming_last,
                    "lifecycle": lifecycle,
                    "disposition": disposition,
                    "disposition_unrecoverable": unrecoverable,
                    "disposition_updated_at": (
                        transfer["disposition_updated_at"]
                        if transfer is not None
                        else f.get("disposition_updated_at")),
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
                    "canonical_id": _canonical_id_for_finding(f),
                    "contributing_rule_ids": sorted(set(
                        f.get("contributing_rule_ids") or [])
                        | ({f["rule_id"]} if f.get("rule_id") else set())),
                    "severities_by_source": dict(
                        f.get("severities_by_source") or {}),
                    "severity_disagreement": bool(
                        f.get("severity_disagreement")),
                    # Phase 6 Stage 7: a new record starts not_started
                    # — UNLESS a re-key transfer staged a human state
                    # for this canonical id, in which case the
                    # transferred state (never an embedded snapshot
                    # value) is the record's state. The incoming
                    # snapshot is never a source for remediation state:
                    # an older snapshot must never overwrite a newer
                    # human-set state (F3-class rule, same as
                    # disposition).
                    "remediation_state": (
                        transfer["remediation_state"]
                        if transfer is not None
                        and "remediation_state" in transfer
                        else "not_started"),
                    "remediation_state_updated_at": (
                        transfer.get("remediation_state_updated_at")
                        if transfer is not None else None),
                    "remediation_state_history": list(
                        transfer.get("remediation_state_history") or [])
                    if transfer is not None else [],
                }
                if transfer is not None:
                    new_rec["disposition_conflict"] = transfer["disposition_conflict"]
                if member_ids:
                    new_rec["member_ids"] = member_ids
                    new_rec["members"] = {
                        m["id"]: {"sources": ([m["source_scanner"]]
                                              if m.get("source_scanner") else []),
                                 "asset": m.get("asset") or "",
                                 "rule_id": m.get("rule_id") or ""}
                        for m in f.get("merged_from") or []
                        if isinstance(m, dict) and m.get("id")}
                records[fid] = new_rec
                changed = True
                continue
            stored_last = rec.get("last_seen") or ""
            # Phase 5 whitelist backfill: an existing record created
            # before Phase 5 (backfill / an older import) may lack the
            # new fields; fill them from the incoming finding without
            # touching disposition, lifecycle or timestamps. Union-only
            # and idempotent, so a re-import of an already-filled
            # record is still a no-op.
            _fill: dict = {}
            if not rec.get("canonical_id"):
                _fill["canonical_id"] = _canonical_id_for_finding(f)
            _new_contrib = sorted(
                set(rec.get("contributing_rule_ids") or [])
                | set(f.get("contributing_rule_ids") or [])
                | ({f["rule_id"]} if f.get("rule_id") else set()))
            if _new_contrib != sorted(rec.get("contributing_rule_ids") or []):
                _fill["contributing_rule_ids"] = _new_contrib
            _merged_sev = {**dict(rec.get("severities_by_source") or {}),
                           **dict(f.get("severities_by_source") or {})}
            if _merged_sev != dict(rec.get("severities_by_source") or {}):
                _fill["severities_by_source"] = _merged_sev
            if "severity_disagreement" not in rec:
                _fill["severity_disagreement"] = bool(f.get("severity_disagreement"))
            elif f.get("severity_disagreement") and not rec.get("severity_disagreement"):
                _fill["severity_disagreement"] = True
            if member_ids:
                _new_members = sorted(
                    set(rec.get("member_ids") or []) | set(member_ids))
                if _new_members != sorted(rec.get("member_ids") or []):
                    _fill["member_ids"] = _new_members
            # Phase 6 Stage 7: backfill remediation defaults onto a
            # pre-Phase-6 record (never overwrites a present state —
            # an older snapshot must never overwrite a newer human-set
            # state, F3-class rule, same as disposition above).
            if "remediation_state" not in rec:
                _fill["remediation_state"] = "not_started"
                _fill["remediation_state_updated_at"] = None
                _fill["remediation_state_history"] = []
            if _fill:
                rec.update(_fill)
                changed = True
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
                # Phase 5 whitelist: canonical fields widen/refresh too.
                rec["canonical_id"] = f.get("canonical_id") or rec.get("canonical_id") or fid
                rec["contributing_rule_ids"] = sorted(
                    set(rec.get("contributing_rule_ids") or [])
                    | set(f.get("contributing_rule_ids") or [])
                    | ({f["rule_id"]} if f.get("rule_id") else set()))
                merged_sev = dict(rec.get("severities_by_source") or {})
                merged_sev.update(f.get("severities_by_source") or {})
                rec["severities_by_source"] = merged_sev
                rec["severity_disagreement"] = bool(
                    rec.get("severity_disagreement")
                    or f.get("severity_disagreement"))
                if member_ids:
                    rec["member_ids"] = sorted(
                        set(rec.get("member_ids") or []) | set(member_ids))
                rec["coverage_gap"] = False
                if lifecycle == "resolved" and not rec.get("resolved_at"):
                    rec["resolved_at"] = incoming_last
                if was_resolved and lifecycle != "resolved":
                    rec["resolved_at"] = None
                    rec["reappeared_count"] = int(rec.get("reappeared_count") or 0) + 1
                changed = True
            # Older-or-equal incoming record: no change (out-of-order
            # safe, idempotent). Disposition is never touched here.
    # Top-level id_aliases embedded in the assessment (§6 item 4/8):
    # re-point only when the target canonical finding is present in
    # this assessment — otherwise a crafted map could silently merge
    # two canonical ids for the same member set.
    incoming_ids = {f["id"] for key in ("findings", "resolved")
                    for f in data.get(key) or []
                    if isinstance(f, dict) and f.get("id")}
    for old_id, target in (data.get("id_aliases") or {}).items():
        if not isinstance(old_id, str) or not isinstance(target, str) \
                or old_id == target:
            continue
        if old_id not in aliases:
            aliases[old_id] = target
            changed = True
        elif aliases[old_id] != target and target in incoming_ids:
            target_finding = next(
                (f for key in ("findings", "resolved")
                 for f in data.get(key) or []
                 if isinstance(f, dict) and f.get("id") == target), None)
            members = sorted({m["id"] for m in
                              (target_finding or {}).get("merged_from") or []
                              if isinstance(m, dict) and m.get("id")}) or [old_id]
            _apply_rekey(aliases[old_id], target, members)
        elif aliases[old_id] != target:
            logger.warning(
                "import %s: id_aliases entry %s -> %s ignored: target "
                "canonical finding is not in this assessment (never "
                "silently merge two canonical ids)",
                data.get("id"), old_id, target)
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
    history_mod = _history()
    pending_rekey: dict[str, dict] = {}

    def _apply_projection_rekey(old_cid: str, new_cid: str,
                                member_ids: list[str]) -> None:
        """Re-key in the projection-only path (§6 item 8): the old
        canonical row is marked superseded (never deleted), aliases
        are re-pointed, and the disposition / first_seen transfer is
        staged for the new canonical row (applied at creation below,
        or immediately if it already exists)."""
        if not old_cid or old_cid == new_cid:
            return
        old_row = conn.execute(
            "SELECT * FROM finding_history WHERE project_id=? AND finding_id=?",
            (project_id, old_cid)).fetchone()
        candidates: list[tuple] = []
        first_seens: list[str] = []
        # Phase 6 Stage 7: the old canonical row's remediation state
        # transfers with its disposition (same rule as the
        # authoritative-history path). Column values are the source —
        # they are what the overlay reads.
        rem_transfer: dict | None = None
        if old_row is not None:
            try:
                rem_hist = json.loads(
                    old_row["remediation_state_history"] or "[]")
            except Exception:
                rem_hist = []
            rem_transfer = {
                "remediation_state":
                    old_row["remediation_state"] or "not_started",
                "remediation_state_updated_at":
                    old_row["remediation_state_updated_at"],
                "remediation_state_history":
                    rem_hist if isinstance(rem_hist, list) else [],
            }
        if old_row is not None:
            old_rec = json.loads(old_row["data_json"]) if old_row["data_json"] else {}
            candidates.append((old_cid, old_row["disposition"] or "open",
                               old_row["disposition_updated_at"],
                               bool(old_row["disposition_unrecoverable"])))
            if old_row["first_seen"]:
                first_seens.append(old_row["first_seen"])
            old_rec["superseded_by"] = new_cid
            conn.execute(
                "UPDATE finding_history SET data_json=? WHERE project_id=? AND finding_id=?",
                (json.dumps(old_rec), project_id, old_cid))
        for mid in member_ids:
            mrow = conn.execute(
                "SELECT * FROM finding_history WHERE project_id=? AND finding_id=?",
                (project_id, mid)).fetchone()
            if mrow is not None:
                candidates.append((mid, mrow["disposition"] or "open",
                                   mrow["disposition_updated_at"],
                                   bool(mrow["disposition_unrecoverable"])))
                if mrow["first_seen"]:
                    first_seens.append(mrow["first_seen"])
        for mid in member_ids:
            _repoint_alias(conn, mid, new_cid, project_id)
        _repoint_alias(conn, old_cid, new_cid, project_id)
        if not candidates:
            return
        disposition, disp_ts, unrecoverable, conflict = \
            history_mod._transfer_disposition(candidates)
        transfer = {
            "disposition": disposition,
            "disposition_updated_at": disp_ts,
            "disposition_unrecoverable": unrecoverable,
            "disposition_conflict": conflict,
            "first_seen": min(first_seens) if first_seens else None,
        }
        if rem_transfer is not None:
            transfer.update(rem_transfer)
        existing = conn.execute(
            "SELECT * FROM finding_history WHERE project_id=? AND finding_id=?",
            (project_id, new_cid)).fetchone()
        if existing is not None:
            rec = json.loads(existing["data_json"]) if existing["data_json"] else {}
            rec["disposition"] = disposition
            rec["disposition_updated_at"] = disp_ts
            rec["disposition_unrecoverable"] = unrecoverable
            rec["disposition_conflict"] = conflict
            if rem_transfer is not None:
                rec["remediation_state"] = rem_transfer["remediation_state"]
                rec["remediation_state_updated_at"] = \
                    rem_transfer["remediation_state_updated_at"]
                rec["remediation_state_history"] = list(
                    rem_transfer["remediation_state_history"])
            if transfer["first_seen"] and (
                    not existing["first_seen"]
                    or transfer["first_seen"] < existing["first_seen"]):
                rec["first_seen"] = transfer["first_seen"]
            rem_state, rem_updated_at, rem_history_json = \
                _remediation_columns(rec)
            conn.execute(
                "UPDATE finding_history SET disposition=?, disposition_updated_at=?,"
                " disposition_unrecoverable=?, first_seen=?, data_json=?,"
                " remediation_state=?, remediation_state_updated_at=?,"
                " remediation_state_history=?"
                " WHERE project_id=? AND finding_id=?",
                (disposition, disp_ts, 1 if unrecoverable else 0,
                 rec["first_seen"], json.dumps(rec), rem_state, rem_updated_at,
                 rem_history_json, project_id, new_cid))
        else:
            pending_rekey[new_cid] = transfer

    for key, default_lifecycle in (("findings", None), ("resolved", "resolved")):
        for f in data.get(key) or []:
            if not isinstance(f, dict) or not f.get("id"):
                continue
            stated = f.get("canonical_id")
            computed = _compute_canonical_id(f)
            is_canonical_finding = bool(
                (stated and f["id"] == stated)
                or (computed and computed == f["id"]))
            fid = f["id"]
            if is_canonical_finding and computed and computed != f["id"]:
                fid = computed
            member_ids = sorted({m["id"] for m in f.get("merged_from") or []
                                 if isinstance(m, dict) and m.get("id")})
            if is_canonical_finding and member_ids:
                old_targets: set[str] = set()
                for mid in member_ids:
                    target = resolve_alias(conn, project_id, mid)
                    if target != mid and target != fid:
                        old_targets.add(target)
                for old_cid in sorted(old_targets):
                    _apply_projection_rekey(old_cid, fid, member_ids)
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
                transfer = pending_rekey.pop(fid, None)
                if transfer is not None:
                    record["disposition"] = transfer["disposition"]
                    record["disposition_updated_at"] = transfer["disposition_updated_at"]
                    record["disposition_unrecoverable"] = transfer["disposition_unrecoverable"]
                    record["disposition_conflict"] = transfer["disposition_conflict"]
                    if transfer["first_seen"]:
                        record["first_seen"] = min(
                            record["first_seen"], transfer["first_seen"])
                    # Phase 6 Stage 7: a re-key transfer carries the
                    # human remediation state with the disposition.
                    if "remediation_state" in transfer:
                        record["remediation_state"] = \
                            transfer["remediation_state"]
                        record["remediation_state_updated_at"] = \
                            transfer.get("remediation_state_updated_at")
                        record["remediation_state_history"] = list(
                            transfer.get("remediation_state_history") or [])
                if fid != f["id"]:
                    # §6 item 8: the token-computed canonical id is
                    # the record's identity, not the stated (stale) id.
                    record["canonical_id"] = fid
                rem_state, rem_updated_at, rem_history_json = \
                    _remediation_columns(record)
                conn.execute(
                    "INSERT INTO finding_history"
                    "(project_id, finding_id, canonical_id, first_seen, last_seen, lifecycle, disposition,"
                    " disposition_updated_at, disposition_unrecoverable, last_assessment_id,"
                    " resolved_at, reappeared_count, updated_at, history_checksum, data_json,"
                    " remediation_state, remediation_state_updated_at, remediation_state_history)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (project_id, fid, record["canonical_id"], record["first_seen"], record["last_seen"],
                     record["lifecycle"], record["disposition"],
                     record["disposition_updated_at"],
                     1 if record["disposition_unrecoverable"] else 0,
                     record["last_assessment_id"], record["resolved_at"],
                     record["reappeared_count"], created_at, None, json.dumps(record),
                     rem_state, rem_updated_at, rem_history_json))
                continue
            stored_last = row["last_seen"] or ""
            # Phase 5 whitelist backfill (same rule as _merge): a
            # projection row created before Phase 5 may lack the new
            # fields in its data_json; fill them from the incoming
            # finding without touching disposition / lifecycle /
            # timestamps. Union-only and idempotent.
            _record = json.loads(row["data_json"]) if row["data_json"] else {}
            _fill: dict = {}
            if not _record.get("canonical_id"):
                _fill["canonical_id"] = _canonical_id_for_finding(f)
            _new_contrib = sorted(
                set(_record.get("contributing_rule_ids") or [])
                | set(f.get("contributing_rule_ids") or [])
                | ({f["rule_id"]} if f.get("rule_id") else set()))
            if _new_contrib != sorted(_record.get("contributing_rule_ids") or []):
                _fill["contributing_rule_ids"] = _new_contrib
            _merged_sev = {**dict(_record.get("severities_by_source") or {}),
                           **dict(f.get("severities_by_source") or {})}
            if _merged_sev != dict(_record.get("severities_by_source") or {}):
                _fill["severities_by_source"] = _merged_sev
            if "severity_disagreement" not in _record:
                _fill["severity_disagreement"] = bool(f.get("severity_disagreement"))
            elif f.get("severity_disagreement") and not _record.get("severity_disagreement"):
                _fill["severity_disagreement"] = True
            if member_ids:
                _new_members = sorted(
                    set(_record.get("member_ids") or []) | set(member_ids))
                if _new_members != sorted(_record.get("member_ids") or []):
                    _fill["member_ids"] = _new_members
            # Phase 6 Stage 7: backfill remediation defaults onto a
            # pre-Phase-6 projection row (columns + data_json stay in
            # step; a present state is never overwritten here).
            if "remediation_state" not in _record:
                _fill["remediation_state"] = "not_started"
                _fill["remediation_state_updated_at"] = None
                _fill["remediation_state_history"] = []
            if _fill:
                _record.update(_fill)
                _rem_state, _rem_updated_at, _rem_history_json = \
                    _remediation_columns(_record)
                conn.execute(
                    "UPDATE finding_history SET canonical_id=?, data_json=?,"
                    " remediation_state=?, remediation_state_updated_at=?,"
                    " remediation_state_history=?"
                    " WHERE project_id=? AND finding_id=?",
                    (_record.get("canonical_id") or fid, json.dumps(_record),
                     _rem_state, _rem_updated_at, _rem_history_json,
                     project_id, fid))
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
                    "canonical_id": _canonical_id_for_finding(f),
                    "contributing_rule_ids": sorted(
                        set(record.get("contributing_rule_ids") or [])
                        | set(f.get("contributing_rule_ids") or [])
                        | ({f["rule_id"]} if f.get("rule_id") else set())),
                    "severities_by_source": {
                        **dict(record.get("severities_by_source") or {}),
                        **dict(f.get("severities_by_source") or {})},
                    "severity_disagreement": bool(
                        record.get("severity_disagreement")
                        or f.get("severity_disagreement")),
                })
                if member_ids:
                    record["member_ids"] = sorted(
                        set(record.get("member_ids") or []) | set(member_ids))
                record["sources"] = sorted(
                    set(record.get("sources") or [])
                    | set(_reconstructed_sources(f, scanners_ran)))
                # Phase 6 Stage 7: remediation state is NEVER sourced
                # from the incoming snapshot — the stored row's values
                # (columns, which the overlay reads) are preserved
                # verbatim into the rewritten data_json, so a newer
                # snapshot can never clobber a human-set state. The
                # projection-only path has no authoritative history,
                # so the row's own state is the best available value.
                try:
                    _row_hist = json.loads(
                        row["remediation_state_history"] or "[]")
                except Exception:
                    _row_hist = []
                record["remediation_state"] = \
                    row["remediation_state"] or "not_started"
                record["remediation_state_updated_at"] = \
                    row["remediation_state_updated_at"]
                record["remediation_state_history"] = \
                    _row_hist if isinstance(_row_hist, list) else []
                rem_state, rem_updated_at, rem_history_json = \
                    _remediation_columns(record)
                conn.execute(
                    "UPDATE finding_history SET canonical_id=?, first_seen=?, last_seen=?, lifecycle=?,"
                    " disposition=?, disposition_updated_at=?,"
                    " disposition_unrecoverable=?, last_assessment_id=?, resolved_at=?,"
                    " updated_at=?, history_checksum=?, data_json=?,"
                    " remediation_state=?, remediation_state_updated_at=?,"
                    " remediation_state_history=?"
                    " WHERE project_id=? AND finding_id=?",
                    (record["canonical_id"], record["first_seen"], record["last_seen"], record["lifecycle"],
                     record["disposition"], record["disposition_updated_at"],
                     1 if record["disposition_unrecoverable"] else 0,
                     record["last_assessment_id"], record["resolved_at"],
                     created_at, None, json.dumps(record),
                     rem_state, rem_updated_at, rem_history_json,
                     project_id, fid))
            # Older-or-equal: no-op (idempotent, out-of-order safe).
    # Mirror the assessment's embedded alias map into the alias table.
    _sync_aliases(conn, project_id, _aliases_from_assessment(data))


def _sync_projection_for_import(conn: sqlite3.Connection, data: dict,
                                project_id: str | None) -> dict:
    """D4 mirror-on-import (§14g): upsert the finding_history projection
    from the AUTHORITATIVE history state, never by copying an embedded
    assessment `status` directly. Corrupt history.json -> skip the
    projection upsert for this import, leaving existing projection rows
    untouched. A failure here must not fail the import itself -- the
    projection is repairable via the consistency endpoint -- but it
    must not be silent either (Phase 8 Milestone 1): every outcome is
    returned as a structured report, and the import/scan endpoints
    surface it as `projection_sync` instead of reporting bare success.
    Returns {"status": "ok"|"failed"|"skipped", "mode": ..., ...}."""
    if not project_id:
        return {"status": "skipped", "mode": "none",
                "reason": "no_project_id",
                "detail": "assessment carries no project identity; "
                          "no projection was written"}
    project_path = data.get("project")
    if not project_path:
        try:
            _upsert_projection_from_assessment(conn, data, project_id)
            conn.commit()
        except Exception as exc:
            logger.exception("import %s: projection-only upsert failed",
                             data.get("id"))
            return {"status": "failed", "mode": "projection-only",
                    "error": "projection_upsert_failed", "detail": str(exc)}
        return {"status": "ok", "mode": "projection-only"}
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
                    return {"status": "failed", "mode": "history",
                            "error": "history_corrupt",
                            "detail": "history.json is corrupt; the "
                                      "projection was not updated and "
                                      "existing rows were left untouched"}
                if status == "ok":
                    # The DB alias table is a second source for re-key
                    # detection: an alias written by step 9 / a prior
                    # import may point a member at an old canonical
                    # that history.json has not yet re-pointed.
                    db_aliases = _alias_map_for_project(conn, project_id)
                    changed = _merge_assessment_into_history(
                        history, data, db_aliases=db_aliases)
                    if changed:
                        history_mod.save_history(root, history)
                    checksum = history.get("checksum") or history_mod.compute_checksum(
                        history.get("findings") or {})
                    write_history_projection(conn, project_id, history, checksum)
                    # Mirror the authoritative alias map (CLI migration
                    # via import, §6 item 4) into the alias table.
                    _sync_aliases(conn, project_id, history.get("id_aliases") or {})
                    conn.commit()
                    return {"status": "ok", "mode": "history",
                            "history_changed": changed,
                            "findings": len(history.get("findings") or {})}
                # "missing" (raced deletion between the is_file check
                # and the load): fall through to the projection-only path.
        except Exception as exc:
            logger.exception("import %s: history merge failed; projection not updated",
                             data.get("id"))
            return {"status": "failed", "mode": "history",
                    "error": "history_merge_failed", "detail": str(exc)}
    try:
        _upsert_projection_from_assessment(conn, data, project_id)
        conn.commit()
    except Exception as exc:
        logger.exception("import %s: projection-only upsert failed",
                         data.get("id"))
        return {"status": "failed", "mode": "projection-only",
                "error": "projection_upsert_failed", "detail": str(exc)}
    return {"status": "ok", "mode": "projection-only"}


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


def save_assessment(data: dict) -> dict:
    """Store one assessment (INSERT OR REPLACE, so a duplicate import
    is a single stored record) and mirror its findings into the
    finding_history projection. Returns the projection-sync report
    from _sync_projection_for_import (see its docstring): the
    assessment rows are committed in their own transaction first, so
    a sync failure never loses the assessment -- but it is reported
    here, never swallowed, and the caller surfaces it. An unexpected
    raise from the sync step itself is converted to a failed report
    for the same reason (previously it escaped as an unstructured
    500 even though the assessment was durably stored)."""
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
                    "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (data["id"], f["id"], f["severity"], f["confidence"], f["source_scanner"],
                     f["rule_id"], f["title"], f["category"], f["asset"], f["status"],
                     json.dumps(f), f.get("lifecycle") or "existing",
                     # Phase 5 Stage 7 (§7): save_assessment writes the
                     # canonical_id column (stated canonical, else the
                     # finding's own id — self-canonical).
                     f.get("canonical_id") or f["id"],
                     # Phase 7 step 11: queryable risk columns (NULL
                     # for pre-Phase-7 findings without a risk).
                     *_risk_columns(f)))
            for f in data.get("resolved") or []:
                f = _preserve_patched_status(conn, data["id"], f)
                conn.execute(
                    "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (data["id"], f["id"], f["severity"], f["confidence"], f["source_scanner"],
                     f["rule_id"], f["title"], f["category"], f["asset"], f["status"],
                     json.dumps(f), "resolved",
                     f.get("canonical_id") or f["id"],
                     *_risk_columns(f)))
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
        try:
            sync_report = _sync_projection_for_import(conn, data, project_id)
        except Exception as exc:
            # The assessment rows are already committed; the import
            # itself succeeded, but the projection did not follow.
            # Report it structurally instead of raising an unstructured
            # 500 for an assessment that is durably stored.
            logger.exception("import %s: projection sync raised unexpectedly",
                             data.get("id"))
            sync_report = {"status": "failed", "mode": "unknown",
                           "error": "projection_sync_failed",
                           "detail": str(exc)}
    finally:
        conn.close()
    return sync_report


def list_assessments() -> list[dict]:
    """Phase 8 Milestone 6: each row now also carries the per-assessment
    history data the Assessments page renders — project_id,
    by_risk_band (from the stored summary), lifecycle_summary,
    incomplete_scanners, scan_mode, previous_assessment_id — plus
    remediation_changes, the count of remediation-state events whose
    assessment_id is this assessment (read from the
    finding_history projection, never invented). All of it comes from
    stored data; nothing here is recomputed or guessed."""
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT id, project_name, target, created_at, total, by_severity_json, scanner_status_json, "
            "data_json, project_id FROM assessments ORDER BY created_at DESC").fetchall()
        # Remediation-change counts, by assessment id, from the
        # projection's append-only event histories (one parse per row).
        rem_changes: dict[str, int] = {}
        for r in conn.execute(
                "SELECT remediation_state_history FROM finding_history"
                " WHERE remediation_state_history IS NOT NULL").fetchall():
            try:
                events = json.loads(r["remediation_state_history"])
            except Exception:
                continue
            if not isinstance(events, list):
                continue
            for ev in events:
                aid = ev.get("assessment_id") if isinstance(ev, dict) else None
                if aid:
                    rem_changes[aid] = rem_changes.get(aid, 0) + 1
        out = []
        for r in rows:
            try:
                data = json.loads(r["data_json"])
            except Exception:
                data = {}
            summary = data.get("summary") or {}
            out.append({"id": r["id"], "project_name": r["project_name"],
                        "target": r["target"], "created_at": r["created_at"],
                        "total": r["total"],
                        "by_severity": json.loads(r["by_severity_json"]),
                        "scanner_status": json.loads(r["scanner_status_json"]),
                        "project_id": r["project_id"],
                        "by_risk_band": summary.get("by_risk_band") or {},
                        "lifecycle_summary": data.get("lifecycle_summary") or {},
                        "incomplete_scanners": data.get("incomplete_scanners") or [],
                        "scan_mode": data.get("scan_mode"),
                        "previous_assessment_id": data.get("previous_assessment_id"),
                        "remediation_changes": rem_changes.get(r["id"], 0)})
        return out
    finally:
        conn.close()


# --- Phase 8 Milestone 7: assessment comparison ---------------------------
# Two assessments of the SAME project, ordered by created_at (the
# earlier is the baseline). A finding present in the baseline but
# absent from the later assessment is "resolved" ONLY when the later
# scan had coverage of its source — EVERY contributing scanner
# completed ok AND the later scan was full (not incremental/scoped)
# — or the later assessment's own `resolved` array names it (the
# CLI's coverage rules already decided that one). Otherwise it is
# "not_observed": absence under incomplete coverage is never
# evidence of resolution. (F2, Phase 8 review: coverage is per
# contributing scanner, the CLI's PD-13 rule — a canonical merged
# from several scanners is resolved only when no member is a
# coverage gap. Checking only the canonical's single
# source_scanner would call a finding resolved while another
# contributing scanner never got to check it.)
# Risk scores are compared only when both assessments carry the same
# risk-model version set; different versions make the comparison
# explicitly incomparable, never silently equivalent.

def _finding_key(f: dict) -> str:
    return f.get("canonical_id") or f["id"]


def _compare_sources(f: dict) -> list[str]:
    """Scanners whose coverage decides whether an absent finding is
    resolved (F2, Phase 8 review — PD-13 per-member coverage): the
    finding's ``sources`` union when present, else its merged_from
    scanners, else its single source_scanner. A canonical merged
    from several scanners is resolved only when EVERY contributing
    scanner ran ok in the later scan — one ok scanner must not
    resolve evidence another scanner never got to check (the CLI's
    own lifecycle rule marks that a coverage gap, never a
    resolution)."""
    srcs = [s for s in (f.get("sources") or [])
            if isinstance(s, str) and s]
    if not srcs:
        srcs = sorted({m.get("source_scanner")
                       for m in (f.get("merged_from") or [])
                       if isinstance(m, dict) and m.get("source_scanner")})
    if not srcs and f.get("source_scanner"):
        srcs = [f["source_scanner"]]
    return sorted(set(srcs))


def _risk_versions(findings: list[dict]) -> list[str]:
    return sorted({(f.get("risk") or {}).get("model_version")
                   for f in findings if (f.get("risk") or {}).get("model_version")})


def _compare_finding_brief(f: dict) -> dict:
    risk = f.get("risk") or {}
    return {"id": f["id"], "canonical_id": f.get("canonical_id") or f["id"],
            "title": f.get("title"), "severity": f.get("severity"),
            "category": f.get("category"), "source_scanner": f.get("source_scanner"),
            "rule_id": f.get("rule_id"),
            "risk_score": risk.get("score"), "risk_band": risk.get("band"),
            "risk_model_version": risk.get("model_version")}


def compare_assessments(aid_a: str, aid_b: str) -> dict:
    """Compare two stored assessments of the same project.

    Returns {"baseline", "comparison", "swapped", "same_project",
    "risk_models", "risk_scores_comparable", "risk_model_warning",
    "introduced", "resolved", "not_observed", "severity_changed",
    "risk_changed", "applicability_changed", "reachability_changed",
    "remediation_changed", "scanner_coverage"}. Raises KeyError for
    an unknown id, ValueError for same-id or different-project pairs.
    Remediation changes come from the finding_history projection's
    append-only event histories in the (baseline, comparison] time
    window — the live overlay would erase the difference, since it
    applies the current state to both snapshots."""
    if aid_a == aid_b:
        raise ValueError("cannot compare an assessment with itself")
    conn = connect()
    try:
        rows = {}
        for aid in (aid_a, aid_b):
            row = conn.execute(
                "SELECT data_json, project_id FROM assessments WHERE id=?",
                (aid,)).fetchone()
            if not row:
                raise KeyError(aid)
            rows[aid] = (json.loads(row["data_json"]), row["project_id"])
        data_a, pid_a = rows[aid_a]
        data_b, pid_b = rows[aid_b]
        if pid_a != pid_b or not pid_a:
            raise ValueError("assessments belong to different projects")
        # Order by created_at: the earlier is the baseline. A reversed
        # request is swapped, not rejected, and the response says so.
        swapped = data_b["created_at"] < data_a["created_at"]
        if swapped:
            data_a, data_b = data_b, data_a

        def summary(d: dict) -> dict:
            s = d.get("summary") or {}
            return {"id": d["id"], "project_name": d.get("project_name"),
                    "target": d.get("target"), "created_at": d.get("created_at"),
                    "total": s.get("total", len(d.get("findings") or [])),
                    "by_severity": s.get("by_severity") or {},
                    "by_risk_band": s.get("by_risk_band") or {},
                    "scanner_status": d.get("scanner_status") or {},
                    "incomplete_scanners": d.get("incomplete_scanners") or [],
                    "scan_mode": d.get("scan_mode"),
                    "previous_assessment_id": d.get("previous_assessment_id"),
                    "lifecycle_summary": d.get("lifecycle_summary") or {}}

        findings_a = { _finding_key(f): f for f in data_a.get("findings") or []}
        findings_b = { _finding_key(f): f for f in data_b.get("findings") or []}
        resolved_ids_b = {_finding_key(f) for f in data_b.get("resolved") or []}
        status_b = data_b.get("scanner_status") or {}
        scan_mode_b = data_b.get("scan_mode") or "full"

        introduced = [_compare_finding_brief(findings_b[k])
                      for k in findings_b if k not in findings_a]
        resolved, not_observed = [], []
        for k, f in findings_a.items():
            if k in findings_b:
                continue
            # F2 (Phase 8 review): coverage is over EVERY contributing
            # scanner (_compare_sources), not just the canonical's
            # single source_scanner — the CLI resolves a canonical
            # only when no member is a coverage gap (PD-13).
            srcs = _compare_sources(f)
            uncovered = [s for s in srcs if status_b.get(s) != "ok"]
            covered = (k in resolved_ids_b
                       or (srcs and scan_mode_b == "full" and not uncovered))
            brief = _compare_finding_brief(f)
            if covered:
                resolved.append({**brief,
                                 "resolved_by_history": k in resolved_ids_b})
            else:
                if scan_mode_b != "full":
                    reason = ("later scan was incremental/scoped "
                              f"({scan_mode_b}), so absence is not "
                              "evidence of resolution")
                elif len(uncovered) == 1:
                    reason = (f"scanner {uncovered[0]!r} did not complete in "
                              f"the later scan (status: "
                              f"{status_b.get(uncovered[0]) or 'not run'})")
                elif uncovered:
                    parts = ", ".join(
                        f"{s} ({status_b.get(s) or 'not run'})"
                        for s in uncovered)
                    reason = ("contributing scanners did not complete "
                              f"in the later scan: {parts}")
                else:
                    reason = "later scan had no coverage of this finding's source"
                not_observed.append({**brief, "reason": reason})
        severity_changed, risk_changed = [], []
        applicability_changed, reachability_changed = [], []
        for k in findings_a:
            if k not in findings_b:
                continue
            fa, fb = findings_a[k], findings_b[k]
            if fa.get("severity") != fb.get("severity"):
                severity_changed.append({
                    **_compare_finding_brief(fb),
                    "severity_before": fa.get("severity"),
                    "severity_after": fb.get("severity")})
            ra, rb = fa.get("risk") or {}, fb.get("risk") or {}
            if ra and rb and ra.get("model_version") == rb.get("model_version"):
                if ra.get("score") != rb.get("score") or ra.get("band") != rb.get("band"):
                    risk_changed.append({
                        **_compare_finding_brief(fb),
                        "risk_before": {"score": ra.get("score"), "band": ra.get("band")},
                        "risk_after": {"score": rb.get("score"), "band": rb.get("band")},
                        "risk_model_version": ra.get("model_version")})
            app_a = (ra.get("applicability") or {}).get("status")
            app_b = (rb.get("applicability") or {}).get("status")
            if app_a != app_b:
                applicability_changed.append({
                    **_compare_finding_brief(fb),
                    "applicability_before": app_a, "applicability_after": app_b})
            reach_a = (ra.get("reachability") or {}).get("status")
            reach_b = (rb.get("reachability") or {}).get("status")
            if reach_a != reach_b:
                reachability_changed.append({
                    **_compare_finding_brief(fb),
                    "reachability_before": reach_a, "reachability_after": reach_b})
        versions_a = _risk_versions(data_a.get("findings") or [])
        versions_b = _risk_versions(data_b.get("findings") or [])
        comparable = bool(versions_a) and versions_a == versions_b
        warning = None
        if not versions_a or not versions_b:
            warning = ("Risk comparison unavailable: one assessment "
                       "predates the risk engine and carries no risk "
                       "model version.")
        elif versions_a != versions_b:
            warning = ("Risk scores are NOT comparable: the baseline "
                       f"assessment used {versions_a} and the later "
                       f"assessment used {versions_b}. Scores from "
                       "different risk-model versions must never be "
                       "compared as if equivalent.")
        if not comparable:
            risk_changed = []
        # Remediation changes in (baseline.created_at, later.created_at].
        remediation_changed = []
        titles = {**{k: f.get("title") for k, f in findings_a.items()},
                  **{k: f.get("title") for k, f in findings_b.items()}}
        for r in conn.execute(
                "SELECT finding_id, remediation_state_history FROM finding_history"
                " WHERE project_id=? AND remediation_state_history IS NOT NULL",
                (pid_a,)).fetchall():
            try:
                events = json.loads(r["remediation_state_history"])
            except Exception:
                continue
            if not isinstance(events, list):
                continue
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                at = ev.get("at") or ""
                if data_a.get("created_at", "") < at <= data_b.get("created_at", ""):
                    remediation_changed.append({
                        "finding_id": r["finding_id"],
                        "title": titles.get(r["finding_id"]),
                        "from_state": ev.get("from_state"),
                        "to_state": ev.get("to_state"), "at": at,
                        "reason": ev.get("reason"),
                        "note": ev.get("note"),
                        "assessment_id": ev.get("assessment_id")})
        remediation_changed.sort(key=lambda e: (e["at"], e["finding_id"]))
        # Scanner coverage differences.
        coverage_diffs = []
        for name in sorted(set(status_b) | set(data_a.get("scanner_status") or {})):
            sa = (data_a.get("scanner_status") or {}).get(name)
            sb = status_b.get(name)
            if sa != sb:
                coverage_diffs.append({"scanner": name, "baseline": sa,
                                       "comparison": sb})
        return {
            "baseline": summary(data_a), "comparison": summary(data_b),
            "swapped": swapped, "same_project": True,
            "risk_models": {"baseline": versions_a, "comparison": versions_b},
            "risk_scores_comparable": comparable,
            "risk_model_warning": warning,
            "introduced": introduced, "resolved": resolved,
            "not_observed": not_observed,
            "severity_changed": severity_changed,
            "risk_changed": risk_changed,
            "applicability_changed": applicability_changed,
            "reachability_changed": reachability_changed,
            "remediation_changed": remediation_changed,
            "scanner_coverage": {
                "baseline": data_a.get("scanner_status") or {},
                "comparison": status_b,
                "incomplete_scanners_baseline": data_a.get("incomplete_scanners") or [],
                "incomplete_scanners_comparison": data_b.get("incomplete_scanners") or [],
                "differences": coverage_diffs},
        }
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
        q = ("SELECT project_id, finding_id, canonical_id, disposition, disposition_unrecoverable,"
             " remediation_state, remediation_state_updated_at, remediation_state_history,"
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
            # Phase 8 Milestone 1: a NULL recorded checksum is a
            # projection-only row ("unknown"), not a stale one -- only
            # a recorded, differing checksum proves staleness.
            stale_by_pid[pid] = any(
                c is not None and c != current for c in recorded)
    out = []
    for f in findings:
        f = dict(f)
        pid = f.pop("_project_id", None)
        # F3 (Phase 8 review): two scanners can produce identical L1
        # fingerprints, so one canonical's merged_from can list the
        # same member id twice (once per scanner). The member is one
        # finding, not two: display it once, first occurrence wins.
        # member_count, the Findings evidence expansion, FindingDetail
        # and the HTML "Merged from N" all count this list, so the
        # dedupe belongs here, on every read path. The stored
        # data_json is untouched; the finding's `sources` still
        # carries every contributing scanner.
        merged = f.get("merged_from")
        if isinstance(merged, list) and len(merged) > 1:
            seen_ids: set[str] = set()
            deduped: list = []
            for m in merged:
                mid = m.get("id") if isinstance(m, dict) else None
                if mid is None or mid not in seen_ids:
                    if mid is not None:
                        seen_ids.add(mid)
                    deduped.append(m)
            f["merged_from"] = deduped
        # Phase 5 Stage 7 (§7): join on the canonical id when present
        # (an old member id resolves through the alias table to its
        # canonical record, whose disposition is the live one);
        # fall back to the finding's own id. The snapshot id itself
        # is NOT rewritten here — get_finding does that for a
        # single-finding read (T-44); list / assessment views keep
        # snapshot ids and only the disposition is canonical-aware.
        canonical_id = f["id"]
        if pid:
            canonical_id = resolve_alias(conn, pid, f["id"])
            if canonical_id == f["id"] and f.get("canonical_id"):
                canonical_id = f["canonical_id"]
            if canonical_id != f["id"]:
                f["canonical_id"] = canonical_id
        rec = overlay.get((pid, canonical_id)) if pid else None
        if rec is None:
            rec = overlay.get((pid, f["id"])) if pid else None
        if rec is not None and rec["disposition"]:
            f["status"] = rec["disposition"]
        f["disposition"] = f.get("status") or "open"
        if rec is not None and rec["disposition_unrecoverable"]:
            f["disposition_unrecoverable"] = True
        # Phase 6 Stage 7: overlay the live remediation state from
        # the projection (same place, same join). Old snapshots are
        # never rewritten; only the overlay carries live state. A
        # finding with no projection row, or a pre-Phase-6 row, reads
        # back as not_started / None — the same default the CLI
        # applies to old history.json records.
        if rec is not None and rec["remediation_state"]:
            f["remediation_state"] = rec["remediation_state"]
            f["remediation_state_updated_at"] = \
                rec["remediation_state_updated_at"]
        else:
            f["remediation_state"] = "not_started"
            f["remediation_state_updated_at"] = None
        # Phase 8 Milestone 4: the append-only remediation-state
        # history (events) travels with the overlay so FindingDetail
        # can show it without a second endpoint. A missing / corrupt
        # stored value reads back as [] — never a fabricated event.
        _hist_raw = rec["remediation_state_history"] if rec is not None else None
        try:
            _hist = json.loads(_hist_raw) if _hist_raw else []
        except Exception:
            _hist = []
        f["remediation_state_history"] = _hist if isinstance(_hist, list) else []
        f["projection_stale"] = bool(pid and stale_by_pid.get(pid, False))
        out.append(f)
    return out


def list_findings(assessment_id: str | None = None, severity: str | None = None) -> list[dict]:
    conn = connect()
    try:
        # §14g: order by created_at (chronological), assessment_id as a
        # deterministic tiebreak -- NOT by random-hex assessment_id.
        # F1 (Phase 8 review): rows stored from an assessment's
        # `resolved` array (lifecycle 'resolved') are not live
        # findings — excluding them here keeps this list in agreement
        # with the assessment's own findings array (and with the
        # paged query, which drops a canonical whose latest row is
        # resolved). NULL lifecycle (pre-Phase-5 rows) counts as live.
        q = ("SELECT f.data_json, f.assessment_id, a.project_id AS _project_id"
             " FROM findings f JOIN assessments a ON a.id = f.assessment_id")
        cond, params = ["(f.lifecycle IS NULL OR f.lifecycle != 'resolved')"], []
        if assessment_id:
            cond.append("f.assessment_id=?"); params.append(assessment_id)
        if severity:
            cond.append("f.severity=?"); params.append(severity)
        q += " WHERE " + " AND ".join(cond)
        q += " ORDER BY a.created_at ASC, f.assessment_id ASC, f.finding_id ASC"
        raw = [{"assessment_id": r["assessment_id"], "_project_id": r["_project_id"],
                **json.loads(r["data_json"])}
               for r in conn.execute(q, params).fetchall()]
        return _overlay_dispositions(conn, raw)
    finally:
        conn.close()


# --- Phase 8 Milestone 4: server-side findings query ------------------------
# All filtering / sorting / pagination happens in SQL. The browser
# never receives more than one page, and the total is the count of
# canonical groups (not rows) so the UI's "N findings" is honest.

_QUERY_SEVERITIES = ("critical", "high", "medium", "low", "info")
_QUERY_RISK_BANDS = ("critical", "high", "medium", "low", "minimal", "unassessed")
_QUERY_APPLICABILITY = ("applicable", "not_applicable_in_config", "unknown")
_QUERY_REACHABILITY = ("proven", "unproven", "unreachable")
_QUERY_SORTS = ("severity", "risk_score", "risk_band", "title", "created_at")
_SEVERITY_RANK = ("CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                  "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END")


def _like_escaped(term: str) -> str:
    """Escape LIKE wildcards so a search term is literal text."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def query_findings(*, assessment_id: str | None = None,
                   severity: str | None = None,
                   risk_band: str | None = None,
                   scanner: str | None = None,
                   category: str | None = None,
                   applicability: str | None = None,
                   reachability: str | None = None,
                   remediation_state: str | None = None,
                   q: str | None = None,
                   sort_by: str = "severity", sort_dir: str = "asc",
                   page: int = 1, page_size: int = 20) -> dict:
    """Server-side findings query (Phase 8 Milestone 4).

    Returns {"items", "total", "page", "page_size", "total_pages",
    "by_severity", "by_risk_band"}. ``items`` is one row per
    CANONICAL finding per project: rows sharing a canonical id are
    grouped (``PARTITION BY project_id, canonical_id``) and only the
    latest assessment's row is kept, with ``assessments_seen`` (how
    many stored assessments contain this canonical) and
    ``member_count`` (merged_from members, 1 when unmerged) attached.
    A canonical whose latest row is a ``resolved`` row (stored from
    an assessment's ``resolved`` array) is NOT a live finding and the
    group is dropped — resolved findings are visible through the
    assessment's lifecycle section and through comparison, never as
    live rows on the Findings page (F1, Phase 8 review).
    When ``assessment_id`` is given the grouping is by finding id
    instead, so one assessment's rows are shown exactly as stored
    (a pre-merge assessment's member rows are historical snapshot
    rows, not duplicates to collapse — the representative of a
    collapsed group would be an arbitrary member row without
    merged_from), except that the assessment's own ``resolved`` rows
    are likewise excluded, so the listing agrees with the
    assessment's findings array. The representative row's ``data_json`` already carries
    ``merged_from`` / ``severities_by_source`` / ``risk`` verbatim,
    so no member evidence is lost by grouping. Filters apply to the
    representative row (its stored columns / its risk JSON /
    its live remediation state from finding_history); the total and
    the facet counts are computed over the same filtered, deduped
    set as the page. ``risk_band="unassessed"`` matches findings
    with no risk assessment (NULL risk_band); applicability /
    reachability "unknown" likewise matches a missing risk field.
    Raises ValueError on an invalid enum / sort / page value (the
    endpoint turns it into a 400)."""
    if severity is not None and severity not in _QUERY_SEVERITIES:
        raise ValueError(f"invalid severity: {severity!r}")
    if risk_band is not None and risk_band not in _QUERY_RISK_BANDS:
        raise ValueError(f"invalid risk_band: {risk_band!r}")
    if applicability is not None and applicability not in _QUERY_APPLICABILITY:
        raise ValueError(f"invalid applicability: {applicability!r}")
    if reachability is not None and reachability not in _QUERY_REACHABILITY:
        raise ValueError(f"invalid reachability: {reachability!r}")
    if remediation_state is not None:
        if remediation_state not in _history().REMEDIATION_STATES:
            raise ValueError(f"invalid remediation_state: {remediation_state!r}")
    if sort_by not in _QUERY_SORTS:
        raise ValueError(f"invalid sort_by: {sort_by!r}")
    if sort_dir not in ("asc", "desc"):
        raise ValueError(f"invalid sort_dir: {sort_dir!r}")
    if page < 1:
        raise ValueError("page must be >= 1")
    if page_size < 1 or page_size > 100:
        raise ValueError("page_size must be between 1 and 100")

    conn = connect()
    try:
        cond, params = [], []
        if assessment_id:
            cond.append("f.assessment_id=?"); params.append(assessment_id)
        if severity:
            cond.append("f.severity=?"); params.append(severity)
        if risk_band:
            if risk_band == "unassessed":
                cond.append("f.risk_band IS NULL")
            else:
                cond.append("f.risk_band=?"); params.append(risk_band)
        if scanner:
            cond.append("f.source_scanner=?"); params.append(scanner)
        if category:
            cond.append("f.category=?"); params.append(category)
        if applicability:
            expr = "json_extract(f.data_json, '$.risk.applicability.status')"
            if applicability == "unknown":
                cond.append(f"({expr} IS NULL OR {expr}=?)")
            else:
                cond.append(f"{expr}=?")
            params.append(applicability)
        if reachability:
            expr = "json_extract(f.data_json, '$.risk.reachability.status')"
            if reachability == "unknown":
                cond.append(f"({expr} IS NULL OR {expr}=?)")
            else:
                cond.append(f"{expr}=?")
            params.append(reachability)
        if q:
            pat = f"%{_like_escaped(q)}%"
            cond.append("(f.title LIKE ? ESCAPE '\\' OR f.rule_id LIKE ? ESCAPE '\\'"
                        " OR f.asset LIKE ? ESCAPE '\\' OR f.category LIKE ? ESCAPE '\\'"
                        " OR f.finding_id LIKE ? ESCAPE '\\' OR f.canonical_id LIKE ? ESCAPE '\\'"
                        " OR json_extract(f.data_json, '$.description') LIKE ? ESCAPE '\\')")
            params.extend([pat] * 7)
        where = (" WHERE " + " AND ".join(cond)) if cond else ""
        # The live remediation state lives in finding_history, keyed
        # by canonical id (falling back to the member id for rows
        # whose history predates canonicalisation). It is a scalar
        # subquery so the join can never duplicate a findings row.
        # Two CTEs: `raw` computes the canonical key once; `base`
        # adds the state via two scalar subqueries (canonical row
        # first, member row as fallback) — a scalar subquery over the
        # findings table itself cannot reference f.finding_id when
        # the outer SELECT list also projects it (SQLite: "no such
        # column: f.finding_id"), and an ORDER BY inside a scalar
        # subquery cannot correlate on an outer column either, so the
        # preference is expressed with COALESCE, not ORDER BY.
        rem_expr = (
            "COALESCE("
            "(SELECT fh.remediation_state FROM finding_history fh"
            " WHERE fh.project_id=_project_id AND fh.finding_id=_canon LIMIT 1),"
            "(SELECT fh.remediation_state FROM finding_history fh"
            " WHERE fh.project_id=_project_id AND fh.finding_id=_fid LIMIT 1))")
        # Assessment-scoped: partition by finding id (rows shown
        # exactly as stored); otherwise partition by canonical id.
        # The ROW_NUMBER tiebreak ends on _fid so the representative
        # is deterministic even when two rows share a created_at.
        # assessments_seen is a plain grouped aggregate (SQLite does
        # not support DISTINCT inside a window function): when
        # assessment-scoped every row is seen in exactly 1 assessment.
        partition = ("PARTITION BY base._project_id, base._fid" if assessment_id
                     else "PARTITION BY base._project_id, base._canon")
        seen_cte = (
            " seen AS (SELECT _project_id, _canon, 1 AS _seen FROM base"
            " GROUP BY _project_id, _canon)," if assessment_id else
            " seen AS (SELECT _project_id, _canon,"
            " COUNT(DISTINCT assessment_id) AS _seen FROM base"
            " GROUP BY _project_id, _canon),")
        base = (
            "WITH raw AS ("
            " SELECT f.data_json, f.assessment_id, a.created_at AS _created_at,"
            " a.project_id AS _project_id, f.finding_id AS _fid, f.severity,"
            " f.risk_score, f.risk_band, f.title, f.lifecycle,"
            " COALESCE(NULLIF(f.canonical_id,''), f.finding_id) AS _canon"
            " FROM findings f JOIN assessments a ON a.id = f.assessment_id"
            f"{where}),"
            " base AS (SELECT *,"
            f" {rem_expr} AS _rem_state FROM raw),"
            + seen_cte +
            " ranked AS ("
            f" SELECT base.*, seen._seen, ROW_NUMBER() OVER ({partition}"
            " ORDER BY _created_at DESC, assessment_id DESC, _fid ASC) AS _rn"
            " FROM base JOIN seen ON seen._project_id = base._project_id"
            " AND seen._canon = base._canon),"
            # F1 (Phase 8 review): a canonical whose LATEST row is a
            # `resolved` row (stored from an assessment's `resolved`
            # array) is a resolved finding, not a live one — the group
            # is dropped, not shown via an older live row. The filter
            # is on the representative row only, after ranking: a
            # finding live in the latest assessment stays even if an
            # older assessment resolved it and it later reappeared.
            # NULL lifecycle (pre-Phase-5 rows) counts as live.
            " deduped AS (SELECT * FROM ranked WHERE _rn = 1"
            " AND (lifecycle IS NULL OR lifecycle <> 'resolved')"
            + (" AND _rem_state = ?" if remediation_state else "")
            + ")"
        )
        qparams = list(params)
        if remediation_state:
            qparams.append(remediation_state)
        total = conn.execute(
            base + " SELECT COUNT(*) FROM deduped", qparams).fetchone()[0]
        by_severity = {s: 0 for s in _QUERY_SEVERITIES}
        for r in conn.execute(
                base + " SELECT severity, COUNT(*) FROM deduped"
                " GROUP BY severity", qparams).fetchall():
            if r[0] in by_severity:
                by_severity[r[0]] = r[1]
        by_risk_band = {b: 0 for b in _QUERY_RISK_BANDS}
        for r in conn.execute(
                base + " SELECT COALESCE(risk_band, 'unassessed'), COUNT(*)"
                " FROM deduped GROUP BY risk_band", qparams).fetchall():
            if r[0] in by_risk_band:
                by_risk_band[r[0]] = r[1]
        # Stable sort: the requested key, then canonical id, then
        # assessment id — two rows never swap order between pages.
        direction = "ASC" if sort_dir == "asc" else "DESC"
        if sort_by == "severity":
            order = f"ORDER BY {_SEVERITY_RANK.replace('f.severity', 'severity')} {direction}"
        elif sort_by == "risk_score":
            order = f"ORDER BY (risk_score IS NULL) ASC, risk_score {direction}"
        elif sort_by == "risk_band":
            order = (f"ORDER BY (risk_band IS NULL) ASC, CASE risk_band WHEN 'critical' THEN 0"
                     f" WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END {direction}")
        elif sort_by == "title":
            order = f"ORDER BY title COLLATE NOCASE {direction}"
        else:  # created_at
            order = f"ORDER BY _created_at {direction}"
        order += ", _canon ASC, assessment_id ASC"
        offset = (page - 1) * page_size
        rows = conn.execute(
            base + f" SELECT * FROM deduped {order} LIMIT ? OFFSET ?",
            qparams + [page_size, offset]).fetchall()
        raw = [{"assessment_id": r["assessment_id"], "_project_id": r["_project_id"],
                "_assessments_seen": r["_seen"],
                **json.loads(r["data_json"])} for r in rows]
        items = _overlay_dispositions(conn, raw)
        for item in items:
            item["assessments_seen"] = item.pop("_assessments_seen", 1)
            merged = item.get("merged_from") or []
            item["member_count"] = len(merged) if merged else 1
        total_pages = (total + page_size - 1) // page_size if total else 0
        return {"items": items, "total": total, "page": page,
                "page_size": page_size, "total_pages": total_pages,
                "by_severity": by_severity, "by_risk_band": by_risk_band}
    finally:
        conn.close()


def get_finding(assessment_id: str, finding_id: str) -> dict | None:
    """Single-finding read (T-44, PD-14/§4.1a): an old member id
    resolves through the alias map to the canonical finding — the
    returned dict has finding_id (``id``) = the canonical id and
    ``resolved_from`` = the old id that was addressed. 404 (None)
    only if neither the old id nor any canonical id exists. Lookup
    order: the canonical row in the named assessment first, then the
    canonical row in any assessment of the same project (latest
    first — an old assessment has no canonical row, its snapshot
    predates the merge), then the addressed row itself, returned
    with its id rewritten to the canonical id and the canonical
    disposition overlaid (last resort, when no canonical row exists
    anywhere yet). A direct canonical id is a plain lookup."""
    conn = connect()
    try:
        proj_row = conn.execute(
            "SELECT project_id FROM assessments WHERE id=?",
            (assessment_id,)).fetchone()
        project_id = proj_row["project_id"] if proj_row else None
        canonical_id = resolve_alias(conn, project_id, finding_id) \
            if project_id else finding_id

        def _fetch(aid: str, fid: str):
            return conn.execute(
                "SELECT f.data_json, a.project_id AS _project_id FROM findings f"
                " JOIN assessments a ON a.id = f.assessment_id"
                " WHERE f.assessment_id=? AND f.finding_id=?",
                (aid, fid)).fetchone()

        def _overlay_one(row) -> dict:
            raw = [{"_project_id": row["_project_id"],
                    **json.loads(row["data_json"])}]
            return _overlay_dispositions(conn, raw)[0]

        if canonical_id != finding_id:
            row = _fetch(assessment_id, canonical_id)
            if row is None and project_id:
                row = conn.execute(
                    "SELECT f.data_json, a.project_id AS _project_id FROM findings f"
                    " JOIN assessments a ON a.id = f.assessment_id"
                    " WHERE a.project_id=? AND f.finding_id=?"
                    " ORDER BY a.created_at DESC, f.assessment_id DESC LIMIT 1",
                    (project_id, canonical_id)).fetchone()
            if row is not None:
                out = _overlay_one(row)
                out["resolved_from"] = finding_id
                return out
            row = _fetch(assessment_id, finding_id)
            if row is not None:
                out = _overlay_one(row)
                out["id"] = canonical_id
                out["resolved_from"] = finding_id
                return out
            return None
        row = _fetch(assessment_id, finding_id)
        if not row:
            return None
        return _overlay_one(row)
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


def _stored_assessments_for_project(conn: sqlite3.Connection,
                                     project_id: str) -> list[dict]:
    """Stored assessment rows for a project in created_at order, each
    with its parsed data_json. A row whose data_json does not parse is
    skipped (logged): one corrupt stored row must not wedge the
    consistency check or a repair."""
    out: list[dict] = []
    for row in conn.execute(
            "SELECT id, created_at, data_json FROM assessments"
            " WHERE project_id=? ORDER BY created_at ASC, id ASC",
            (project_id,)).fetchall():
        try:
            data = json.loads(row["data_json"])
        except Exception:
            logger.warning(
                "consistency check: stored assessment %s has unparseable"
                " data_json; skipped", row["id"])
            continue
        if isinstance(data, dict):
            out.append({"id": row["id"], "created_at": row["created_at"],
                        "data": data})
    return out


def _unmerged_assessments(conn: sqlite3.Connection, project_id: str,
                          history: dict) -> list[dict]:
    """Phase 8 Milestone 1: stored assessments with >= 1 finding
    (findings + resolved arrays) that history.json does not know
    about -- the signature of an import interrupted after the
    assessment rows committed but before the history merge ran, or of
    a merge skipped because history.json was corrupt at import time.
    A finding counts as known when its id, or the id it resolves to
    through either alias map, is a history key. Returns the assessment
    dicts in created_at order (the merge order), each annotated with
    its `missing_finding_ids`."""
    history_mod = _history()
    hist_findings = history.get("findings") or {}
    db_aliases = _alias_map_for_project(conn, project_id)

    def _known(fid: str) -> bool:
        if fid in hist_findings:
            return True
        canonical = history_mod.resolve_canonical_id(history, fid)
        if canonical != fid and canonical in hist_findings:
            return True
        current = fid
        seen: set[str] = set()
        while current in db_aliases and current not in seen:
            seen.add(current)
            current = db_aliases[current]
            if current in hist_findings:
                return True
        return False

    unmerged: list[dict] = []
    for assessment in _stored_assessments_for_project(conn, project_id):
        data = assessment["data"]
        missing = sorted({f["id"] for key in ("findings", "resolved")
                          for f in data.get(key) or []
                          if isinstance(f, dict) and f.get("id")
                          and not _known(f["id"])})
        if missing:
            assessment["missing_finding_ids"] = missing
            unmerged.append(assessment)
    return unmerged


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
    # Phase 5 Stage 7 (§6 item 7): resolve aliases before comparing.
    # A superseded member record's disposition lives on its canonical
    # record now, so it is checked for *existence* only — via its own
    # projection row or via the canonical row — never compared field
    # by field against the canonical row (that would report every
    # migrated finding as mismatched). A non-superseded record is
    # compared as before, against its own row (or, if it is addressed
    # only by an alias, the canonical row). The DB alias table is a
    # second alias source alongside history.json's id_aliases.
    db_aliases = _alias_map_for_project(conn, project_id)

    def _resolve(fid: str) -> str:
        canonical = history_mod.resolve_canonical_id(history, fid)
        if canonical != fid:
            return canonical
        current = fid
        seen: set[str] = set()
        while current in db_aliases and current not in seen:
            seen.add(current)
            current = db_aliases[current]
        return current

    for fid, rec in hist_findings.items():
        canonical_id = _resolve(fid)
        is_superseded = bool(rec.get("superseded_by")) or canonical_id != fid
        row = by_id.get(fid) or by_id.get(canonical_id)
        if row is None:
            mismatches.append({"finding_id": fid, "field": "missing_in_sqlite",
                               "history_value": rec.get("disposition"),
                               "sqlite_value": None})
            continue
        if is_superseded:
            # Existence via alias is enough; the disposition lives on
            # the canonical record, which is compared in its own turn.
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
        if fid not in hist_findings and _resolve(fid) not in hist_findings:
            mismatches.append({"finding_id": fid, "field": "missing_in_history",
                               "history_value": None,
                               "sqlite_value": row["disposition"]})
    # Phase 8 Milestone 1: assessment coverage. A stored assessment
    # whose findings history.json does not know about proves an import
    # interrupted after the assessment rows committed but before the
    # history merge ran -- a state the history-vs-projection comparison
    # above cannot see, because both sides agree with each other while
    # the assessment's findings are missing from both.
    for assessment in _unmerged_assessments(conn, project_id, history):
        for fid in assessment["missing_finding_ids"]:
            mismatches.append({"finding_id": fid,
                               "field": "assessment_not_merged",
                               "history_value": None,
                               "sqlite_value": assessment["id"]})
    if hist_findings:
        # A NULL recorded checksum is a projection-only row (no
        # authoritative checksum was ever recorded for it); it means
        # "unknown", not "stale", and must not by itself report a
        # checksum mismatch -- the orphan is already reported above
        # as missing_in_history. Only a recorded, differing checksum
        # proves a crash between the authoritative write and the
        # projection update.
        bad = sorted({r["history_checksum"] for r in rows
                      if r["history_checksum"] is not None
                      and r["history_checksum"] != current_checksum})
        if not rows or bad:
            mismatches.append({"finding_id": None, "field": "history_checksum",
                               "history_value": current_checksum,
                               "sqlite_value": bad[0] if len(bad) == 1 else (bad or None)})
    return {"consistent": not mismatches, "mismatches": mismatches}


def repair_history_projection(conn: sqlite3.Connection, project_id: str,
                              history: dict, root) -> dict:
    """Repair by re-deriving the SQLite finding_history rows from
    history.json (history.json always wins; never the reverse). Removes
    projection rows for the project that have no history record, then
    upserts every history finding with the current checksum. Does NOT
    commit -- the caller owns the transaction.

    Phase 8 Milestone 1: before re-deriving, any stored assessment
    whose findings history.json does not know about is re-merged into
    history.json with the import-time merge (_merge_assessment_into_history)
    -- the same merge a successful import would have run, under the same
    rules (a snapshot never sources a disposition, a remediation state,
    or a risk assessment). Without this step a repair could never
    converge: the projection would be re-derived from a history that is
    itself missing the assessment's findings. The re-merge only ever
    adds lifecycle / last_seen knowledge; human state is never
    overwritten by snapshot data, and no assessment history is
    fabricated -- the merged rows come from stored assessment records.
    `root` is the project directory; the caller MUST hold the history
    lock (the endpoint does) because save_history rewrites history.json.
    Returns a report of what the repair did."""
    history_mod = _history()
    # Step 1 (Phase 8): re-merge unmerged stored assessments into the
    # authoritative history, in created_at order. Only when root is
    # given (the endpoint always passes it); without a root there is
    # nowhere to save the merged history, so this step is skipped and
    # the report says so.
    assessments_remerged: list[str] = []
    history_changed = False
    if root is not None:
        db_aliases = _alias_map_for_project(conn, project_id)
        for assessment in _unmerged_assessments(conn, project_id, history):
            if _merge_assessment_into_history(
                    history, assessment["data"], db_aliases=db_aliases):
                history_changed = True
            assessments_remerged.append(assessment["id"])
        if history_changed:
            history_mod.save_history(Path(root), history)
    checksum = history.get("checksum") or history_mod.compute_checksum(
        history.get("findings") or {})
    keep = set((history.get("findings") or {}).keys())
    # Phase 5 Stage 7 (§6 item 7): alias-aware deletion. A projection
    # row whose id resolves (history.json id_aliases or the DB alias
    # table) to a history record is a migrated row — an old member id,
    # or an old canonical id after a re-key — and must NOT be deleted
    # even though its exact id is not a history key. Only rows that
    # resolve to nothing in history are removed. The upsert below
    # then re-derives every history record (canonical and superseded
    # members alike) with the current checksum, and the alias table
    # is re-synced from the authoritative map.
    db_aliases = _alias_map_for_project(conn, project_id)

    def _resolve(fid: str) -> str:
        canonical = history_mod.resolve_canonical_id(history, fid)
        if canonical != fid:
            return canonical
        current = fid
        seen: set[str] = set()
        while current in db_aliases and current not in seen:
            seen.add(current)
            current = db_aliases[current]
        return current

    existing = [r["finding_id"] for r in conn.execute(
        "SELECT finding_id FROM finding_history WHERE project_id=?",
        (project_id,)).fetchall()]
    orphan_rows_removed = 0
    for fid in existing:
        if fid not in keep and _resolve(fid) not in keep:
            conn.execute(
                "DELETE FROM finding_history WHERE project_id=? AND finding_id=?",
                (project_id, fid))
            orphan_rows_removed += 1
    write_history_projection(conn, project_id, history, checksum)
    _sync_aliases(conn, project_id, history.get("id_aliases") or {})
    return {"assessments_remerged": assessments_remerged,
            "history_changed": history_changed,
            "history_remerge_skipped": root is None,
            "orphan_rows_removed": orphan_rows_removed,
            "projection_rows_rederived": len(keep)}
