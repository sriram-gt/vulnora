"""Phase 4 finding history — `.vulnora/history.json` (audit §5.2, §14a/§14c).

Authoritative CLI-side store for per-finding lifecycle and human
disposition, keyed by (project_id, finding_id). All read-modify-write
cycles go through the ONE stable lock file `.vulnora/history.lock`
(`acquire_history_lock`); locking `history.json` itself is FORBIDDEN —
`os.replace` changes its inode, so two writers locking the history file
could hold locks on different inodes and proceed concurrently.

Interface is FIXED (a parallel server stream imports this module):
project_id_for, history_path, history_lock_path, acquire_history_lock,
compute_checksum, new_history, load_history, save_history,
backfill_history, recover_history, apply_scan, acknowledge_recovery.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .normalize import Confidence, Finding, Provenance, Severity
from .privacy import redact_finding_dict
from .store import list_assessments

PROJECT_ID_NAMESPACE = "vulnora-project-v1"
HISTORY_FORMAT_VERSION = 1

# Dispositions a snapshot may carry that count as "usable" when rebuilding
# history. "unknown" is usable too: it means the disposition was already
# unrecoverable at that scan time, and restoring it verbatim (with the
# flag) is faithful — it is never silently reset to "open".
_USABLE_DISPOSITIONS = frozenset(
    {"open", "acknowledged", "false-positive", "resolved", "unknown"})
_HUMAN_DISPOSITIONS = frozenset(
    {"open", "acknowledged", "false-positive", "resolved"})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def project_id_for(root: Path) -> str:
    """D1: sha256("vulnora-project-v1|repository|" + resolved abs path)."""
    raw = f"{PROJECT_ID_NAMESPACE}|repository|{Path(root).resolve()}"
    return hashlib.sha256(raw.encode()).hexdigest()


def history_path(root: Path) -> Path:
    return Path(root) / ".vulnora" / "history.json"


def history_lock_path(root: Path) -> Path:
    return Path(root) / ".vulnora" / "history.lock"


@contextmanager
def acquire_history_lock(project_root: Path):
    """Hold an exclusive flock on the stable `.vulnora/history.lock`.

    The lock file is created once (open "a+", never replaced, never
    deleted) and its inode never changes, so mutual exclusion holds
    across atomic `os.replace` of history.json. flock is released by
    the kernel on process death; the file's mere existence never blocks
    a later writer. NEVER lock history.json itself.
    """
    lock_path = history_lock_path(project_root)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    f = open(lock_path, "a+")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        finally:
            f.close()


def compute_checksum(findings: dict) -> str:
    """SHA-256 of the canonical JSON (sort_keys, compact separators) of
    the findings object. The checksum covers `findings` only."""
    canonical = json.dumps(findings, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def new_history(project_id: str) -> dict:
    return {
        "format_version": HISTORY_FORMAT_VERSION,
        "project_id": project_id,
        "assessment_type": "repository",
        "updated_at": _now(),
        "updated_by_assessment": None,
        "checksum": compute_checksum({}),
        "recovery_state": "ok",
        "recovery_warning": None,
        "unrecoverable_dispositions": [],
        "recovery_acknowledgements": [],
        "findings": {},
    }


def load_history(root: Path) -> tuple[dict | None, str]:
    """Load history.json. Caller MUST hold the history lock.

    Returns (history, status) with status in {"ok","missing","corrupt"}.
    "ok" only if the JSON parses, format_version == 1 (an unknown higher
    version is "corrupt" — fail closed, never rewrite), and the stored
    checksum matches compute_checksum(findings). Never raises for a
    corrupt file — the status carries it.
    """
    path = history_path(root)
    if not path.is_file():
        return None, "missing"
    try:
        raw = path.read_text()
        data = json.loads(raw)
    except Exception:
        return None, "corrupt"
    if not isinstance(data, dict):
        return None, "corrupt"
    if data.get("format_version") != HISTORY_FORMAT_VERSION:
        return None, "corrupt"
    findings = data.get("findings")
    if not isinstance(findings, dict):
        return None, "corrupt"
    if data.get("checksum") != compute_checksum(findings):
        return None, "corrupt"
    return data, "ok"


def save_history(root: Path, history: dict) -> None:
    """Atomically write history.json. Caller MUST hold the history lock.

    Sets updated_at=now, recomputes the checksum, re-redacts the payload
    (defence-in-depth, like save_assessment), writes a temp file in the
    same directory and os.replace()s it into place. Never writes in place.
    """
    # Re-redact the FINDINGS payload only (defence-in-depth, like
    # save_assessment): titles/excerpts must never persist a secret.
    # The header is NOT redacted — project_id and checksum are 64-hex
    # strings, and the generic high-entropy redaction pattern would
    # destroy them (a redacted project_id breaks D1 identity on the
    # next load).
    history["findings"] = redact_finding_dict(history.get("findings") or {})
    history["updated_at"] = _now()
    findings = history.get("findings") or {}
    history["checksum"] = compute_checksum(findings)
    path = history_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".history-{os.getpid()}-{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(history, indent=2, sort_keys=True))
    os.replace(tmp, path)


def _usable_disposition(rec: dict) -> str | None:
    """The disposition carried by one assessment snapshot entry, or None
    when the entry carries no usable disposition/status value."""
    for key in ("disposition", "status"):
        value = rec.get(key)
        if isinstance(value, str) and value in _USABLE_DISPOSITIONS:
            return value
    return None


# Scanners that can produce each finding class, verified against the
# parsers (cli/vulnora_cli/scanners.py): _parse_trivy emits dependency
# findings whose rule_id is a CVE/GHSA alias and secret findings whose
# rule_id is "jwt"; _parse_osv emits dependency findings whose rule_id
# is a CVE/GHSA alias; Gitleaks emits secret findings incl. "jwt".
_ALL_SCANNERS = ("gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check")


def reconstruct_sources(rec: dict, scanners_ran: list[str] | None = None) -> list[str]:
    """Conservative sources reconstruction for a snapshot record.

    Explicit `sources` (Phase-4-era records) win verbatim. Otherwise
    start from [source_scanner], then expand when the record is
    corroborated (a second scanner demonstrably produced it):
    CVE/GHSA dependency rules -> {trivy, osv-scanner}; rule "jwt" ->
    {gitleaks, trivy}; any other corroborated class -> the union of
    the scanners that ran in that assessment (a superset — never a
    guessed subset). The safe direction is ALWAYS a superset: extra
    sources only make resolution harder (they demand ok coverage),
    while a missing producer could let a finding resolve while that
    producer failed.
    """
    sources = rec.get("sources")
    if isinstance(sources, list) and sources:
        return sorted(set(sources))
    scanner = rec.get("source_scanner") or ""
    found: set[str] = {scanner} if scanner else set()
    confidence = rec.get("confidence")
    confidence = getattr(confidence, "value", confidence)
    if confidence == "corroborated":
        rule = rec.get("rule_id") or ""
        if rule.startswith(("CVE-", "GHSA-")):
            found |= {"trivy", "osv-scanner"}
        elif rule == "jwt":
            found |= {"gitleaks", "trivy"}
        elif scanners_ran:
            found |= set(scanners_ran)
        else:
            found |= set(_ALL_SCANNERS)
    return sorted(found)


def _record_from_snapshot(rec: dict, created_at: str, assessment_id: str,
                          unknown_when_unusable: bool = False,
                          scanners_ran: list[str] | None = None) -> dict:
    """One history record built from the newest snapshot entry for a finding.

    When unknown_when_unusable is set (corrupt-history recovery), an
    entry carrying no usable disposition gets disposition "unknown" with
    disposition_unrecoverable=True — it is never silently reset to
    "open". In plain backfill (missing history) the default is "open":
    pre-Phase-4 assessments never carried a non-open disposition, so
    nothing could have been lost. `sources` is reconstructed
    conservatively (see reconstruct_sources)."""
    disposition = _usable_disposition(rec)
    if disposition is None:
        disposition = "unknown" if unknown_when_unusable else "open"
    sources = reconstruct_sources(rec, scanners_ran)
    return {
        "first_seen": created_at,
        "last_seen": created_at,
        "lifecycle": "existing",
        "disposition": disposition,
        "disposition_unrecoverable": disposition == "unknown",
        "disposition_updated_at": None,
        "last_assessment_id": assessment_id,
        "resolved_at": None,
        "reappeared_count": 0,
        "coverage_gap": False,
        "possible_previous_id": None,
        "scanner": rec.get("source_scanner") or "",
        "sources": sorted(sources),
        "rule_id": rec.get("rule_id") or "",
        "asset": rec.get("asset") or "",
        "severity": rec.get("severity") or "medium",
        "title": rec.get("title") or "",
    }


def backfill_history(root: Path, project_id: str, assessments: list[dict],
                     unknown_when_unusable: bool = False) -> dict:
    """Correction B: rebuild history from assessment JSON snapshots.

    Groups findings by id across all assessments (observed `findings` +
    `resolved` arrays). Per id: first_seen = min created_at of the
    assessments containing it, last_seen = max created_at, lifecycle
    "existing", disposition from the LATEST assessment containing it if
    usable else "open", sources from the newest record (default
    [source_scanner]), last_assessment_id = id of the latest assessment,
    resolved_at None, reappeared_count 0, coverage_gap False,
    possible_previous_id None, scanner/rule_id/asset/severity/title from
    the newest record. Pre-Phase-4 timestamps are historical
    approximations (scan time, not true first observation). Returns a
    history dict (not yet saved).
    """
    history = new_history(project_id)
    # Per finding: list of (created_at, assessment_id, entry,
    # scanners_ran) sorted by created_at, so first = earliest,
    # last = latest. scanners_ran is the assessment's scanner_status
    # keys — the superset fallback for corroborated records whose
    # class is not in the reconstruction table.
    grouped: dict[str, list[tuple[str, str, dict, list[str]]]] = {}
    for assessment in assessments or []:
        created_at = assessment.get("created_at") or _now()
        aid = assessment.get("id") or ""
        scanners_ran = sorted((assessment.get("scanner_status") or {}).keys())
        for key in ("findings", "resolved"):
            for entry in assessment.get(key) or []:
                if not isinstance(entry, dict) or not entry.get("id"):
                    continue
                grouped.setdefault(entry["id"], []).append(
                    (created_at, aid, entry, scanners_ran))
    latest_overall: str | None = None
    latest_created = ""
    for fid, occurrences in grouped.items():
        occurrences.sort(key=lambda t: (t[0], t[1]))
        first_created = occurrences[0][0]
        last_created, last_aid, last_entry, last_scanners = occurrences[-1]
        record = _record_from_snapshot(last_entry, last_created, last_aid,
                                       unknown_when_unusable, last_scanners)
        # Sources are the UNION across all occurrences: the newest
        # record alone may name only one producer (pre-Phase-4 dedupe
        # discarded the co-producer list). Unioning can only widen,
        # never narrow — the safe direction for resolution.
        unioned: set[str] = set()
        for _, _, entry, occ_scanners in occurrences:
            unioned |= set(reconstruct_sources(entry, occ_scanners))
        record["sources"] = sorted(unioned)
        record["first_seen"] = first_created
        record["last_seen"] = last_created
        history["findings"][fid] = record
        if last_created >= latest_created:
            latest_created = last_created
            latest_overall = last_aid
    history["updated_by_assessment"] = latest_overall
    history["sources_repair_version"] = 1
    return history


def repair_backfilled_sources(root: Path, history: dict) -> bool:
    """One-time repair for histories backfilled before the conservative
    sources reconstruction: re-run the corrected backfill over the
    stored assessment JSONs and UNION the reconstructed sources into
    the existing records. Only widens `sources`; never touches
    disposition, lifecycle, first_seen/last_seen, or any other field.
    Returns True when any record changed. Sets the
    sources_repair_version marker so it runs once per project. Caller
    MUST hold the history lock (apply_scan does)."""
    if history.get("sources_repair_version") == 1:
        return False
    rebuilt = backfill_history(root, history.get("project_id") or "",
                               list_assessments(root))
    changed = False
    for fid, rec in (history.get("findings") or {}).items():
        fresh = (rebuilt.get("findings") or {}).get(fid)
        if fresh is None:
            continue
        widened = sorted(set(rec.get("sources") or [])
                         | set(fresh.get("sources") or []))
        if widened != sorted(rec.get("sources") or []):
            rec["sources"] = widened
            changed = True
    history["sources_repair_version"] = 1
    return changed


def recover_history(root: Path, project_id: str, assessments: list[dict]
                    ) -> tuple[dict, dict]:
    """Clarification C2: recover from a corrupt history.json.

    Caller MUST hold the history lock. Reads the corrupt history.json
    bytes; moves the file aside to history.json.corrupt.<iso-timestamp>
    (never delete/overwrite it); rebuilds via backfill_history; applies
    recovery state (recovery_state "recovered-partial", human-readable
    warning, recoverable dispositions restored verbatim from the latest
    snapshot, unrecoverable ones "unknown" + flag + listed). Saves the
    rebuilt history via save_history before returning.
    Returns (history, history_recovery) where history_recovery is
    {recovery_state, recovered_from, unrecoverable_dispositions,
    unrecovered_findings, warning}; recovered_from is the latest
    assessment id used or "none".
    """
    path = history_path(root)
    try:
        corrupt_bytes = path.read_bytes()
    except OSError:
        corrupt_bytes = b""
    # Preserve the exact corrupt bytes aside; the timestamp (with
    # microseconds) makes the name unique so a later recovery never
    # overwrites an earlier preserved copy. Never deleted, ever.
    stamp = datetime.now(timezone.utc).isoformat().replace(":", "-")
    corrupt_name = f"history.json.corrupt.{stamp}"
    corrupt_path = path.parent / corrupt_name
    n = 0
    while corrupt_path.exists():
        n += 1
        corrupt_path = path.parent / f"{corrupt_name}.{n}"
        corrupt_name = corrupt_path.name
    try:
        os.replace(path, corrupt_path)
    except FileNotFoundError:
        # The file vanished between read and move (concurrent recovery);
        # proceed with the rebuild — the bytes were already read.
        pass
    except OSError:
        # Any other failure (e.g. permissions): the corrupt file is
        # still in place. Do NOT proceed — saving the rebuild would
        # overwrite it and destroy the preserved evidence.
        raise
    try:
        history, recovery = _rebuild_after_corrupt_move(
            root, project_id, assessments, corrupt_bytes, corrupt_name)
    except Exception:
        # The rebuild could not be saved: restore the corrupt bytes so
        # the next scan takes the recovery path again instead of the
        # missing-history path (which would silently reset unrecoverable
        # dispositions to "open"). Never swallow the failure.
        if corrupt_bytes:
            try:
                path.write_bytes(corrupt_bytes)
            except OSError:
                pass
        raise
    return history, recovery


def _rebuild_after_corrupt_move(root: Path, project_id: str,
                                assessments: list[dict], corrupt_bytes: bytes,
                                corrupt_name: str) -> tuple[dict, dict]:
    """Rebuild + save history after the corrupt file was moved aside.
    Returns (history, history_recovery). Any failure here propagates
    to recover_history, which restores the corrupt bytes first."""
    history = backfill_history(root, project_id, assessments,
                               unknown_when_unusable=True)
    # Best-effort count of findings present in the corrupt file but in no
    # snapshot: parse the corrupt bytes as JSON; unparseable -> 0.
    unrecovered = 0
    corrupt_parseable = True
    try:
        corrupt_data = json.loads(corrupt_bytes.decode("utf-8", "replace"))
        corrupt_ids = set((corrupt_data or {}).get("findings") or {})
    except Exception:
        corrupt_parseable = False
        corrupt_ids = set()
    unrecovered = len(corrupt_ids - set(history["findings"]))
    unrecoverable = sorted(
        fid for fid, rec in history["findings"].items()
        if rec.get("disposition") == "unknown")
    recovered_from = history.get("updated_by_assessment") or "none"
    n_snapshots = len(assessments or [])
    warning = (
        f"history.json was corrupt (checksum invalid or unparseable) and was "
        f"preserved as {corrupt_name}; history was rebuilt from "
        f"{n_snapshots} assessment snapshot(s) "
        f"(latest: {recovered_from}). The rebuilt history is NOT fully "
        f"trustworthy: dispositions that could not be recovered from "
        f"snapshots are marked 'unknown' ({len(unrecoverable)} finding(s)); "
        f"{unrecovered} finding(s) present only in the corrupt file could "
        f"not be rebuilt"
        + ("" if corrupt_parseable else
           " (the corrupt file could not be parsed as JSON, so unrecovered "
           "findings could not be counted)")
        + ". Re-set unrecoverable dispositions explicitly with "
        f"'vulnora history acknowledge-recovery'."
    )
    history["recovery_state"] = "recovered-partial"
    history["recovery_warning"] = warning
    history["unrecoverable_dispositions"] = unrecoverable
    recovery = {
        "recovery_state": "recovered-partial",
        "recovered_from": recovered_from,
        "unrecoverable_dispositions": unrecoverable,
        "unrecovered_findings": unrecovered,
        "warning": warning,
    }
    save_history(root, history)
    return history, recovery


def _result_status(result) -> str:
    """ScannerResult.status, tolerating a plain dict in tests."""
    if isinstance(result, dict):
        return str(result.get("status", ""))
    return str(getattr(result, "status", "") or "")


def _has_coverage(record: dict, results: dict, wanted: set[str],
                  semgrep_targets: list[str] | None) -> bool:
    """§14e: a not-observed finding resolves ONLY if EVERY scanner in
    its recorded `sources` completed ok AND covered its asset.

    - scanner not in `wanted` -> no coverage (partial --scanners run)
    - results[s].status != "ok" -> no coverage (failed/timeout/
      invalid_output/unavailable/not_applicable)
    - scanner missing from results (e.g. vulnora-check not run) -> no coverage
    - semgrep ran scoped (semgrep_targets is not None) and the finding's
      asset is not in semgrep_targets -> no coverage
    - a cache hit counts as ok coverage: the cached result has status
      "ok" (OSV TTL already enforced by the cache lookup).
    """
    sources = record.get("sources") or []
    if not sources:
        scanner = record.get("scanner")
        sources = [scanner] if scanner else []
    if not sources:
        return False
    asset = record.get("asset") or ""
    for scanner in sources:
        if scanner not in wanted:
            return False
        if scanner not in results:
            return False
        if _result_status(results[scanner]) != "ok":
            return False
        if scanner == "semgrep" and semgrep_targets is not None \
                and asset not in semgrep_targets:
            return False
    return True


def _finding_from_record(fid: str, record: dict) -> Finding:
    """Build an observed/resolved Finding from a stored history record.
    Evidence may be empty; title/asset/rule_id/severity/sources come
    from the record; status/disposition from the record."""
    severity = record.get("severity") or "medium"
    try:
        sev = Severity(severity)
    except ValueError:
        sev = Severity.medium
    return Finding(
        id=fid,
        title=record.get("title") or fid,
        description=record.get("title") or "",
        category="",
        severity=sev,
        confidence=Confidence.single_source,
        asset=record.get("asset") or "",
        source_scanner=record.get("scanner") or "",
        rule_id=record.get("rule_id") or "",
        evidence=[],
        status=record.get("disposition") or "open",
        provenance=Provenance.deterministic,
        first_seen=record.get("first_seen") or _now(),
        last_seen=record.get("last_seen") or _now(),
        lifecycle=record.get("lifecycle") or "existing",
        disposition=record.get("disposition") or "open",
        disposition_unrecoverable=bool(record.get("disposition_unrecoverable")),
        sources=list(record.get("sources") or []),
        possible_previous_id=record.get("possible_previous_id"),
    )


def apply_scan(root: Path, project_id: str, assessment_id: str,
               findings: list[Finding], results: dict[str, ScannerResult],
               wanted: set[str],
               semgrep_targets: list[str] | None) -> dict:
    """Central lifecycle step (§14c). Acquires the history lock itself
    and does everything under it: load/backfill/recover history, compute
    possible_previous_id (D2), apply transition rules 1-7 with the §14e
    coverage rules, update + save history.

    Returns {"findings": enriched observed findings, "resolved":
    [Finding...], "lifecycle_summary": {...}, "previous_assessment_id":
    ...|None, "history_recovery": ...|None, "recovery_happened": bool,
    "project_id_mismatch": {...}|None, "warnings": [str, ...]}.
    """
    root = Path(root)
    now = _now()
    warnings: list[str] = []
    history_recovery: dict | None = None
    recovery_happened = False
    project_id_mismatch: dict | None = None
    first_scan = False
    with acquire_history_lock(root):
        history, status = load_history(root)
        if status == "missing":
            history = backfill_history(root, project_id, list_assessments(root))
            previous_assessment_id = None
            first_scan = True
        elif status == "corrupt":
            history, history_recovery = recover_history(
                root, project_id, list_assessments(root))
            recovery_happened = True
            previous_assessment_id = None
            # Recovery rebuilds from snapshots: the rebuilt history is
            # NOT fully trustworthy, so (like a first scan) nothing
            # resolves on this run — a corrupt history must never cause
            # findings to be silently resolved (§5.2).
            first_scan = True
            warnings.append(history_recovery["warning"])
        else:
            previous_assessment_id = history.get("updated_by_assessment")
            stored_id = history.get("project_id")
            if stored_id != project_id:
                # D1: different paths are different identities. Never
                # merge, never rebind; warn naming both identities and
                # proceed as a first scan for the new identity. The old
                # file is not deleted — it is replaced by the fresh
                # history for the new identity when saved below.
                project_id_mismatch = {"stored": stored_id, "computed": project_id}
                warnings.append(
                    f"history.json belongs to a different project identity "
                    f"(stored project_id {stored_id}, computed project_id "
                    f"{project_id}); the stored history was NOT used or "
                    f"merged. This scan proceeds as a first scan for the "
                    f"new identity (a moved or copied project starts a new "
                    f"identity; dispositions recorded only in the old "
                    f"history do not transfer).")
                history = backfill_history(root, project_id, list_assessments(root))
                previous_assessment_id = None
                first_scan = True
            if not first_scan:
                # One-time repair for histories backfilled before the
                # conservative sources reconstruction (§1): widen
                # sources from the stored assessments; never narrows,
                # never touches disposition/lifecycle/timestamps.
                repair_backfilled_sources(root, history)
        records: dict = history.get("findings") or {}
        observed_ids = {f.id for f in findings}
        # D2: possible_previous_id — investigation-only metadata. For
        # each NEW finding, if exactly one history record not observed
        # this run has the same (rule_id, asset) with a different id
        # (same rule+asset + different fingerprint ⟹ different line),
        # record it. Never transfers identity/first_seen/disposition;
        # never suppresses resolution/detection.
        for f in findings:
            if f.id in records:
                continue
            candidates = [
                rid for rid, rec in records.items()
                if rid not in observed_ids
                and rec.get("rule_id") == f.rule_id
                and rec.get("asset") == f.asset]
            f.possible_previous_id = candidates[0] if len(candidates) == 1 else None
        resolved: list[Finding] = []
        counts = {"new": 0, "existing": 0, "resolved": 0, "reappeared": 0,
                  "coverage_gap": 0}
        unknown_seen: list[str] = []
        for f in findings:
            sources = list(f.sources) if f.sources else [f.source_scanner]
            f.sources = sources
            rec = records.get(f.id)
            if rec is None:
                # Rule 1: new.
                records[f.id] = {
                    "first_seen": now, "last_seen": now, "lifecycle": "new",
                    "disposition": "open", "disposition_unrecoverable": False,
                    "disposition_updated_at": None,
                    "last_assessment_id": assessment_id, "resolved_at": None,
                    "reappeared_count": 0, "coverage_gap": False,
                    "possible_previous_id": f.possible_previous_id,
                    "scanner": f.source_scanner, "sources": sorted(sources),
                    "rule_id": f.rule_id, "asset": f.asset,
                    "severity": f.severity.value, "title": f.title,
                }
                f.lifecycle = "new"
                f.first_seen = now
                f.last_seen = now
                f.status = "open"
                f.disposition = "open"
                f.disposition_unrecoverable = False
                f.reappeared_despite_manual_resolution = False
                counts["new"] += 1
                continue
            # Rules 2-3: observed again. first_seen preserved verbatim.
            was_resolved = rec.get("lifecycle") == "resolved"
            disposition = rec.get("disposition") or "open"
            if was_resolved:
                rec["lifecycle"] = "reappeared"
                rec["reappeared_count"] = int(rec.get("reappeared_count") or 0) + 1
                rec["resolved_at"] = None
                counts["reappeared"] += 1
            else:
                rec["lifecycle"] = "existing"
                counts["existing"] += 1
            rec["last_seen"] = now
            rec["last_assessment_id"] = assessment_id
            rec["coverage_gap"] = False
            rec["scanner"] = f.source_scanner
            rec["sources"] = sorted(sources)
            rec["rule_id"] = f.rule_id
            rec["asset"] = f.asset
            rec["severity"] = f.severity.value
            rec["title"] = f.title
            f.lifecycle = rec["lifecycle"]
            f.first_seen = rec["first_seen"]
            f.last_seen = now
            # Disposition re-applied from history; a scan NEVER
            # overwrites disposition, and NEVER overwrites "unknown".
            f.status = disposition
            f.disposition = disposition
            f.disposition_unrecoverable = bool(rec.get("disposition_unrecoverable"))
            if disposition == "unknown":
                unknown_seen.append(f.id)
            f.reappeared_despite_manual_resolution = bool(
                was_resolved and disposition == "resolved")
        if unknown_seen:
            warnings.append(
                f"{len(unknown_seen)} finding(s) have an unrecoverable "
                f"disposition 'unknown' after corrupt-history recovery "
                f"({', '.join(sorted(unknown_seen)[:5])}"
                f"{', ...' if len(unknown_seen) > 5 else ''}); the scan left "
                f"them unchanged — re-set them explicitly with 'vulnora "
                f"history acknowledge-recovery'.")
        # Rules 4-5: not observed. First scan (backfill/recovery/
        # mismatch): resolve nothing.
        for fid, rec in records.items():
            if fid in observed_ids:
                continue
            if first_scan:
                continue
            if _has_coverage(rec, results, wanted, semgrep_targets):
                if rec.get("lifecycle") != "resolved":
                    rec["lifecycle"] = "resolved"
                    rec["resolved_at"] = now
                    rec["coverage_gap"] = False
                    resolved.append(_finding_from_record(fid, rec))
                    counts["resolved"] += 1
                # Already resolved + sufficient coverage: stays resolved,
                # resolved_at untouched, not re-emitted (it was resolved
                # by an earlier run, not this one).
            else:
                rec["coverage_gap"] = True
                counts["coverage_gap"] += 1
        history["findings"] = records
        history["project_id"] = project_id
        history["assessment_type"] = "repository"
        history["updated_by_assessment"] = assessment_id
        save_history(root, history)
    return {
        "findings": findings,
        "resolved": resolved,
        "lifecycle_summary": counts,
        "previous_assessment_id": previous_assessment_id,
        "history_recovery": history_recovery,
        "recovery_happened": recovery_happened,
        "project_id_mismatch": project_id_mismatch,
        "warnings": warnings,
    }


def acknowledge_recovery(root: Path, finding_id: str, status: str,
                         actor: str = "operator") -> dict:
    """`vulnora history acknowledge-recovery`: explicitly re-set an
    unrecoverable "unknown" disposition after corrupt-history recovery.

    Validates finding_id (16 hex) and status in
    {acknowledged, false-positive, resolved, open}; loads history under
    the lock (error if missing/corrupt); the finding must exist and its
    disposition MUST be "unknown" (refuses any other finding — this is
    NOT a general status-management command; ordinary disposition
    changes go through PATCH). Sets disposition=status, clears
    disposition_unrecoverable, removes the id from
    unrecoverable_dispositions, appends a recovery_acknowledgements
    entry, saves, returns the updated record. Never deletes any
    corrupt file.
    """
    if not re.fullmatch(r"[0-9a-f]{16}", finding_id or ""):
        raise ValueError(f"invalid finding id {finding_id!r}: expected 16 hex characters")
    if status not in _HUMAN_DISPOSITIONS:
        raise ValueError(
            f"invalid status {status!r}: expected one of "
            f"acknowledged, false-positive, resolved, open")
    root = Path(root)
    with acquire_history_lock(root):
        history, load_status = load_history(root)
        if history is None:
            raise ValueError(
                f"no usable history.json under {root}/.vulnora "
                f"(status: {load_status}); nothing to acknowledge")
        record = (history.get("findings") or {}).get(finding_id)
        if record is None:
            raise ValueError(f"finding {finding_id} not present in history.json")
        if record.get("disposition") != "unknown":
            raise ValueError(
                f"finding {finding_id} has disposition "
                f"{record.get('disposition')!r}, not 'unknown'; "
                f"acknowledge-recovery only re-sets unrecoverable 'unknown' "
                f"dispositions — ordinary disposition changes go through PATCH")
        corrupt_files = sorted(
            p.name for p in (root / ".vulnora").glob("history.json.corrupt.*"))
        record["disposition"] = status
        record["disposition_unrecoverable"] = False
        record["disposition_updated_at"] = _now()
        unrecoverable = history.get("unrecoverable_dispositions") or []
        if finding_id in unrecoverable:
            history["unrecoverable_dispositions"] = [
                fid for fid in unrecoverable if fid != finding_id]
        history.setdefault("recovery_acknowledgements", []).append({
            "at": _now(),
            "actor": actor,
            "finding_id": finding_id,
            "action": f"re-set disposition to {status} after corrupt-history recovery",
            "corrupt_file": corrupt_files[-1] if corrupt_files else None,
        })
        save_history(root, history)
        return dict(record)
