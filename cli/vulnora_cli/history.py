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
backfill_history, recover_history, apply_scan, acknowledge_recovery,
resolve_canonical_id, lookup_history.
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

from .normalize import Confidence, Evidence, Finding, Provenance, Severity
from .privacy import redact_finding_dict, redact_text
from .risk import RiskAssessment
from .store import list_assessments, vulnora_dir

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


# --- Phase 7: risk assessment on history records ------------------------
# Risk is computed post-merge and pre-apply_scan (see __main__.cmd_scan),
# so a finding arriving here already carries its RiskAssessment. The
# record stores it verbatim (a dict, redacted on save by save_history)
# and _finding_from_record passes it back, so a resolved finding keeps
# the risk it had when last observed instead of degrading to unknowns.
# Risk never changes identity, lifecycle, disposition or remediation
# state: it is a read-only annotation on the record. Old records
# without "risk" read back as None — the caller (cmd_scan) computes a
# fresh assessment for those resolved findings instead.
def _risk_dict(finding) -> dict | None:
    risk = getattr(finding, "risk", None)
    if risk is None:
        return None
    if isinstance(risk, dict):
        return risk
    return risk.model_dump(mode="json")


def _risk_from_record(record: dict):
    raw = record.get("risk")
    if not isinstance(raw, dict):
        return None
    try:
        return RiskAssessment.model_validate(raw)
    except Exception:
        return None


# --- Phase 6 Stage 6: remediation state machine ---------------------------
# One state per canonical finding, stored on the history.json record.
# The state machine is FINAL (coordinator spec; the dashboard consumes
# exactly this table). Resolution (lifecycle) and remediation
# completion are DISTINCT concepts: a finding resolving under complete
# coverage never changes its remediation state, and marking a finding
# completed never resolves it. The ONLY scan-driven state change is
# completed -> reopened when a completed finding reappears under
# complete coverage (apply_scan, "reappeared" branch).
REMEDIATION_STATES = frozenset(
    {"not_started", "in_progress", "completed", "dismissed", "reopened"})
REMEDIATION_STATE_DEFAULT = "not_started"
REMEDIATION_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "not_started": ("in_progress", "completed", "dismissed"),
    "in_progress": ("not_started", "completed", "dismissed"),
    "completed": ("reopened", "dismissed"),
    "dismissed": ("not_started", "in_progress", "completed"),
    "reopened": ("not_started", "in_progress", "completed", "dismissed"),
}


class InvalidRemediationTransition(ValueError):
    """A requested remediation-state transition is not in the table.
    Carries the current state and the allowed targets so the API can
    answer 409 {"error": "invalid_remediation_transition",
    "allowed": [...]} and the CLI can print the same."""

    def __init__(self, current: str, requested: str):
        self.current = current
        self.requested = requested
        self.allowed = list(REMEDIATION_TRANSITIONS.get(current, ()))
        super().__init__(
            f"invalid remediation transition {current!r} -> {requested!r}; "
            f"allowed from {current!r}: "
            + (", ".join(self.allowed) if self.allowed else "(none)"))


def ensure_remediation_state(record: dict) -> bool:
    """Backfill/migration for one history record (Stage 6e): a record
    without remediation state defaults to `not_started` with an empty
    history list and no timestamp. Never overwrites a present, valid
    state; an invalid stored value is reset to the default (fail
    closed — an unknown state must never be treated as human progress).
    Returns True when the record changed. Idempotent: a second call
    on a normalised record is a no-op."""
    if not isinstance(record, dict):
        return False
    changed = False
    state = record.get("remediation_state")
    if state not in REMEDIATION_STATES:
        record["remediation_state"] = REMEDIATION_STATE_DEFAULT
        changed = True
    if "remediation_state_updated_at" not in record:
        record["remediation_state_updated_at"] = None
        changed = True
    hist = record.get("remediation_state_history")
    if not isinstance(hist, list):
        record["remediation_state_history"] = []
        changed = True
    return changed


def validate_remediation_transition(current: str, target: str) -> list[str]:
    """Return the allowed targets from `current`, raising
    InvalidRemediationTransition when `target` is not one of them.
    A same-state request is NOT an error here — callers treat it as a
    200 no-op before calling this (no history event is appended)."""
    allowed = list(REMEDIATION_TRANSITIONS.get(current or "", ()))
    if target not in allowed:
        raise InvalidRemediationTransition(current, target)
    return allowed


def _append_remediation_event(record: dict, from_state: str, to_state: str,
                              at: str, reason: str,
                              assessment_id: str | None = None,
                              note: str | None = None) -> None:
    """Append one entry to the record's append-only remediation-state
    history and move the state. The history list is never rewritten:
    entries are only appended, so the full audit trail survives
    rescans, re-keys and re-imports."""
    ensure_remediation_state(record)
    event: dict = {"from_state": from_state, "to_state": to_state,
                   "at": at, "reason": reason}
    if assessment_id:
        event["assessment_id"] = assessment_id
    if note:
        event["note"] = note
    record["remediation_state_history"].append(event)
    record["remediation_state"] = to_state
    record["remediation_state_updated_at"] = at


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
    # Phase 9 H3: the lock file lives in .vulnora — never create it
    # (or anything else) through a symlinked .vulnora. Validating here
    # covers every history write, since all of them hold this lock.
    vulnora_dir(project_root)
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
        # Phase 5 Stage 6 (PD-6, §4.7): old member finding ids ->
        # canonical id. Additive; format_version stays 1.
        "id_aliases": {},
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
    # Phase 5 Stage 6 (PD-6): id_aliases is additive and optional in
    # older files; normalise it in memory so every caller can rely on
    # it being a dict. A non-dict value is corrupt (fail closed).
    aliases = data.get("id_aliases")
    if aliases is None:
        data["id_aliases"] = {}
    elif not isinstance(aliases, dict):
        return None, "corrupt"
    # Phase 6 Stage 6 (e): remediation-state migration, in memory.
    # Records written before Phase 6 carry no remediation fields;
    # they default to not_started with empty history. The normalisation
    # is idempotent and changes nothing on disk until a caller saves
    # (which recomputes the checksum, so the file stays valid).
    for rec in findings.values():
        if isinstance(rec, dict):
            ensure_remediation_state(rec)
    return data, "ok"


def save_history(root: Path, history: dict) -> None:
    """Atomically write history.json. Caller MUST hold the history lock.

    Sets updated_at=now, recomputes the checksum, re-redacts the payload
    (defence-in-depth, like save_assessment), writes a temp file in the
    same directory and os.replace()s it into place. Never writes in place.
    """
    # Phase 9 H3: validate .vulnora before writing (defence-in-depth
    # alongside acquire_history_lock, which callers already hold).
    vulnora_dir(root)
    # Phase 6 Stage 6 (e): normalise remediation fields BEFORE the
    # checksum is computed, so the stored checksum always covers the
    # normalised findings — the same shape load_history returns.
    # Without this, a caller that loads (normalised in memory), adds a
    # record without the fields, and saves would store a checksum over
    # un-normalised findings, and the next load would fail its own
    # checksum comparison against the normalised dict.
    for rec in (history.get("findings") or {}).values():
        if isinstance(rec, dict):
            ensure_remediation_state(rec)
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


# --- Phase 5 Stage 6 (PD-6/PD-13/PD-14): canonical history migration ---
_HUMAN_ONLY_DISPOSITIONS = frozenset(
    {"acknowledged", "false-positive", "resolved"})


def resolve_canonical_id(history: dict, finding_id: str) -> str:
    """Resolve an old member id through history.json's `id_aliases` map
    to the canonical id it now belongs to (PD-6, §4.1a). Follows chains
    (old canonical -> new canonical after a re-key) with a cycle guard;
    ids with no alias resolve to themselves."""
    aliases = (history or {}).get("id_aliases") or {}
    seen: set[str] = set()
    current = finding_id
    while current in aliases and current not in seen:
        seen.add(current)
        nxt = aliases.get(current)
        if not isinstance(nxt, str) or not nxt:
            break
        current = nxt
    return current


def lookup_history(root: Path, finding_id: str) -> tuple[str, dict | None]:
    """CLI history lookup by any id (T-43): resolve `finding_id`
    through `id_aliases` and return (canonical_id, record | None).
    The record is the canonical record — disposition and first_seen
    are read from it, never from a superseded member record. Returns
    (finding_id, None) when there is no usable history or no record."""
    root = Path(root)
    with acquire_history_lock(root):
        history, status = load_history(root)
        if history is None:
            return finding_id, None
        canonical_id = resolve_canonical_id(history, finding_id)
        record = (history.get("findings") or {}).get(canonical_id)
        return canonical_id, (dict(record) if record is not None else None)


def _transfer_disposition(candidates: list[tuple]) -> tuple:
    """PD-6 step 4 disposition transfer (PD-14 tie-break).

    Candidates are (finding_id, disposition, disposition_updated_at,
    disposition_unrecoverable). If any member carries a human-set
    disposition (acknowledged / false-positive / resolved), the
    canonical record takes the MOST RECENTLY UPDATED one; equal
    timestamps (including both None, which can happen for backfilled
    records) break toward the lexicographically smallest finding_id —
    the rule is deterministic and total. Every human disposition that
    differs from the transferred one is recorded in
    `disposition_conflict`. `open` never overrides a human disposition.
    If any candidate is unrecoverable, the transferred disposition is
    `unknown` (Phase 4 recovery rule) and the flag transfers.
    Returns (disposition, disposition_updated_at,
    disposition_unrecoverable, disposition_conflict)."""
    unrecoverable = any(bool(c[3]) for c in candidates)
    human = [(fid, disp, ts) for fid, disp, ts, _unr in candidates
             if disp in _HUMAN_ONLY_DISPOSITIONS]
    if not human:
        return ("unknown" if unrecoverable else "open"), None, \
            unrecoverable, []
    max_ts = max(ts or "" for _fid, _disp, ts in human)
    winners = [h for h in human if (h[2] or "") == max_ts]
    winner = min(winners, key=lambda h: h[0])
    transferred = "unknown" if unrecoverable else winner[1]
    conflict = [{"finding_id": fid, "disposition": disp,
                 "disposition_updated_at": ts}
                for fid, disp, ts in human if disp != transferred]
    return transferred, winner[2], unrecoverable, conflict


def _evidence_key(item) -> tuple:
    """Dedupe key for one evidence item (PD-12/PD-13):
    (file, line, scanner_rule_id). Accepts a dict or an Evidence."""
    if isinstance(item, dict):
        return (item.get("file") or "", item.get("line"),
                item.get("scanner_rule_id") or "")
    return (item.file or "", item.line, item.scanner_rule_id or "")


def _evidence_key_str(key: tuple) -> str:
    return json.dumps([key[0], key[1], key[2]])


def _evidence_plain(item) -> dict:
    """One evidence item as a plain stored dict — WITHOUT the
    `observed_this_scan` flag (PD-13: the flag is computed at merge
    time from membership in the current scan's observed-evidence set,
    so it is never stored stale)."""
    if isinstance(item, dict):
        return {"file": item.get("file") or "", "line": item.get("line"),
                "excerpt": item.get("excerpt") or "",
                "scanner_rule_id": item.get("scanner_rule_id") or ""}
    return {"file": item.file or "", "line": item.line,
            "excerpt": item.excerpt or "",
            "scanner_rule_id": item.scanner_rule_id or ""}


def _member_entries_for(rec: dict, finding=None) -> list[dict]:
    """Member identity entries for evidence attribution: [{id, rule_id,
    asset}] from the canonical record's stored `members` map plus the
    finding's `merged_from` (which wins on overlap)."""
    entries: dict[str, dict] = {}
    for mid, info in (rec.get("members") or {}).items():
        if isinstance(info, dict):
            entries[mid] = {"id": mid, "rule_id": info.get("rule_id") or "",
                            "asset": info.get("asset") or ""}
    if finding is not None:
        for e in (finding.merged_from or []):
            if isinstance(e, dict) and e.get("id"):
                entries[e["id"]] = {"id": e["id"],
                                    "rule_id": e.get("rule_id") or "",
                                    "asset": e.get("asset") or ""}
    return list(entries.values())


def _attribute_evidence(key: tuple, member_entries: list[dict],
                        allowed: set[str] | None = None) -> str | None:
    """Attribute one evidence item to the member that produced it:
    exact (rule_id == scanner_rule_id AND asset == file) wins; a
    rule-only match is the fallback. Returns the member id or None
    (unattributed evidence is never dropped — the safe direction).
    When `allowed` is given, members outside it are considered only
    if no allowed member matches: an excerpt that could belong to a
    still-present member must never be attributed to (and dropped
    with) a resolved one — e.g. the pre-Stage-5 003-client id and the
    current 003-client id share (rule_id, asset)."""
    file, _line, rule = key
    pools = [member_entries]
    if allowed is not None:
        pools = [[e for e in member_entries if e.get("id") in allowed],
                 member_entries]
    for pool in pools:
        for entry in pool:
            if entry.get("rule_id") == rule and entry.get("asset") == file:
                return entry.get("id")
        for entry in pool:
            if entry.get("rule_id") == rule:
                return entry.get("id")
    return None


def _canonical_member_ids(history: dict, rec_id: str, rec: dict) -> list[str]:
    """All member ids known for one canonical record: its stored
    `member_ids` plus every id the alias map points at it."""
    aliases = (history or {}).get("id_aliases") or {}
    ids = set(rec.get("member_ids") or [])
    ids |= {mid for mid, c in aliases.items() if c == rec_id}
    ids.discard(rec_id)
    return sorted(ids)


def _member_coverage(history: dict, rec_id: str, rec: dict, records: dict,
                     observed_ids: set[str], observed_member_ids: set[str],
                     results: dict, wanted: set[str],
                     semgrep_targets: list[str] | None,
                     finding=None) -> dict[str, str]:
    """Per-member coverage for one canonical record (PD-13, §4.11).

    Returns {member_id: "observed" | "resolved" | "gap"}:
    - "observed": the member was observed this scan (in `merged_from`
      of an observed canonical, observed standalone, alias-resolved,
      or — for an observed canonical — its evidence is in the scan's
      observed evidence union with a UNIQUE attribution: a warm scan
      L1-merges the Trivy secret into the Gitleaks finding, so the
      Trivy member id is not in `merged_from`, but its jwt-token
      excerpt proves it was observed. Ambiguous evidence (two members
      share (rule_id, asset), e.g. a line-drifted predecessor) never
      counts as observation for either member.
    - "resolved": absent WITH coverage — every scanner in the member's
      sources ran ok and covered its asset. The member record is
      marked resolved (lifecycle/resolved_at) but stays superseded_by.
    - "gap": absent WITHOUT coverage (a producer failed / timed out /
      was scoped out / no coverage info at all) — its evidence is
      carried forward and the canonical finding never resolves.
    A member with no record and no stored provenance is "gap" (the
    safe direction: absence without verifiable coverage never counts
    as a clean resolution)."""
    coverage: dict[str, str] = {}
    members_info = rec.get("members") or {}
    evidence_observed: set[str] = set()
    if finding is not None:
        entries = _member_entries_for(rec, finding)
        for e in (finding.evidence or []):
            key = _evidence_key(e)
            matches = [en for en in entries
                       if en.get("rule_id") == key[2]
                       and en.get("asset") == key[0]]
            if len(matches) == 1:
                evidence_observed.add(matches[0]["id"])
    for mid in _canonical_member_ids(history, rec_id, rec):
        if mid in observed_member_ids or mid in observed_ids \
                or mid in evidence_observed:
            coverage[mid] = "observed"
            continue
        mrec = records.get(mid)
        if mrec is not None:
            probe = mrec
        else:
            info = members_info.get(mid) or {}
            probe = {"sources": info.get("sources") or [],
                     "asset": info.get("asset") or ""}
        if _has_coverage(probe, results, wanted, semgrep_targets):
            coverage[mid] = "resolved"
            if mrec is not None:
                mrec["lifecycle"] = "resolved"
                mrec["resolved_at"] = _now()
        else:
            coverage[mid] = "gap"
    return coverage


def _reappearance_coverage_complete(history: dict, rec_id: str, rec: dict,
                                    records: dict, finding,
                                    observed_ids: set[str],
                                    observed_member_ids: set[str],
                                    results: dict, wanted: set[str],
                                    semgrep_targets: list[str] | None) -> bool:
    """Complete-coverage gate for the completed -> reopened rule (Phase 6
    Stage 6d + PD-13, F-R2 review): a completed finding reopens on
    reappearance ONLY when this scan covered every corroborating source.
    Canonical findings use per-member coverage (a member absent without
    coverage is a gap); standalone findings use _has_coverage on the
    record — the same rule the resolution branch uses. Fail-closed: no
    coverage info means incomplete. A gap reappearance leaves the state
    `completed` (the lifecycle still says reappeared and the gap is
    flagged); the next full-coverage resolve + reappearance reopens it."""
    if finding is not None and finding.canonical_id \
            and finding.id == finding.canonical_id:
        coverage = _member_coverage(
            history, rec_id, rec, records, observed_ids,
            observed_member_ids, results, wanted, semgrep_targets,
            finding=finding)
        return not any(s == "gap" for s in coverage.values())
    return _has_coverage(rec, results, wanted, semgrep_targets)


def _finalize_canonical_evidence(rec: dict, finding,
                                 coverage: dict) -> tuple:
    """Union stored + observed evidence for a canonical finding
    (PD-13). Returns (evidence_for_finding, stored_plain_list,
    evidence_members). Carried-forward items get
    `observed_this_scan=False`; items attributed to a member whose
    coverage is "resolved" are dropped from the union; unattributed
    items are always kept."""
    member_entries = _member_entries_for(rec, finding)
    observed_keys = {_evidence_key(e) for e in (finding.evidence or [])}
    resolved_members = {mid for mid, state in (coverage or {}).items()
                        if state == "resolved"}
    # Observed evidence is attributed preferring non-resolved members,
    # so an excerpt shared by a line-drifted predecessor and the
    # current member is kept with the current member, never dropped
    # with the resolved predecessor.
    keep_members = {mid for mid in
                    {e["id"] for e in member_entries}
                    if mid not in resolved_members}
    union: dict[tuple, tuple] = {}
    stored_members = rec.get("evidence_members") or {}
    for item in (rec.get("evidence") or []):
        if not isinstance(item, dict):
            continue
        key = _evidence_key(item)
        # Prefer a non-resolved attribution over the stored one: a
        # stored mapping made when a member was still present must
        # not condemn an excerpt shared with a still-present member.
        mid = _attribute_evidence(key, member_entries,
                                  allowed=keep_members) \
            or stored_members.get(_evidence_key_str(key))
        union[key] = (Evidence(
            file=item.get("file") or "", line=item.get("line"),
            excerpt=item.get("excerpt") or "",
            scanner_rule_id=item.get("scanner_rule_id") or "",
            observed_this_scan=key in observed_keys), mid)
    for e in (finding.evidence or []):
        key = _evidence_key(e)
        mid = _attribute_evidence(key, member_entries, allowed=keep_members)
        union[key] = (Evidence(
            file=e.file or "", line=e.line, excerpt=e.excerpt or "",
            scanner_rule_id=e.scanner_rule_id or "",
            observed_this_scan=True), mid)
    kept = {k: v for k, v in union.items() if v[1] not in resolved_members}
    ordered = sorted(
        kept.items(),
        key=lambda kv: (kv[0][0],
                        kv[0][1] if kv[0][1] is not None else -1, kv[0][2]))
    evidence = [ev for _k, (ev, _m) in ordered]
    stored = [_evidence_plain(ev) for ev in evidence]
    evidence_members = {_evidence_key_str(k): m
                        for k, (_ev, m) in ordered if m}
    return evidence, stored, evidence_members


def _prune_canonical_evidence(rec: dict, coverage: dict) -> None:
    """Drop stored evidence attributed to resolved members of a
    canonical record that was NOT observed this scan (PD-13). Gap and
    observed members' evidence is kept verbatim."""
    resolved_members = {mid for mid, state in (coverage or {}).items()
                        if state == "resolved"}
    if not resolved_members:
        return
    member_entries = _member_entries_for(rec)
    # Attribute preferring non-resolved members, so an excerpt shared
    # by a resolved predecessor and a still-present member is kept.
    keep_members = {e["id"] for e in member_entries
                    if e["id"] not in resolved_members}
    stored_members = rec.get("evidence_members") or {}
    kept: list[dict] = []
    kept_members: dict[str, str] = {}
    for item in (rec.get("evidence") or []):
        if not isinstance(item, dict):
            continue
        key = _evidence_key(item)
        mid = _attribute_evidence(key, member_entries,
                                  allowed=keep_members) \
            or stored_members.get(_evidence_key_str(key))
        if mid in resolved_members:
            continue
        kept.append(item)
        if mid:
            kept_members[_evidence_key_str(key)] = mid
    rec["evidence"] = kept
    rec["evidence_members"] = kept_members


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
        # Phase 9 §7: the title is free text copied from a snapshot
        # entry. Snapshots are redacted at save time, but a legacy or
        # hand-crafted snapshot could carry a raw secret here; redact
        # it before the record enters history (save_history re-redacts
        # on write, this closes the in-memory path as well).
        "title": redact_text(rec.get("title") or ""),
        # Phase 6 Stage 6: remediation state starts not_started; a
        # backfilled record has no human state to preserve.
        "remediation_state": REMEDIATION_STATE_DEFAULT,
        "remediation_state_updated_at": None,
        "remediation_state_history": [],
        # Phase 7: a snapshot that already carries a risk assessment
        # (Phase 7+ scans) backfills it verbatim; pre-Phase-7
        # snapshots have none, and the record reads back as None.
        "risk": rec.get("risk") if isinstance(rec.get("risk"), dict) else None,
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
    # Phase 5 Stage 6 (PD-6): canonical findings in the snapshots
    # carry their member list in `merged_from`. Record the alias map
    # and the per-member provenance on the canonical record, so a
    # later scan can resolve members and compute member coverage even
    # when the canonical finding itself is not observed (e.g. a scan
    # fed raw L1 findings). Latest assessment wins when a member was
    # re-keyed between assessments; the superseded old canonical
    # record is marked, never deleted. Member records themselves are
    # NOT marked superseded here — that is apply_scan's migration.
    for assessment in sorted(
            assessments or [],
            key=lambda a: (a.get("created_at") or "", a.get("id") or "")):
        for key in ("findings", "resolved"):
            for entry in assessment.get(key) or []:
                if not isinstance(entry, dict):
                    continue
                cid = entry.get("canonical_id")
                merged = entry.get("merged_from") or []
                if not cid or not merged:
                    continue
                aliases = history.setdefault("id_aliases", {})
                for m in merged:
                    if not isinstance(m, dict) or not m.get("id"):
                        continue
                    mid = m["id"]
                    previous = aliases.get(mid)
                    if previous and previous != cid \
                            and previous in history["findings"]:
                        history["findings"][previous]["superseded_by"] = cid
                    aliases[mid] = cid
                crec = history["findings"].get(cid)
                if crec is not None:
                    mids = sorted({m["id"] for m in merged
                                   if isinstance(m, dict) and m.get("id")})
                    crec["member_ids"] = sorted(
                        set(crec.get("member_ids") or []) | set(mids))
                    members = dict(crec.get("members") or {})
                    for m in merged:
                        if not isinstance(m, dict) or not m.get("id"):
                            continue
                        mid = m["id"]
                        mrec = history["findings"].get(mid)
                        members[mid] = {
                            "sources": sorted(mrec.get("sources") or [])
                            if mrec else ([m.get("source_scanner")]
                                          if m.get("source_scanner") else []),
                            "asset": m.get("asset")
                            or (mrec.get("asset") if mrec else "") or "",
                            "rule_id": m.get("rule_id") or "",
                        }
                    crec["members"] = members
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
    is_canonical = bool(record.get("member_ids"))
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
        # Phase 6 (Stage 8): a resolved finding carries the stored
        # human remediation state, like disposition — resolution and
        # remediation are distinct, and the state survives resolution.
        remediation_state=record.get("remediation_state") or "not_started",
        remediation_state_updated_at=record.get("remediation_state_updated_at"),
        # Phase 7: a resolved finding carries the risk it had when
        # last observed (stored on the record by apply_scan); a record
        # predating Phase 7 carries none, and the caller computes a
        # fresh assessment for it instead of showing a default.
        risk=_risk_from_record(record),
        possible_previous_id=record.get("possible_previous_id"),
        # Phase 5 Stage 6: a resolved canonical finding keeps its
        # canonical identity, member coverage and recorded disposition
        # conflicts, so a consumer can tell it was a merged finding.
        canonical_id=fid if is_canonical else None,
        member_coverage=dict(record.get("member_coverage") or {}),
        disposition_conflict=list(record.get("disposition_conflict") or []),
    )


def _migrate_canonical(history: dict, finding, records: dict,
                       aliases: dict, observed_ids: set[str],
                       observed_member_ids: set[str], now: str,
                       assessment_id: str, warnings: list[str],
                       results: dict | None = None,
                       wanted: set[str] | None = None,
                       semgrep_targets: list[str] | None = None) -> dict | None:
    """PD-6 history migration (§4.7 steps 2–4, 7) for one observed
    canonical finding. Runs under the history lock, before the
    observed loop, and is idempotent: re-running it on an
    already-migrated history changes nothing but `last_seen`.

    - Member set: the finding's `merged_from` ids, plus ids the alias
      map already points at this canonical, plus D2-style predecessors
      (exactly one unobserved, not-yet-superseded record with the same
      (rule_id, asset) as a member — a line-drifted earlier id for the
      same member, e.g. the pre-Stage-5 003-client id whose line was
      None; ≥2 candidates means ambiguous, so none is claimed).
    - The canonical record is created by merging the member records:
      first_seen = min(member first_seen), sources = union,
      disposition per the transfer rule (§4.7 step 4, PD-14 tie-break),
      members marked `superseded_by: C` (retained, never deleted),
      `id_aliases` written. Old assessment snapshots are never
      rewritten. Members with no history record are skipped (no record
      is fabricated) but still join `id_aliases`, so a later standalone
      observation of one resolves to the canonical.
    - If the canonical record ALREADY EXISTS (created by a Stage 5
      scan, whose first_seen is the Stage 5 scan time), the merge runs
      INTO it — first_seen is backfilled to the min member first_seen
      and already-resolved members are absorbed too.
    - Re-key (step 7): an alias target != the computed canonical id
      means the identity key changed. The old canonical record is
      marked `superseded_by` the new id, the alias map is re-pointed
      (including old-canonical -> new, so old ids keep resolving),
      the new record takes first_seen = min(member first_seen, old
      canonical first_seen) and the disposition transferred from the
      superseded canonical record by the same rule, and a visible
      warning is recorded. No data is lost; the new canonical appears
      as `new` in this scan's lifecycle summary.
    Returns {"is_rekey_new": bool, "first_seen": str} when the
    migration created or updated the canonical record, else None
    (brand-new canonical with no member history at all — the observed
    loop creates its record as `new`)."""
    cid = finding.id
    merged = [e for e in (finding.merged_from or [])
              if isinstance(e, dict) and e.get("id")]
    member_ids = {e["id"] for e in merged if e["id"] != cid}
    member_ids |= {mid for mid, c in aliases.items() if c == cid}
    # "Not already a member elsewhere" (Stage 9 review, F-R2): backfill
    # creates canonical records + alias entries WITHOUT marking member
    # records superseded_by, so superseded_by alone cannot prove a
    # record is unclaimed. A record already aliased to another
    # canonical, or listed in another canonical record's member_ids /
    # members, is that canonical's member -- claiming it here would
    # silently merge two distinct credentials (e.g. the anon-key jwt
    # member into the service-role canonical) and would even trip the
    # re-key detector below, because its alias target != this
    # canonical id (a false re-key that re-points the other canonical
    # at this one and transfers its disposition onto this finding).
    other_member_ids: set[str] = set()
    for _rid, _rec in records.items():
        if _rid == cid:
            continue
        other_member_ids |= set(_rec.get("member_ids") or [])
        _members = _rec.get("members") or {}
        if isinstance(_members, dict):
            other_member_ids |= set(_members.keys())
    # D2-style predecessors of members (single-candidate only).
    for e in merged:
        if not e.get("rule_id") or not e.get("asset"):
            continue
        candidates = [
            rid for rid, rec in records.items()
            if rid != cid and rid not in member_ids
            and rid not in observed_ids and rid not in observed_member_ids
            and rid not in other_member_ids
            and aliases.get(rid) in (None, cid)
            and not rec.get("member_ids")
            and (rec.get("superseded_by") in (None, cid))
            and rec.get("rule_id") == e.get("rule_id")
            and rec.get("asset") == e.get("asset")]
        if len(candidates) == 1:
            member_ids.add(candidates[0])
    member_ids = sorted(member_ids)
    existing = records.get(cid)
    old_targets = {aliases[mid] for mid in member_ids if mid in aliases}
    old_targets.discard(cid)
    rekey = bool(old_targets)
    old_cid = sorted(old_targets)[0] if len(old_targets) == 1 else None
    old_rec = records.get(old_cid) if old_cid else None
    has_member_history = any(mid in records for mid in member_ids)
    if not member_ids and existing is None:
        return None
    if not has_member_history and existing is None and old_rec is None:
        # No history at all for this canonical: still write the aliases
        # so future standalone observations of a member resolve here.
        for mid in member_ids:
            aliases[mid] = cid
        return None
    # Disposition transfer candidates: member records, the existing
    # canonical record (its disposition may have been human-set after
    # a Stage 5 scan), and the superseded canonical on a re-key.
    candidates: list[tuple] = []
    first_seens: list[str] = []
    sources_union: set[str] = set(
        finding.sources or [finding.source_scanner])
    member_entries: dict[str, dict] = {}
    for mid in member_ids:
        mrec = records.get(mid)
        entry = next((e for e in merged if e["id"] == mid), None)
        if mrec is not None:
            candidates.append((mid, mrec.get("disposition") or "open",
                               mrec.get("disposition_updated_at"),
                               bool(mrec.get("disposition_unrecoverable"))))
            if mrec.get("first_seen"):
                first_seens.append(mrec["first_seen"])
            sources_union |= set(mrec.get("sources") or [])
            member_entries[mid] = {
                "sources": sorted(mrec.get("sources") or []),
                "asset": mrec.get("asset") or (entry or {}).get("asset") or "",
                "rule_id": (entry or {}).get("rule_id")
                or mrec.get("rule_id") or "",
            }
        elif entry is not None:
            member_entries[mid] = {
                "sources": ([entry["source_scanner"]]
                            if entry.get("source_scanner") else []),
                "asset": entry.get("asset") or "",
                "rule_id": entry.get("rule_id") or "",
            }
    if existing is not None:
        candidates.append((cid, existing.get("disposition") or "open",
                           existing.get("disposition_updated_at"),
                           bool(existing.get("disposition_unrecoverable"))))
        if existing.get("first_seen"):
            first_seens.append(existing["first_seen"])
        sources_union |= set(existing.get("sources") or [])
        for mid in (existing.get("member_ids") or []):
            if mid not in member_entries:
                info = (existing.get("members") or {}).get(mid) or {}
                member_entries[mid] = {
                    "sources": sorted(info.get("sources") or []),
                    "asset": info.get("asset") or "",
                    "rule_id": info.get("rule_id") or "",
                }
        member_ids = sorted(set(member_ids)
                            | set(existing.get("member_ids") or []))
    if old_rec is not None:
        candidates.append((old_cid, old_rec.get("disposition") or "open",
                           old_rec.get("disposition_updated_at"),
                           bool(old_rec.get("disposition_unrecoverable"))))
        if old_rec.get("first_seen"):
            first_seens.append(old_rec["first_seen"])
        sources_union |= set(old_rec.get("sources") or [])
        for mid in (old_rec.get("member_ids") or []):
            if mid not in member_entries:
                info = (old_rec.get("members") or {}).get(mid) or {}
                member_entries[mid] = {
                    "sources": sorted(info.get("sources") or []),
                    "asset": info.get("asset") or "",
                    "rule_id": info.get("rule_id") or "",
                }
        member_ids = sorted(set(member_ids)
                            | set(old_rec.get("member_ids") or []))
    disposition, disp_updated_at, unrecoverable, conflict = \
        _transfer_disposition(candidates)
    # Conflicts recorded on a superseded canonical are carried over
    # (no data loss on re-key / repeated migration).
    for rec in (old_rec, existing):
        if rec is not None:
            for c in (rec.get("disposition_conflict") or []):
                if c not in conflict:
                    conflict.append(c)
    for mid in member_ids:
        mrec = records.get(mid)
        if mrec is not None:
            mrec["superseded_by"] = cid
        aliases[mid] = cid
    is_rekey_new = bool(rekey and old_rec is not None)
    if old_rec is not None:
        old_rec["superseded_by"] = cid
        aliases[old_cid] = cid
        warnings.append(
            f"identity key changed: canonical finding {old_cid} was "
            f"re-migrated to {cid}; first_seen and disposition were "
            f"carried over (re-key re-migration, PD-6 step 7).")
    first_seen = min(first_seens) if first_seens else now
    if existing is None:
        # Phase 6 Stage 6: remediation state on a re-key transfers
        # verbatim from the superseded canonical record (same rule as
        # disposition/first_seen above) — the human state follows the
        # finding across the identity change. No state-change event is
        # appended: the state did not change, only its key did, and
        # the moved history list preserves the audit trail. A
        # brand-new canonical starts not_started.
        if old_rec is not None:
            ensure_remediation_state(old_rec)
            rem_state = old_rec.get("remediation_state")
            rem_updated_at = old_rec.get("remediation_state_updated_at")
            rem_history = list(old_rec.get("remediation_state_history") or [])
        else:
            rem_state = REMEDIATION_STATE_DEFAULT
            rem_updated_at = None
            rem_history = []
        records[cid] = {
            "first_seen": first_seen, "last_seen": now,
            "lifecycle": "new" if is_rekey_new else "existing",
            "disposition": disposition,
            "disposition_unrecoverable": unrecoverable,
            "disposition_updated_at": disp_updated_at,
            "last_assessment_id": assessment_id, "resolved_at": None,
            "reappeared_count": 0, "coverage_gap": False,
            "possible_previous_id": finding.possible_previous_id,
            "scanner": finding.source_scanner,
            "sources": sorted(sources_union),
            "rule_id": finding.rule_id, "asset": finding.asset,
            "severity": finding.severity.value, "title": finding.title,
            "disposition_conflict": conflict,
            "member_ids": sorted(member_ids),
            "members": member_entries,
            "evidence": [], "evidence_members": {}, "member_coverage": {},
            "remediation_state": rem_state,
            "remediation_state_updated_at": rem_updated_at,
            "remediation_state_history": rem_history,
            # Phase 7: the canonical record carries the risk computed
            # for this scan's canonical finding; on a re-key it follows
            # the finding from the superseded record, like disposition.
            "risk": _risk_dict(finding) or (
                old_rec.get("risk") if isinstance(old_rec, dict) else None),
        }
        if is_rekey_new and old_rec is not None \
                and old_rec.get("lifecycle") == "resolved" \
                and rem_state == "completed" \
                and _reappearance_coverage_complete(
                    history, cid, records[cid], records, finding,
                    observed_ids, observed_member_ids,
                    results or {}, wanted or set(), semgrep_targets):
            # Re-keyed reappearance of a resolved+completed finding is
            # a reappearance (Stage 6d): the transferred state reopens,
            # with the event recorded on the new record — but ONLY
            # under complete coverage (F-R2, same gate as the observed
            # loop). Under a coverage gap the transferred `completed`
            # stands; the next full-coverage resolve + reappearance
            # reopens it.
            records[cid]["remediation_state_history"].append({
                "from_state": "completed", "to_state": "reopened",
                "at": now, "reason": "finding_reappeared",
                "assessment_id": assessment_id})
            records[cid]["remediation_state"] = "reopened"
            records[cid]["remediation_state_updated_at"] = now
    else:
        # A merge into an existing canonical record never touches its
        # remediation state (a scan never overwrites human state);
        # ensure the pre-Phase-6 fields exist so later writes persist
        # the defaults.
        ensure_remediation_state(existing)
        existing["first_seen"] = first_seen
        existing["disposition"] = disposition
        existing["disposition_unrecoverable"] = unrecoverable
        existing["disposition_updated_at"] = disp_updated_at
        existing["disposition_conflict"] = conflict
        existing["sources"] = sorted(sources_union)
        existing["member_ids"] = sorted(
            set(existing.get("member_ids") or []) | set(member_ids))
        members = dict(existing.get("members") or {})
        members.update(member_entries)
        existing["members"] = members
        existing["last_seen"] = now
        existing["last_assessment_id"] = assessment_id
        # Phase 7: refresh the stored risk from this scan's canonical
        # finding when one was computed; a scan that bypassed the risk
        # engine leaves the stored assessment untouched.
        _fresh_risk = _risk_dict(finding)
        if _fresh_risk is not None:
            existing["risk"] = _fresh_risk
    return {"is_rekey_new": is_rekey_new, "first_seen": first_seen}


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
        aliases: dict = history.setdefault("id_aliases", {})
        # Phase 6 Stage 6 (e): every record in this history gains the
        # remediation fields on first touch (idempotent — a normalised
        # record is unchanged, so repeated scans are a no-op here).
        # A rescan NEVER overwrites a human-set state: this only fills
        # in missing fields, and the observed / not-observed loops
        # below touch remediation state in exactly one place (the
        # completed -> reopened rule on reappearance).
        for _rec in records.values():
            if isinstance(_rec, dict):
                ensure_remediation_state(_rec)
        observed_ids = {f.id for f in findings}
        # Phase 5 Stage 6 (PD-6): alias resolution for standalone
        # observations FIRST: a superseded member observed on its own
        # (its canonical was not merged this scan) resolves to the
        # canonical finding, so it re-enters as a member and never
        # resurrects the old id. Only when EXACTLY ONE finding in this
        # scan resolves to a canonical id: if several members are
        # observed standalone (a scan that bypassed the L2 canonical
        # pass), they keep their own ids and their member records
        # update normally — rewriting all of them to one id would
        # count the canonical once per member.
        observed_member_ids: set[str] = set()
        for _cf in findings:
            if _cf.canonical_id and _cf.id == _cf.canonical_id:
                observed_member_ids |= {
                    e["id"] for e in (_cf.merged_from or [])
                    if isinstance(e, dict) and e.get("id")}
        _by_canonical: dict[str, list] = {}
        for _f in findings:
            if _f.canonical_id and _f.id == _f.canonical_id:
                continue
            _resolved = resolve_canonical_id(history, _f.id)
            if _resolved != _f.id:
                _by_canonical.setdefault(_resolved, []).append(_f)
        for _cid, _group in _by_canonical.items():
            if len(_group) != 1:
                continue
            _f = _group[0]
            observed_member_ids.add(_f.id)
            _f.id = _cid
            _f.canonical_id = _cid
        observed_ids = {f.id for f in findings}
        # Canonical migration SECOND, before any lookup — it
        # creates/updates the canonical records (including ones just
        # produced by alias resolution above), marks members
        # superseded_by and writes id_aliases, so the observed loop
        # below finds the canonical record (not a miss) and the
        # not-observed loop never resolves a member as a standalone
        # finding.
        migrated: dict[str, dict] = {}
        for _cf in findings:
            if _cf.canonical_id and _cf.id == _cf.canonical_id:
                _info = _migrate_canonical(
                    history, _cf, records, aliases, observed_ids,
                    observed_member_ids, now, assessment_id, warnings,
                    results, wanted, semgrep_targets)
                if _info is not None:
                    migrated[_cf.id] = _info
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
        canonical_findings: dict[str, Finding] = {}
        for f in findings:
            sources = list(f.sources) if f.sources else [f.source_scanner]
            f.sources = sources
            rec = records.get(f.id)
            is_canonical = bool(f.canonical_id and f.id == f.canonical_id)
            mig = migrated.get(f.id)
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
                    # Phase 6 Stage 6: a new finding starts not_started.
                    "remediation_state": REMEDIATION_STATE_DEFAULT,
                    "remediation_state_updated_at": None,
                    "remediation_state_history": [],
                    # Phase 7: store this scan's risk assessment on the
                    # record (None for a finding the engine did not see).
                    "risk": _risk_dict(f),
                }
                if is_canonical:
                    # Brand-new canonical with no member history: the
                    # record still carries its member list, provenance
                    # and evidence, so a later partial scan can compute
                    # member coverage for it.
                    _mids = sorted({e["id"] for e in (f.merged_from or [])
                                    if isinstance(e, dict) and e.get("id")})
                    records[f.id]["member_ids"] = _mids
                    records[f.id]["members"] = {
                        e["id"]: {
                            "sources": ([e["source_scanner"]]
                                        if e.get("source_scanner") else []),
                            "asset": e.get("asset") or "",
                            "rule_id": e.get("rule_id") or ""}
                        for e in (f.merged_from or [])
                        if isinstance(e, dict) and e.get("id")}
                    records[f.id]["disposition_conflict"] = list(
                        f.disposition_conflict or [])
                    records[f.id]["evidence"] = [
                        _evidence_plain(e) for e in (f.evidence or [])]
                    records[f.id]["evidence_members"] = {
                        _evidence_key_str(_evidence_key(e)):
                        _attribute_evidence(
                            _evidence_key(e),
                            _member_entries_for(records[f.id], f))
                        for e in (f.evidence or [])}
                    records[f.id]["evidence_members"] = {
                        k: v for k, v in
                        records[f.id]["evidence_members"].items() if v}
                    records[f.id]["member_coverage"] = {
                        mid: "observed" for mid in _mids}
                    canonical_findings[f.id] = f
                f.lifecycle = "new"
                f.first_seen = now
                f.last_seen = now
                f.status = "open"
                f.disposition = "open"
                f.disposition_unrecoverable = False
                # Phase 6 (Stage 8): a new finding has no stored state.
                # Set explicitly (not just the model default) so a
                # Finding arriving with a stale value cannot leak it
                # into the assessment JSON.
                f.remediation_state = REMEDIATION_STATE_DEFAULT
                f.remediation_state_updated_at = None
                f.reappeared_despite_manual_resolution = False
                counts["new"] += 1
                continue
            # Rules 2-3: observed again. first_seen preserved verbatim.
            was_resolved = rec.get("lifecycle") == "resolved"
            disposition = rec.get("disposition") or "open"
            if was_resolved and rec.get("remediation_state") == "completed":
                # Phase 6 Stage 6 (d): THE ONLY scan-driven remediation
                # state change. A completed finding that reappears
                # under complete coverage moves completed -> reopened
                # automatically, with the event recorded. It is never
                # silently kept completed, and its history is never
                # deleted. (Reappearance is known here because the
                # finding IS observed this scan; absence under
                # incomplete coverage reaches neither this branch nor
                # the resolution branch below, so nothing is inferred.)
                # F-R2 (review): reappearance alone is not enough — the
                # reopen fires ONLY under complete coverage
                # (_reappearance_coverage_complete, same rule as the
                # resolution branch). A gap reappearance leaves the
                # state `completed`; the lifecycle still says reappeared
                # and the coverage gap is flagged, so the deferred
                # reopen is visible, not silent.
                if _reappearance_coverage_complete(
                        history, f.id, rec, records, f, observed_ids,
                        observed_member_ids, results, wanted,
                        semgrep_targets):
                    _append_remediation_event(
                        rec, "completed", "reopened", now,
                        reason="finding_reappeared",
                        assessment_id=assessment_id)
            if mig is not None and mig["is_rekey_new"]:
                # PD-6 step 7: a re-keyed canonical appears as `new`
                # in this scan's lifecycle summary (its first_seen and
                # disposition were already carried over by the
                # migration above).
                rec["lifecycle"] = "new"
                rec["resolved_at"] = None
                counts["new"] += 1
            elif was_resolved:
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
            # PD-7 (§3.7): union with stored sources on re-observation;
            # never narrow on a scan where a producer failed. (The
            # server already unions; the CLI history path must match.)
            rec["sources"] = sorted(set(rec.get("sources") or []) | set(sources))
            rec["rule_id"] = f.rule_id
            rec["asset"] = f.asset
            rec["severity"] = f.severity.value
            rec["title"] = f.title
            # Phase 7: refresh the stored risk from this scan's
            # assessment; a finding the engine did not assess keeps
            # the previously stored one.
            _fresh_risk = _risk_dict(f)
            if _fresh_risk is not None:
                rec["risk"] = _fresh_risk
            f.lifecycle = rec["lifecycle"]
            f.first_seen = rec["first_seen"]
            f.last_seen = now
            # Disposition re-applied from history; a scan NEVER
            # overwrites disposition, and NEVER overwrites "unknown".
            f.status = disposition
            f.disposition = disposition
            f.disposition_unrecoverable = bool(rec.get("disposition_unrecoverable"))
            # Phase 6 (Stage 8): READ overlay of the stored human
            # remediation state, exactly where disposition is overlaid.
            # This never writes state and never creates events — the
            # only scan-driven change is the completed -> reopened
            # rule above, which already mutated `rec` before this
            # read, so a reappeared finding overlays "reopened".
            f.remediation_state = (rec.get("remediation_state")
                                   or REMEDIATION_STATE_DEFAULT)
            f.remediation_state_updated_at = rec.get("remediation_state_updated_at")
            if disposition == "unknown":
                unknown_seen.append(f.id)
            f.reappeared_despite_manual_resolution = bool(
                was_resolved and disposition == "resolved")
            if is_canonical:
                # The migration already merged member records into
                # this record; keep the member list / provenance in
                # step with this scan's merged_from, and carry the
                # recorded disposition conflicts onto the finding so
                # the assessment JSON shows them.
                _mids = sorted({e["id"] for e in (f.merged_from or [])
                                if isinstance(e, dict) and e.get("id")}
                               | set(rec.get("member_ids") or []))
                rec["member_ids"] = _mids
                _members = dict(rec.get("members") or {})
                for e in (f.merged_from or []):
                    if isinstance(e, dict) and e.get("id"):
                        _members[e["id"]] = {
                            "sources": (sorted(records[e["id"]].get("sources") or [])
                                        if e["id"] in records
                                        else ([e["source_scanner"]]
                                              if e.get("source_scanner") else [])),
                            "asset": e.get("asset") or "",
                            "rule_id": e.get("rule_id") or ""}
                rec["members"] = _members
                f.disposition_conflict = list(
                    rec.get("disposition_conflict") or [])
                canonical_findings[f.id] = f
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
            # Superseded member records are not standalone findings:
            # they never resolve or appear in the resolved array on
            # their own. Their state is carried by the canonical
            # record's member_coverage (computed below / in finalize).
            if rec.get("superseded_by"):
                continue
            if first_scan:
                continue
            if rec.get("member_ids"):
                # Canonical record not observed this scan (PD-13):
                # it resolves ONLY when every member is observed or
                # resolved-with-coverage — i.e. member_coverage has
                # no "gap" and no "observed" member remains — which
                # is _has_coverage on the canonical's full source
                # set, lifted to per-member coverage (a scoped
                # Semgrep run puts out-of-target members in "gap"
                # by definition, via the member's own asset).
                _coverage = _member_coverage(
                    history, fid, rec, records, observed_ids,
                    observed_member_ids, results, wanted, semgrep_targets)
                rec["member_coverage"] = _coverage
                _prune_canonical_evidence(rec, _coverage)
                if _coverage and all(
                        s == "resolved" for s in _coverage.values()) \
                        and _has_coverage(rec, results, wanted,
                                          semgrep_targets):
                    if rec.get("lifecycle") != "resolved":
                        rec["lifecycle"] = "resolved"
                        rec["resolved_at"] = now
                        rec["coverage_gap"] = False
                        rec["evidence"] = []
                        rec["evidence_members"] = {}
                        _resolved_finding = _finding_from_record(fid, rec)
                        _resolved_finding.member_coverage = dict(_coverage)
                        resolved.append(_resolved_finding)
                        counts["resolved"] += 1
                elif any(s == "gap" for s in _coverage.values()):
                    rec["coverage_gap"] = True
                    counts["coverage_gap"] += 1
                # Members "observed" (standalone) or a mix of observed
                # + resolved with no gap: the canonical survives,
                # neither resolved nor coverage_gap.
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
        # PD-13 finalize for canonical findings observed this scan:
        # member_coverage is recomputed now that absent members have
        # been classified, carried-forward evidence is flagged
        # observed_this_scan=False, and resolved members' evidence is
        # dropped from the union. A gap member sets coverage_gap on
        # the canonical record and in the lifecycle summary.
        for _cid, _f in canonical_findings.items():
            _rec = records.get(_cid)
            if _rec is None:
                continue
            _coverage = _member_coverage(
                history, _cid, _rec, records, observed_ids,
                observed_member_ids, results, wanted, semgrep_targets,
                finding=_f)
            _rec["member_coverage"] = _coverage
            _f.member_coverage = dict(_coverage)
            _rec["coverage_gap"] = any(
                s == "gap" for s in _coverage.values())
            if _rec["coverage_gap"]:
                counts["coverage_gap"] += 1
            _evidence, _stored, _members_map = \
                _finalize_canonical_evidence(_rec, _f, _coverage)
            _f.evidence = _evidence
            _rec["evidence"] = _stored
            _rec["evidence_members"] = _members_map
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
        # Phase 5 Stage 6 (PD-6, §4.1a): an old member id — or an old
        # canonical id after a re-key — resolves through id_aliases to
        # the canonical record, which is where the disposition lives.
        # A canonical id resolves to itself (16-hex unchanged).
        canonical_id = resolve_canonical_id(history, finding_id)
        record = (history.get("findings") or {}).get(canonical_id)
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
        if canonical_id in unrecoverable:
            history["unrecoverable_dispositions"] = [
                fid for fid in unrecoverable if fid != canonical_id]
        history.setdefault("recovery_acknowledgements", []).append({
            "at": _now(),
            "actor": actor,
            "finding_id": canonical_id,
            "action": f"re-set disposition to {status} after corrupt-history recovery",
            "corrupt_file": corrupt_files[-1] if corrupt_files else None,
        })
        save_history(root, history)
        return dict(record)


# --- Phase 6 Stage 6: remediation-state writes (CLI + server) -------------

def transition_remediation_state(history: dict, finding_id: str, state: str,
                                 *, note: str | None = None,
                                 assessment_id: str | None = None,
                                 reason: str = "manual") -> tuple[str, dict, bool]:
    """Apply one human remediation-state transition to an in-memory
    history dict. The caller MUST hold the history lock and MUST save
    afterwards (this function never writes disk).

    Resolves `finding_id` through `id_aliases` to the canonical id
    (an old member id lands on the canonical record — the same
    machinery as disposition PATCH). Validates the transition against
    REMEDIATION_TRANSITIONS; an unknown `state` value and an invalid
    transition both raise ValueError (InvalidRemediationTransition
    for the latter, carrying `.allowed`). A same-state request is a
    no-op: the state, timestamp and history list are untouched and
    `changed` is False. On a real transition the event is appended
    (append-only, never rewritten) and `changed` is True.

    Returns (canonical_id, record_copy, changed)."""
    if state not in REMEDIATION_STATES:
        raise ValueError(
            f"invalid remediation state {state!r}: expected one of "
            f"{', '.join(sorted(REMEDIATION_STATES))}")
    canonical_id = resolve_canonical_id(history, finding_id)
    record = (history.get("findings") or {}).get(canonical_id)
    if record is None:
        raise ValueError(f"finding {finding_id} not present in history.json")
    ensure_remediation_state(record)
    current = record.get("remediation_state") or REMEDIATION_STATE_DEFAULT
    if current == state:
        return canonical_id, dict(record), False
    validate_remediation_transition(current, state)
    _append_remediation_event(record, current, state, _now(), reason=reason,
                              assessment_id=assessment_id, note=note)
    return canonical_id, dict(record), True


def apply_remediation_state(root: Path, finding_id: str, state: str,
                            note: str | None = None) -> dict:
    """`vulnora history remediation-state`: the CLI write path.

    Validates the finding id (16 hex, like acknowledge-recovery) and
    the state; acquires the history lock; loads history.json (error
    if missing/corrupt); resolves aliases; validates the transition;
    writes history.json atomically FIRST (save_history) and reports
    the resolved canonical id. No write happens on any validation
    failure. Returns {"finding_id", "remediation_state",
    "remediation_state_updated_at", "changed", "resolved_from"?} —
    "resolved_from" is present only when an alias was resolved."""
    if not re.fullmatch(r"[0-9a-f]{16}", finding_id or ""):
        raise ValueError(
            f"invalid finding id {finding_id!r}: expected 16 hex characters")
    if state not in REMEDIATION_STATES:
        raise ValueError(
            f"invalid remediation state {state!r}: expected one of "
            f"{', '.join(sorted(REMEDIATION_STATES))}")
    root = Path(root)
    with acquire_history_lock(root):
        history, load_status = load_history(root)
        if history is None:
            raise ValueError(
                f"no usable history.json under {root}/.vulnora "
                f"(status: {load_status}); nothing to update")
        canonical_id, record, changed = transition_remediation_state(
            history, finding_id, state, note=note)
        if changed:
            save_history(root, history)
        result: dict = {
            "finding_id": canonical_id,
            "remediation_state": record["remediation_state"],
            "remediation_state_updated_at":
                record.get("remediation_state_updated_at"),
            "changed": changed,
        }
        if canonical_id != finding_id:
            result["resolved_from"] = finding_id
        return result
