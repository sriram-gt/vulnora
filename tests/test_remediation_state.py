"""Phase 6 Stage 6 tests: remediation-state persistence (history.json).

Covers: the final transition table (incl. same-state no-op and
invalid-transition rejection), CLI `vulnora history remediation-state`
(incl. alias resolution), scan integration in apply_scan (state
survives full + incremental rescans, survives a recommendation
refresh, is never overwritten by a scan, completed -> reopened ONLY
on reappearance under complete coverage, resolution and remediation
stay distinct), backfill / old-history migration idempotency, and
re-key transfer of the state. Real-fixture checks use tmp copies
(never in-place scans — another agent shares the fixtures).
"""
from __future__ import annotations

import json
import shutil
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import history as history_mod
from vulnora_cli.history import (
    InvalidRemediationTransition,
    REMEDIATION_TRANSITIONS,
    acquire_history_lock,
    apply_remediation_state,
    apply_scan,
    backfill_history,
    compute_checksum,
    ensure_remediation_state,
    load_history,
    new_history,
    project_id_for,
    save_history,
    transition_remediation_state,
    validate_remediation_transition,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity,
)
from vulnora_cli.remediation import Remediation, RemediationVerification
from vulnora_cli.scanners import (
    STATUS_FAILED, STATUS_OK, ScannerResult,
)

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner"}
ALL5 = set(ALL_SCANNERS) | {"vulnora-check"}

# Service-role canonical ids (same computation as test_server_phase5).
TOKEN = "aabbccddeeff0011"
CANON = "38e4b1abbe7e0357"
CANON_NEW = "422b49e41adbece3"
M1 = "a001000000000001"
M2 = "a002000000000002"
M3 = "a003000000000003"
MEMBERS = (M1, M2, M3)


@contextmanager
def fixture_copy(tmp_path: Path):
    """Copy of the vulnerable fixture, removed on exit (same shape as
    test_history.fixture_copy: identity state excluded, assessments +
    cache kept). /tmp is a 512 MB tmpfs — copies must not accumulate."""
    def _skip_identity_state(directory, names):
        if Path(directory).name == ".vulnora":
            return {"history.json", "state.json", "history.lock"} & set(names)
        return set()

    copy = tmp_path / "vulnerable-nextjs-supabase"
    shutil.copytree(VULN, copy, ignore=_skip_identity_state)
    try:
        yield copy
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def _assert_real_scan_exit(rc: int, copy: Path) -> None:
    """A real CLI scan exits 0 when every scanner is ok, or 3 (partial)
    when OSV is the only incomplete scanner. On this VM the OSV offline
    DBs cannot be provisioned (the DB host returns 403 Forbidden), so a
    live OSV run is unavailable and any scan whose OSV cache entry has
    expired (24 h TTL) is partial — the finding totals the tests assert
    are unaffected. Anything else is a real failure."""
    if rc == 0:
        return
    assert rc == 3, rc
    adir = copy / ".vulnora" / "assessments"
    data = json.loads(sorted(adir.glob("*.json"),
                             key=lambda p: p.stat().st_mtime)[-1].read_text())
    assert data["incomplete_scanners"] == ["osv-scanner"], \
        data.get("incomplete_scanners")


def make_finding(rule: str = "RULE-1", asset: str = "app/page.ts",
                 scanner: str = "semgrep", line: int | None = 10,
                 severity: str = "high") -> Finding:
    evidence = [Evidence(file=asset, line=line, excerpt="x",
                         scanner_rule_id=rule)] if line is not None else []
    return Finding.new(
        title=f"{rule} in {asset}", description="test finding",
        category="test", severity=Severity(severity),
        confidence=Confidence.single_source, source_scanner=scanner,
        rule_id=rule, asset=asset, evidence=evidence,
        provenance=Provenance.deterministic)


def ok_results(*names: str) -> dict[str, ScannerResult]:
    return {n: ScannerResult(status=STATUS_OK) for n in names}


def run_scan(root: Path, findings, results=None, wanted=None,
             semgrep_targets=None, aid="aabbccddeeff"):
    pid = project_id_for(root)
    return apply_scan(root, pid, aid, findings,
                      results if results is not None else ok_results(*ALL_SCANNERS),
                      wanted if wanted is not None else set(ALL_SCANNERS),
                      semgrep_targets)


def read_history(root: Path) -> dict:
    with acquire_history_lock(root):
        history, status = load_history(root)
    assert status == "ok", status
    return history


def set_state(root: Path, fid: str, state: str, note: str | None = None) -> dict:
    return apply_remediation_state(root, fid, state, note=note)


def state_of(root: Path, fid: str) -> tuple[str, list]:
    rec = read_history(root)["findings"][fid]
    return rec["remediation_state"], rec["remediation_state_history"]


def make_canonical(cid: str = CANON, members: tuple[str, ...] = MEMBERS) -> Finding:
    """A canonical finding with merged_from members M1..M3, like the
    Phase 5 service-role canonical (ids only — no real token)."""
    f = make_finding(rule="VULNORA-NEXTJS-003", asset=".env.local",
                     scanner="vulnora-check", line=3, severity="critical")
    f.id = cid
    f.canonical_id = cid
    f.canonical_key = f"service-role:{TOKEN}:browser-exposed"
    f.category = "secret"
    f.merged_from = [
        {"id": M1, "rule_id": "jwt", "source_scanner": "gitleaks",
         "asset": ".env.local"},
        {"id": M2, "rule_id": "VULNORA-NEXTJS-003",
         "source_scanner": "vulnora-check", "asset": ".env.local"},
        {"id": M3, "rule_id": "rules.vulnora-supabase-service-role-in-code",
         "source_scanner": "semgrep", "asset": "lib/client.ts"},
    ]
    return f


def seed_canonical_history(root: Path, cid: str = CANON,
                           state: str = "not_started") -> None:
    """History with a canonical record (members superseded, aliases
    M1..M3 -> cid), as a Stage 5 scan would have left it."""
    pid = project_id_for(root)
    history = new_history(pid)
    history["findings"][cid] = {
        "first_seen": "2026-11-01T00:00:00+00:00",
        "last_seen": "2026-11-02T00:00:00+00:00",
        "lifecycle": "existing", "disposition": "open",
        "disposition_unrecoverable": False, "disposition_updated_at": None,
        "last_assessment_id": "112233445566", "resolved_at": None,
        "reappeared_count": 0, "coverage_gap": False,
        "possible_previous_id": None, "scanner": "vulnora-check",
        "sources": ["gitleaks", "semgrep", "vulnora-check"],
        "rule_id": "VULNORA-NEXTJS-003", "asset": ".env.local",
        "severity": "critical", "title": "service-role in .env.local",
        "member_ids": sorted(MEMBERS),
        "members": {mid: {"sources": ["gitleaks"], "asset": ".env.local",
                          "rule_id": "jwt"} for mid in MEMBERS},
        "evidence": [], "evidence_members": {}, "member_coverage": {},
        "remediation_state": state,
        "remediation_state_updated_at": None,
        "remediation_state_history": [],
    }
    for mid in MEMBERS:
        history["findings"][mid] = {
            "first_seen": "2026-11-01T00:00:00+00:00",
            "last_seen": "2026-11-01T00:00:00+00:00",
            "lifecycle": "existing", "disposition": "open",
            "disposition_unrecoverable": False,
            "disposition_updated_at": None,
            "last_assessment_id": "aabbccddeeff", "resolved_at": None,
            "reappeared_count": 0, "coverage_gap": False,
            "possible_previous_id": None, "scanner": "gitleaks",
            "sources": ["gitleaks"], "rule_id": "jwt",
            "asset": ".env.local", "severity": "critical",
            "title": "jwt in .env.local", "superseded_by": cid,
            "remediation_state": "not_started",
            "remediation_state_updated_at": None,
            "remediation_state_history": [],
        }
        history["id_aliases"][mid] = cid
    with acquire_history_lock(root):
        save_history(root, history)


# --- The transition table (final, as implemented) --------------------------

def test_transition_table_exact():
    """The transition table is exactly the final spec — no more, no
    less. The dashboard consumes this table; any drift here is a
    contract break."""
    assert dict(REMEDIATION_TRANSITIONS) == {
        "not_started": ("in_progress", "completed", "dismissed"),
        "in_progress": ("not_started", "completed", "dismissed"),
        "completed": ("reopened", "dismissed"),
        "dismissed": ("not_started", "in_progress", "completed"),
        "reopened": ("not_started", "in_progress", "completed", "dismissed"),
    }


def test_validate_transition_allowed_and_rejected():
    assert validate_remediation_transition("not_started", "completed") == [
        "in_progress", "completed", "dismissed"]
    assert validate_remediation_transition("completed", "reopened") == [
        "reopened", "dismissed"]
    with pytest.raises(InvalidRemediationTransition) as exc:
        validate_remediation_transition("completed", "in_progress")
    assert exc.value.allowed == ["reopened", "dismissed"]
    assert exc.value.current == "completed"
    with pytest.raises(InvalidRemediationTransition):
        validate_remediation_transition("not_started", "reopened")
    with pytest.raises(InvalidRemediationTransition):
        validate_remediation_transition("dismissed", "reopened")
    with pytest.raises(InvalidRemediationTransition):
        validate_remediation_transition("reopened", "reopened")
    # Same-state is rejected by validate_ itself; the no-op rule lives
    # one level up (transition_remediation_state), which checks
    # current == target before validating.
    with pytest.raises(InvalidRemediationTransition):
        validate_remediation_transition("in_progress", "reopened")


def test_every_allowed_transition_works_end_to_end(tmp_path):
    """Every cell of the table is exercisable through the real write
    path (history.json round-trip), and every non-cell is rejected
    with no write."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    fid = f.id
    for current, targets in REMEDIATION_TRANSITIONS.items():
        # Drive the record to `current` first (via allowed steps).
        _drive_to(root, fid, current)
        assert state_of(root, fid)[0] == current
        for target in targets:
            result = set_state(root, fid, target)
            assert result["finding_id"] == fid
            assert result["changed"] is True
            assert state_of(root, fid)[0] == target
            _drive_to(root, fid, current)
        # Every state NOT in the row is rejected, with no write.
        before = read_history(root)
        for other in ("not_started", "in_progress", "completed",
                      "dismissed", "reopened"):
            if other in targets or other == current:
                continue
            with pytest.raises(InvalidRemediationTransition):
                set_state(root, fid, other)
        assert read_history(root)["findings"][fid] == \
            before["findings"][fid]


def _drive_to(root: Path, fid: str, target: str) -> None:
    """Move a finding to `target` through allowed transitions only
    (BFS over the table). Used to set up each row of the table test."""
    current = state_of(root, fid)[0]
    if current == target:
        return
    # BFS for a path of allowed transitions.
    queue: list[tuple[str, list[str]]] = [(current, [])]
    seen = {current}
    while queue:
        node, path = queue.pop(0)
        for nxt in REMEDIATION_TRANSITIONS[node]:
            if nxt in seen:
                continue
            if nxt == target:
                for step in path + [nxt]:
                    set_state(root, fid, step)
                return
            seen.add(nxt)
            queue.append((nxt, path + [nxt]))
    raise AssertionError(f"no path {current} -> {target}")


# --- Same-state no-op / invalid input ---------------------------------------

def test_same_state_patch_is_noop(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "in_progress", note="started")
    before = read_history(root)
    result = set_state(root, f.id, "in_progress", note="again")
    assert result["changed"] is False
    assert result["remediation_state"] == "in_progress"
    after = read_history(root)
    # No history event appended, timestamp untouched, checksum stable.
    assert after["findings"][f.id] == before["findings"][f.id]
    assert after["checksum"] == before["checksum"]
    assert len(state_of(root, f.id)[1]) == 1


def test_invalid_state_and_unknown_finding_rejected_without_write(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    before = read_history(root)
    with pytest.raises(ValueError):
        set_state(root, f.id, "done")
    with pytest.raises(ValueError):
        apply_remediation_state(root, "b" * 16, "in_progress")
    with pytest.raises(ValueError):
        apply_remediation_state(root, "not-hex", "in_progress")
    # Nothing was written.
    assert read_history(root) == before


def test_state_change_event_shape(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "in_progress", note="picked up")
    set_state(root, f.id, "completed")
    _state, events = state_of(root, f.id)
    assert len(events) == 2
    assert events[0] == {"from_state": "not_started",
                         "to_state": "in_progress",
                         "at": events[0]["at"],
                         "reason": "manual", "note": "picked up"}
    assert events[1]["from_state"] == "in_progress"
    assert events[1]["to_state"] == "completed"
    assert events[1]["reason"] == "manual"
    assert "note" not in events[1]
    rec = read_history(root)["findings"][f.id]
    assert rec["remediation_state_updated_at"] == events[1]["at"]
    # Append-only: a later transition keeps the earlier events verbatim.
    set_state(root, f.id, "dismissed")
    _state, events = state_of(root, f.id)
    assert len(events) == 3
    assert events[0]["to_state"] == "in_progress"
    assert events[1]["to_state"] == "completed"


# --- CLI ---------------------------------------------------------------------

def test_cli_remediation_state_and_alias(tmp_path, capsys):
    """CLI: set state on a canonical finding by its own id and by an
    old member id (resolves to canonical, reports resolved_from);
    invalid transition exits non-zero with no write."""
    from vulnora_cli.__main__ import main as cli_main

    root = tmp_path / "proj"
    root.mkdir()
    seed_canonical_history(root)
    assert cli_main(["history", "remediation-state", "--project", str(root),
                     "--finding", CANON, "--state", "in_progress",
                     "--note", "working on it"]) == 0
    out = capsys.readouterr().out
    assert CANON in out and "in_progress" in out
    assert state_of(root, CANON)[0] == "in_progress"
    # Old member id resolves to the canonical record.
    assert cli_main(["history", "remediation-state", "--project", str(root),
                     "--finding", M1, "--state", "completed"]) == 0
    out = capsys.readouterr().out
    assert CANON in out and M1 in out  # resolved_from reported
    assert state_of(root, CANON)[0] == "completed"
    assert state_of(root, M1)[0] == "not_started"  # member untouched
    # Invalid transition: completed -> in_progress is not in the table.
    before = read_history(root)
    assert cli_main(["history", "remediation-state", "--project", str(root),
                     "--finding", CANON, "--state", "in_progress"]) == 2
    err = capsys.readouterr().err
    assert "invalid remediation transition" in err
    assert read_history(root) == before  # no write
    # Unknown state value: argparse choices reject it (SystemExit 2).
    with pytest.raises(SystemExit) as exc:
        cli_main(["history", "remediation-state", "--project", str(root),
                  "--finding", CANON, "--state", "done"])
    assert exc.value.code == 2


def test_cli_remediation_state_missing_history(tmp_path, capsys):
    from vulnora_cli.__main__ import main as cli_main

    root = tmp_path / "proj"
    root.mkdir()
    assert cli_main(["history", "remediation-state", "--project", str(root),
                     "--finding", "a" * 16, "--state", "completed"]) == 2
    assert "no usable history" in capsys.readouterr().err


# --- Scan integration ---------------------------------------------------------

def test_state_survives_full_rescan(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "in_progress")
    run_scan(root, [make_finding()], aid="112233445566")
    assert state_of(root, f.id)[0] == "in_progress"
    assert len(state_of(root, f.id)[1]) == 1  # no scan-added event


def test_state_survives_incremental_scan(tmp_path):
    """A rescan where the finding is ABSENT under incomplete coverage
    (a scanner failed) leaves the state untouched — no inference."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "completed")
    failed = ok_results(*ALL_SCANNERS)
    failed["semgrep"] = ScannerResult(status=STATUS_FAILED,
                                      detail="simulated")
    out = run_scan(root, [], results=failed, aid="112233445566")
    assert out["lifecycle_summary"]["coverage_gap"] == 1
    assert state_of(root, f.id)[0] == "completed"
    # No scan-added event: the only event is the manual completion.
    _state, events = state_of(root, f.id)
    assert len(events) == 1
    assert events[0]["to_state"] == "completed"


def test_completed_finding_reappears_reopened(tmp_path):
    """Stage 6(d): completed -> reopened AUTOMATICALLY when the finding
    reappears under complete coverage, with the event recorded. The
    history list is preserved, not deleted."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "completed", note="fixed in abc123")
    # Scan 2: finding gone under COMPLETE coverage -> resolved, but
    # the remediation state is UNCHANGED (resolution != completion).
    out = run_scan(root, [], aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 1
    state, events = state_of(root, f.id)
    assert state == "completed"
    assert events[0]["to_state"] == "completed"  # human event kept
    assert read_history(root)["findings"][f.id]["lifecycle"] == "resolved"
    # Scan 3: finding back under complete coverage -> reappeared AND
    # the state reopens automatically.
    out = run_scan(root, [make_finding()], aid="223344556677")
    assert out["lifecycle_summary"]["reappeared"] == 1
    state, events = state_of(root, f.id)
    assert state == "reopened"
    assert len(events) == 2
    assert events[1] == {"from_state": "completed", "to_state": "reopened",
                         "at": events[1]["at"],
                         "reason": "finding_reappeared",
                         "assessment_id": "223344556677"}
    rec = read_history(root)["findings"][f.id]
    assert rec["remediation_state_updated_at"] == events[1]["at"]


def test_resolved_finding_keeps_state_and_incomplete_never_reopens(tmp_path):
    """(b)+(c): resolution under complete coverage leaves the state
    alone; absence under INCOMPLETE coverage never reopens a
    completed finding (and never resolves it either)."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "in_progress")
    out = run_scan(root, [], aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 1
    assert state_of(root, f.id)[0] == "in_progress"
    # Second project: completed, then absent under incomplete coverage.
    root2 = tmp_path / "proj2"
    root2.mkdir()
    g = make_finding()
    run_scan(root2, [g])
    set_state(root2, g.id, "completed")
    failed = ok_results(*ALL_SCANNERS)
    failed["semgrep"] = ScannerResult(status=STATUS_FAILED, detail="x")
    out = run_scan(root2, [], results=failed, aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["coverage_gap"] == 1
    assert state_of(root2, g.id)[0] == "completed"
    # No reopen event: the only event is the manual completion.
    assert len(state_of(root2, g.id)[1]) == 1


def _failed(results: dict, *names: str) -> dict:
    """Copy of a results dict with the named scanners failed."""
    out = dict(results)
    for n in names:
        out[n] = ScannerResult(status=STATUS_FAILED, detail="simulated")
    return out


def test_completed_canonical_reappearance_with_gap_does_not_reopen(tmp_path):
    """F-R2 (review): completed -> reopened fires ONLY under complete
    coverage. A resolved+completed canonical that reappears while one
    corroborating member's scanner failed (member coverage gap) keeps
    `completed` — no reopen event — until a full-coverage scan confirms
    the reappearance. The lifecycle still says reappeared and the gap
    is flagged; only the human state is not inferred."""
    root = tmp_path / "proj"
    root.mkdir()
    run_scan(root, [make_canonical()], results=ok_results(*ALL5),
             wanted=set(ALL5))
    set_state(root, CANON, "completed")
    out = run_scan(root, [], results=ok_results(*ALL5), wanted=set(ALL5),
                   aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 1
    assert state_of(root, CANON)[0] == "completed"
    # Reappear WITHOUT the semgrep member (the L2 merge has no semgrep
    # member when semgrep failed) and with semgrep failed.
    canon = make_canonical()
    canon.merged_from = [e for e in canon.merged_from if e["id"] != M3]
    canon.sources = ["gitleaks", "vulnora-check"]
    out = run_scan(root, [canon],
                   results=_failed(ok_results(*ALL5), "semgrep"),
                   wanted=set(ALL5), aid="223344556677")
    assert out["lifecycle_summary"]["reappeared"] == 1
    assert out["lifecycle_summary"]["coverage_gap"] == 1
    rec = read_history(root)["findings"][CANON]
    assert rec["member_coverage"][M3] == "gap"
    assert rec["remediation_state"] == "completed"
    assert len(rec["remediation_state_history"]) == 1
    assert rec["remediation_state_history"][0]["to_state"] == "completed"
    assert out["findings"][0].remediation_state == "completed"
    # A later full-coverage resolve + reappearance DOES reopen it (the
    # rule keys on the resolved -> reappeared transition, so the finding
    # must resolve again first).
    out = run_scan(root, [], results=ok_results(*ALL5), wanted=set(ALL5),
                   aid="334455667788")
    assert out["lifecycle_summary"]["resolved"] == 1
    assert state_of(root, CANON)[0] == "completed"
    out = run_scan(root, [make_canonical()], results=ok_results(*ALL5),
                   wanted=set(ALL5), aid="445566778899")
    assert out["lifecycle_summary"]["reappeared"] == 1
    assert state_of(root, CANON)[0] == "reopened"


def test_completed_single_finding_reappearance_with_gap_does_not_reopen(tmp_path):
    """F-R2 (review), standalone finding: reappearance observed while
    the finding's own scanner failed (e.g. a cache-hit observation)
    does not reopen a completed finding either — coverage is checked
    on the record's sources, the same rule the resolution branch uses."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "completed")
    out = run_scan(root, [], aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 1
    out = run_scan(root, [make_finding()],
                   results=_failed(ok_results(*ALL_SCANNERS), "semgrep"),
                   aid="223344556677")
    assert out["lifecycle_summary"]["reappeared"] == 1
    assert state_of(root, f.id)[0] == "completed"
    assert len(state_of(root, f.id)[1]) == 1
    # Full-coverage resolve + reappearance reopens.
    out = run_scan(root, [], aid="334455667788")
    assert out["lifecycle_summary"]["resolved"] == 1
    out = run_scan(root, [make_finding()], aid="445566778899")
    assert state_of(root, f.id)[0] == "reopened"


def test_rekey_of_resolved_completed_finding_with_gap_does_not_reopen(tmp_path):
    """F-R2 (review), re-key path: a re-keyed reappearance of a
    resolved+completed canonical under incomplete coverage (semgrep
    failed, so the new canonical has no semgrep member) transfers the
    state verbatim as `completed` — it does not reopen on the new id.
    The next full-coverage scan reopens it."""
    root = tmp_path / "proj"
    root.mkdir()
    run_scan(root, [make_canonical()], results=ok_results(*ALL5),
             wanted=set(ALL5))
    set_state(root, CANON, "completed")
    out = run_scan(root, [], results=ok_results(*ALL5), wanted=set(ALL5),
                   aid="223344556677")
    assert read_history(root)["findings"][CANON]["lifecycle"] == "resolved"
    assert state_of(root, CANON)[0] == "completed"
    new_canon = make_canonical(cid=CANON_NEW)
    new_canon.merged_from = [e for e in new_canon.merged_from
                             if e["id"] != M3]
    new_canon.sources = ["gitleaks", "vulnora-check"]
    out = run_scan(root, [new_canon],
                   results=_failed(ok_results(*ALL5), "semgrep"),
                   wanted=set(ALL5), aid="334455667788")
    assert out["lifecycle_summary"]["new"] == 1
    history = read_history(root)
    assert history["findings"][CANON]["superseded_by"] == CANON_NEW
    new_rec = history["findings"][CANON_NEW]
    assert new_rec["member_coverage"][M3] == "gap"
    assert new_rec["remediation_state"] == "completed"
    assert len(new_rec["remediation_state_history"]) == 1
    assert new_rec["remediation_state_history"][0]["to_state"] == "completed"


def test_marking_completed_does_not_resolve(tmp_path):
    """Marking a finding completed does NOT resolve it on the next
    scan: it is still observed (existing), not resolved."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "completed")
    out = run_scan(root, [make_finding()], aid="112233445566")
    assert out["lifecycle_summary"] == {"new": 0, "existing": 1,
                                        "resolved": 0, "reappeared": 0,
                                        "coverage_gap": 0}
    assert state_of(root, f.id)[0] == "completed"


def test_recommendation_refresh_keeps_state(tmp_path):
    """A rescan with a CHANGED remediation_detail (recommendation
    refresh) keeps the stored human state — the recommendation and
    the state are independent."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    f.remediation_detail = Remediation(
        id=f"rem-{f.id}", type="generic", title="old title",
        explanation="old", applicability="old",
        verification=RemediationVerification.unverified,
        verified_at="2026-11-01T00:00:00+00:00")
    run_scan(root, [f])
    set_state(root, f.id, "in_progress")
    f2 = make_finding()
    f2.remediation_detail = Remediation(
        id=f"rem-{f2.id}", type="dependency-upgrade", title="new title",
        explanation="new", applicability="new",
        verification=RemediationVerification.verified,
        verified_at="2026-11-02T00:00:00+00:00")
    run_scan(root, [f2], aid="112233445566")
    assert state_of(root, f.id)[0] == "in_progress"
    assert len(state_of(root, f.id)[1]) == 1


def test_reappearing_non_completed_state_untouched(tmp_path):
    """Only `completed` reopens on reappearance: an in_progress
    finding that resolves and reappears keeps in_progress (and the
    lifecycle still says reappeared)."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "in_progress")
    run_scan(root, [], aid="112233445566")
    out = run_scan(root, [make_finding()], aid="223344556677")
    assert out["lifecycle_summary"]["reappeared"] == 1
    assert state_of(root, f.id)[0] == "in_progress"
    assert len(state_of(root, f.id)[1]) == 1


def test_canonical_state_survives_scan_and_alias_set(tmp_path):
    """Canonical finding: state set via an old member id survives a
    rescan of the canonical finding, and the canonical record (not
    the member) carries it."""
    root = tmp_path / "proj"
    root.mkdir()
    seed_canonical_history(root)
    set_state(root, M2, "in_progress")
    assert state_of(root, CANON)[0] == "in_progress"
    canon = make_canonical()
    out = run_scan(root, [canon], results=ok_results(*ALL5), wanted=set(ALL5),
                   aid="223344556677")
    assert out["lifecycle_summary"]["existing"] == 1
    assert state_of(root, CANON)[0] == "in_progress"
    assert len(state_of(root, CANON)[1]) == 1


def test_rekey_transfers_remediation_state(tmp_path):
    """A re-keyed canonical finding carries its remediation state (and
    history) to the new canonical id, like disposition/first_seen.
    No state-change event is appended — the state did not change."""
    root = tmp_path / "proj"
    root.mkdir()
    seed_canonical_history(root, state="completed")
    # Give the seeded record a real event trail: drive it back to
    # in_progress and then to completed through the write path.
    with acquire_history_lock(root):
        history, _ = load_history(root)
        history["findings"][CANON]["remediation_state"] = "in_progress"
        history["findings"][CANON]["remediation_state_history"] = [{
            "from_state": "not_started", "to_state": "in_progress",
            "at": "2026-11-02T00:00:00+00:00", "reason": "manual"}]
        save_history(root, history)
    set_state(root, CANON, "completed")
    assert len(state_of(root, CANON)[1]) == 2
    # Re-key: same members, new canonical id.
    new_canon = make_canonical(cid=CANON_NEW)
    out = run_scan(root, [new_canon], results=ok_results(*ALL5),
                   wanted=set(ALL5), aid="223344556677")
    assert out["lifecycle_summary"]["new"] == 1
    history = read_history(root)
    assert history["findings"][CANON]["superseded_by"] == CANON_NEW
    new_rec = history["findings"][CANON_NEW]
    assert new_rec["remediation_state"] == "completed"
    assert len(new_rec["remediation_state_history"]) == 2
    assert new_rec["remediation_state_history"][1]["to_state"] == "completed"
    assert new_rec["disposition"] == "open"


def test_rekey_of_resolved_completed_finding_reopens(tmp_path):
    """Re-keyed reappearance of a resolved+completed finding reopens
    it on the new canonical id (Stage 6d applied across the re-key)."""
    root = tmp_path / "proj"
    root.mkdir()
    seed_canonical_history(root, state="completed")
    # Resolve the canonical: scan with no findings under full coverage.
    out = run_scan(root, [], results=ok_results(*ALL5), wanted=set(ALL5),
                   aid="223344556677")
    assert read_history(root)["findings"][CANON]["lifecycle"] == "resolved"
    assert state_of(root, CANON)[0] == "completed"  # resolution != completion
    new_canon = make_canonical(cid=CANON_NEW)
    run_scan(root, [new_canon], results=ok_results(*ALL5), wanted=set(ALL5),
             aid="334455667788")
    new_rec = read_history(root)["findings"][CANON_NEW]
    assert new_rec["remediation_state"] == "reopened"
    assert new_rec["remediation_state_history"][-1] == {
        "from_state": "completed", "to_state": "reopened",
        "at": new_rec["remediation_state_history"][-1]["at"],
        "reason": "finding_reappeared",
        "assessment_id": "334455667788"}


# --- Backfill / migration idempotency ----------------------------------------

def _legacy_assessment(aid: str, created_at: str, records: list[dict],
                       scanners: list[str]) -> dict:
    return {"id": aid, "created_at": created_at, "project": "/tmp/x",
            "scanner_status": {s: "ok" for s in scanners},
            "findings": records, "resolved": []}


def _legacy_record(fid: str, scanner: str, rule: str, asset: str) -> dict:
    return {"id": fid, "source_scanner": scanner, "rule_id": rule,
            "asset": asset, "severity": "high", "title": "t",
            "confidence": "single_source", "status": "open",
            "disposition": "open"}


def test_backfill_defaults_and_migration_idempotent(tmp_path):
    """Existing history records without remediation state default to
    not_started with empty history; repeated application is a no-op."""
    root = tmp_path / "proj"
    root.mkdir()
    rec = _legacy_record("0123456789abcdef", "semgrep", "RULE-1", "app/a.ts")
    history = backfill_history(
        root, project_id_for(root),
        [_legacy_assessment("aabbccddeeff", "2026-11-01T00:00:00+00:00",
                            [rec], ["semgrep"])])
    stored = history["findings"]["0123456789abcdef"]
    assert stored["remediation_state"] == "not_started"
    assert stored["remediation_state_updated_at"] is None
    assert stored["remediation_state_history"] == []
    # ensure_remediation_state is a no-op on a normalised record.
    assert ensure_remediation_state(stored) is False
    assert ensure_remediation_state(stored) is False
    # ... and a save/load round-trip is stable (findings + checksum;
    # updated_at is bumped by every save, by design).
    with acquire_history_lock(root):
        save_history(root, history)
    first = read_history(root)
    with acquire_history_lock(root):
        loaded, _ = load_history(root)
        save_history(root, loaded)
    second = read_history(root)
    assert second["findings"] == first["findings"]
    assert second["checksum"] == first["checksum"]


def test_old_history_json_loads_with_defaults(tmp_path):
    """A hand-written pre-Phase-6 history.json (records without any
    remediation fields, valid checksum) loads with defaults and saves
    back stably — no destructive rewrite, no checksum break."""
    root = tmp_path / "proj"
    root.mkdir()
    pid = project_id_for(root)
    history = new_history(pid)
    history["findings"]["0123456789abcdef"] = {
        "first_seen": "2026-11-01T00:00:00+00:00",
        "last_seen": "2026-11-01T00:00:00+00:00",
        "lifecycle": "existing", "disposition": "acknowledged",
        "disposition_unrecoverable": False, "disposition_updated_at": None,
        "last_assessment_id": "aabbccddeeff", "resolved_at": None,
        "reappeared_count": 0, "coverage_gap": False,
        "possible_previous_id": None, "scanner": "semgrep",
        "sources": ["semgrep"], "rule_id": "RULE-1", "asset": "app/a.ts",
        "severity": "high", "title": "t"}
    # Write WITHOUT the migration (raw file, checksum over the raw
    # findings) to simulate a pre-Phase-6 file on disk.
    path = root / ".vulnora" / "history.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    history["checksum"] = compute_checksum(history["findings"])
    path.write_text(json.dumps(history, indent=2, sort_keys=True))
    loaded = read_history(root)
    rec = loaded["findings"]["0123456789abcdef"]
    assert rec["remediation_state"] == "not_started"
    assert rec["remediation_state_updated_at"] is None
    assert rec["remediation_state_history"] == []
    assert rec["disposition"] == "acknowledged"  # untouched by migration
    # A scan on this history persists the defaults (idempotent).
    run_scan(root, [make_finding(asset="app/a.ts")], aid="112233445566")
    rec = read_history(root)["findings"]["0123456789abcdef"]
    assert rec["remediation_state"] == "not_started"
    assert rec["remediation_state_history"] == []


def test_transition_on_old_record_without_fields(tmp_path):
    """transition_remediation_state on a record that lacks the fields
    (loaded from a raw dict, never normalised) still works — the
    fields are filled first, then the transition applies."""
    history = {"findings": {"0123456789abcdef": {
        "disposition": "open", "lifecycle": "existing"}}}
    canonical, record, changed = transition_remediation_state(
        history, "0123456789abcdef", "in_progress")
    assert canonical == "0123456789abcdef"
    assert changed is True
    assert record["remediation_state"] == "in_progress"
    assert len(record["remediation_state_history"]) == 1
    assert record["remediation_state_history"][0]["from_state"] == \
        "not_started"


# --- Concurrency ---------------------------------------------------------------

def test_concurrent_state_writes_no_lost_updates(tmp_path):
    """Concurrent writers (same discipline as the Phase 4 lock test)
    serialise across os.replace: no update is lost, the checksum
    stays valid, and the event history holds every transition."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    # All writers drive the same chain not_started -> in_progress ->
    # completed is not safe concurrently (same-state no-ops), so each
    # writer instead toggles in_progress <-> not_started... which
    # also races on same-state. Use distinct findings per writer.
    findings = [make_finding(asset=f"app/w{i}.ts") for i in range(8)]
    run_scan(root, findings, aid="112233445566")

    def writer(i: int):
        set_state(root, findings[i].id, "in_progress",
                  note=f"writer {i}")

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    history = read_history(root)
    assert history["checksum"] == compute_checksum(history["findings"])
    for i in range(8):
        rec = history["findings"][findings[i].id]
        assert rec["remediation_state"] == "in_progress"
        assert len(rec["remediation_state_history"]) == 1
        assert rec["remediation_state_history"][0]["note"] == f"writer {i}"


# --- Real fixture: state survives a full CLI rescan, totals intact ----------

def test_state_survives_real_rescan_fixture_totals_intact(tmp_path, monkeypatch):
    """End-to-end on a tmp copy of the vulnerable fixture: scan (51),
    set a real canonical finding's state via the CLI, rescan (51) —
    the state survives and the totals are unchanged."""
    from vulnora_cli.__main__ import main as cli_main

    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        _assert_real_scan_exit(cli_main(["scan", str(copy)]), copy)
        adir = copy / ".vulnora" / "assessments"
        data = json.loads(sorted(adir.glob("*.json"),
                                 key=lambda p: p.stat().st_mtime)[-1].read_text())
        assert data["summary"]["total"] == 51, data["summary"]
        assert data["id"]
        # A canonical finding from the scan (service-role group).
        canon = next(f for f in data["findings"] if f.get("canonical_id")
                     and f["id"] == f["canonical_id"])
        assert cli_main(["history", "remediation-state", "--project",
                         str(copy), "--finding", canon["id"],
                         "--state", "in_progress"]) == 0
        _assert_real_scan_exit(cli_main(["scan", str(copy)]), copy)
        data2 = json.loads(sorted(adir.glob("*.json"),
                                  key=lambda p: p.stat().st_mtime)[-1].read_text())
        assert data2["summary"]["total"] == 51, data2["summary"]
        assert data2["summary"]["by_severity"] == \
            {"critical": 5, "high": 21, "medium": 21, "low": 4, "info": 0}
        assert state_of(copy, canon["id"])[0] == "in_progress"


def test_clean_fixture_still_zero(tmp_path, monkeypatch):
    """The clean fixture still scans to 0 findings (regression guard
    for the Phase 6 history changes)."""
    from vulnora_cli.__main__ import main as cli_main

    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    clean = REPO / "fixtures" / "clean-nextjs-supabase"
    assert clean.is_dir()
    dest = tmp_path / "clean-nextjs-supabase"
    shutil.copytree(clean, dest)
    try:
        _assert_real_scan_exit(cli_main(["scan", str(dest)]), dest)
        adir = dest / ".vulnora" / "assessments"
        data = json.loads(sorted(adir.glob("*.json"),
                                 key=lambda p: p.stat().st_mtime)[-1].read_text())
        assert data["summary"]["total"] == 0, data["summary"]
    finally:
        shutil.rmtree(dest, ignore_errors=True)
