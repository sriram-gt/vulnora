"""Phase 6 Stage 8 tests: remediation state reaches the CLI assessment
JSON (and therefore the HTML report).

The gap: Stages 6-7 stored remediation state only in history.json /
the server projection, and the Finding model carried no field — so
`vulnora report` always rendered the "not started" default. These
tests cover the fix: apply_scan overlays the stored state onto
observed AND resolved findings (alias-resolved members get the
canonical record's state), _merge_group takes the winner's state,
old JSONs / old v2 cache entries validate with the default, warm and
--no-cache scans agree, and the generated HTML report shows the set
state. Real-fixture checks use tmp copies (never in-place scans).
"""
from __future__ import annotations

import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import history as history_mod
from vulnora_cli.history import (
    acquire_history_lock,
    apply_remediation_state,
    apply_scan,
    load_history,
    new_history,
    project_id_for,
    save_history,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity, dedupe,
)
from vulnora_cli.scanners import STATUS_OK, ScannerResult

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner"}
ALL5 = set(ALL_SCANNERS) | {"vulnora-check"}

TOKEN = "aabbccddeeff0011"
CANON = "38e4b1abbe7e0357"
M1 = "a001000000000001"
M2 = "a002000000000002"
M3 = "a003000000000003"
MEMBERS = (M1, M2, M3)


@contextmanager
def fixture_copy(tmp_path: Path):
    """Copy of the vulnerable fixture, removed on exit (same shape as
    test_remediation_state.fixture_copy)."""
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


def _latest_assessment(copy: Path) -> dict:
    adir = copy / ".vulnora" / "assessments"
    return json.loads(sorted(adir.glob("*.json"),
                             key=lambda p: p.stat().st_mtime)[-1].read_text())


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
    assert _latest_assessment(copy)["incomplete_scanners"] == ["osv-scanner"]


# --- Overlay on observed findings --------------------------------------------

def test_overlay_on_observed_finding(tmp_path):
    """A rescan carries the stored state onto the returned finding
    object (which is what save_assessment serialises) — and the
    overlay itself writes nothing to history."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "in_progress", note="picked up")
    out = run_scan(root, [make_finding()], aid="112233445566")
    assert len(out["findings"]) == 1
    observed = out["findings"][0]
    assert observed.remediation_state == "in_progress"
    assert observed.remediation_state_updated_at == \
        state_of(root, f.id)[1][0]["at"]
    # Read overlay: no new event appended by the rescan. (The history
    # checksum legitimately changes on any rescan — last_seen /
    # last_assessment_id move — so the no-write proof is the event
    # count, not the checksum.)
    assert len(state_of(root, f.id)[1]) == 1


def test_new_finding_overlays_default(tmp_path):
    """A finding with no history record gets the default, explicitly
    — never a stale value carried on the Finding object."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    f.remediation_state = "completed"  # stale value must not leak
    out = run_scan(root, [f])
    assert out["findings"][0].remediation_state == "not_started"
    assert out["findings"][0].remediation_state_updated_at is None


def test_overlay_on_resolved_finding(tmp_path):
    """A finding that resolves under complete coverage still carries
    its stored state in the resolved array (resolution !=
    completion), and the stored state is untouched."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "in_progress")
    out = run_scan(root, [], aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 1
    assert len(out["resolved"]) == 1
    assert out["resolved"][0].remediation_state == "in_progress"
    assert out["resolved"][0].remediation_state_updated_at == \
        state_of(root, f.id)[1][0]["at"]
    assert state_of(root, f.id)[0] == "in_progress"
    assert len(state_of(root, f.id)[1]) == 1


def test_completed_reappearance_overlays_reopened(tmp_path):
    """The completed -> reopened rule mutates the record first, so
    the overlay reads the NEW state: the returned finding says
    "reopened", not the stale "completed"."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    set_state(root, f.id, "completed", note="fixed in abc123")
    run_scan(root, [], aid="112233445566")  # resolves, state stays completed
    out = run_scan(root, [make_finding()], aid="223344556677")
    assert out["lifecycle_summary"]["reappeared"] == 1
    assert out["findings"][0].remediation_state == "reopened"
    assert out["findings"][0].remediation_state_updated_at == \
        state_of(root, f.id)[1][1]["at"]
    assert state_of(root, f.id)[1][1]["to_state"] == "reopened"


# --- Alias / canonical ---------------------------------------------------------

def test_alias_member_gets_canonical_state(tmp_path):
    """State set via an old member id lives on the canonical record;
    both a canonical rescan and a standalone-member observation
    overlay the canonical state onto the finding."""
    root = tmp_path / "proj"
    root.mkdir()
    seed_canonical_history(root)
    set_state(root, M2, "in_progress")
    assert state_of(root, CANON)[0] == "in_progress"
    assert state_of(root, M2)[0] == "not_started"  # member untouched
    # Canonical rescan.
    out = run_scan(root, [make_canonical()], results=ok_results(*ALL5),
                   wanted=set(ALL5), aid="223344556677")
    assert out["findings"][0].id == CANON
    assert out["findings"][0].remediation_state == "in_progress"
    # Standalone member observation: alias-resolves to the canonical.
    member = make_finding(rule="jwt", asset=".env.local",
                          scanner="gitleaks", line=3, severity="critical")
    member.id = M1
    out = run_scan(root, [member], results=ok_results(*ALL5),
                   wanted=set(ALL5), aid="334455667788")
    assert out["findings"][0].id == CANON
    assert out["findings"][0].remediation_state == "in_progress"


# --- Merge ---------------------------------------------------------------------

def test_merge_group_takes_winner_state():
    """_merge_group (via dedupe) gives the survivor the winner's
    remediation state — the max-severity member's — exactly like
    disposition, so a merged canonical carries one state."""
    winner = make_finding(rule="RULE-1", severity="critical")
    winner.remediation_state = "in_progress"
    winner.remediation_state_updated_at = "2026-11-02T00:00:00+00:00"
    loser = make_finding(rule="RULE-1", severity="low")
    loser.remediation_state = "completed"
    loser.remediation_state_updated_at = "2026-11-03T00:00:00+00:00"
    assert winner.id == loser.id  # same fingerprint: one merge group
    merged = dedupe([loser, winner])
    assert len(merged) == 1
    assert merged[0].severity == Severity.critical
    assert merged[0].remediation_state == "in_progress"
    assert merged[0].remediation_state_updated_at == \
        "2026-11-02T00:00:00+00:00"
    # And the merge does not touch disposition handling either.
    assert merged[0].disposition == "open"


# --- Backward compatibility ----------------------------------------------------

def test_old_finding_dict_without_fields_defaults():
    """An old-format finding dict / old v2 cache entry without the new
    fields validates with the default — no format bump, no rejection."""
    f = make_finding()
    dumped = f.model_dump(mode="json")
    assert "remediation_state" in dumped  # new writes carry it
    old = {k: v for k, v in dumped.items()
           if k not in ("remediation_state", "remediation_state_updated_at")}
    loaded = Finding.model_validate(old)
    assert loaded.remediation_state == "not_started"
    assert loaded.remediation_state_updated_at is None
    # The old dict round-trips: a re-save carries the default explicitly.
    assert Finding.model_validate(
        loaded.model_dump(mode="json")).remediation_state == "not_started"
    # A stored non-default state survives a validate round-trip.
    stored = dict(old, remediation_state="dismissed",
                  remediation_state_updated_at="2026-11-02T00:00:00+00:00")
    loaded2 = Finding.model_validate(stored)
    assert loaded2.remediation_state == "dismissed"
    assert loaded2.remediation_state_updated_at == "2026-11-02T00:00:00+00:00"


# --- Live fixture: warm == --no-cache, report shows the state -----------------

def test_warm_and_no_cache_scans_agree_on_state(tmp_path, monkeypatch):
    """End-to-end on a tmp copy: scan (51), set a canonical finding
    in_progress via the CLI, warm rescan, --no-cache rescan — both
    assessment JSONs carry the identical stored state for that
    finding (cache warmth must not change it)."""
    from vulnora_cli.__main__ import main as cli_main

    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        _assert_real_scan_exit(cli_main(["scan", str(copy)]), copy)
        data = _latest_assessment(copy)
        assert data["summary"]["total"] == 51, data["summary"]
        canon = next(f for f in data["findings"] if f.get("canonical_id")
                     and f["id"] == f["canonical_id"])
        assert canon["remediation_state"] == "not_started"
        assert cli_main(["history", "remediation-state", "--project",
                         str(copy), "--finding", canon["id"],
                         "--state", "in_progress"]) == 0
        _assert_real_scan_exit(cli_main(["scan", str(copy)]), copy)  # warm
        warm = _latest_assessment(copy)
        assert warm["summary"]["total"] == 51, warm["summary"]
        warm_f = next(f for f in warm["findings"] if f["id"] == canon["id"])
        assert warm_f["remediation_state"] == "in_progress"
        # Phase 9: cold scan — sandboxed OSV is unavailable on this
        # VM (no offline DBs; the DB host returns 403), so the scan
        # is partial (exit 3) with OSV the only incomplete scanner.
        # The remediation state must still survive the cold scan.
        assert cli_main(["scan", str(copy), "--no-cache"]) == 3
        cold = _latest_assessment(copy)
        assert cold["incomplete_scanners"] == ["osv-scanner"]
        assert cold["summary"]["total"] == 51, cold["summary"]
        cold_f = next(f for f in cold["findings"] if f["id"] == canon["id"])
        assert cold_f["remediation_state"] == "in_progress"
        assert cold_f["remediation_state_updated_at"] == \
            warm_f["remediation_state_updated_at"]
        # The state also survives in history (no scan-added event).
        assert state_of(copy, canon["id"])[0] == "in_progress"
        assert len(state_of(copy, canon["id"])[1]) == 1


def test_report_shows_set_state_and_default(tmp_path, monkeypatch):
    """End-to-end on a tmp copy: set a canonical finding in_progress,
    rescan, `vulnora report` — the HTML shows the set state for that
    finding (not the default) and the default for findings with no
    stored state."""
    from vulnora_cli.__main__ import main as cli_main

    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        _assert_real_scan_exit(cli_main(["scan", str(copy)]), copy)
        data = _latest_assessment(copy)
        canon = next(f for f in data["findings"] if f.get("canonical_id")
                     and f["id"] == f["canonical_id"])
        assert cli_main(["history", "remediation-state", "--project",
                         str(copy), "--finding", canon["id"],
                         "--state", "in_progress"]) == 0
        _assert_real_scan_exit(cli_main(["scan", str(copy)]), copy)
        data2 = _latest_assessment(copy)
        assert data2["summary"]["total"] == 51, data2["summary"]
        assert next(f for f in data2["findings"]
                    if f["id"] == canon["id"])["remediation_state"] == \
            "in_progress"
        assert cli_main(["report", data2["id"], "--project", str(copy)]) == 0
        html = (copy / ".vulnora" / "reports" / f"{data2['id']}.html").read_text()
        # The set state is rendered literally (stored form, with
        # underscore) — the report does not prettify it, and report.py
        # is out of scope for this fix.
        assert "Remediation state: in_progress" in html
        # Findings with no stored state show the literal default.
        # (report.py's "not started" fallback fires only for finding
        # dicts that lack the key entirely — old assessment JSONs.)
        assert "Remediation state: not_started" in html
        # The set state appears exactly once (one finding was set).
        assert html.count("Remediation state: in_progress") == 1
