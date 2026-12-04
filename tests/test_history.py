"""Phase 4 tests: finding history, lifecycle transitions, project identity.

Covers audit §14c/§14i (history/lifecycle) at unit level with synthetic
findings (fast, hermetic) plus the real vulnerable-fixture first-scan
backfill check. No real secrets are used.
"""
from __future__ import annotations

import hashlib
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
    PROJECT_ID_NAMESPACE, acquire_history_lock, acknowledge_recovery,
    apply_scan, backfill_history, compute_checksum, load_history,
    new_history, project_id_for, reconstruct_sources,
    repair_backfilled_sources, save_history,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity, dedupe,
)
from vulnora_cli.scanners import (
    STATUS_FAILED, STATUS_INVALID_OUTPUT, STATUS_NOT_APPLICABLE,
    STATUS_OK, STATUS_TIMEOUT, STATUS_UNAVAILABLE, ScannerResult,
)
from vulnora_cli.store import load_assessment, save_assessment

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner"}


@contextmanager
def fixture_copy(tmp_path: Path):
    """Copy of the vulnerable fixture, removed on exit: /tmp is a
    512 MB tmpfs and the 500 MB pre-flight floor leaves only ~12 MB of
    headroom, so fixture copies must not accumulate across the suite.

    Excludes path-bound identity state (.vulnora/history.json,
    state.json, history.lock): the fixture directory accumulates
    git-ignored Phase 4 artefacts from in-place verification scans,
    and copying them would make the copy inherit a foreign project_id
    (project-identity-mismatch instead of a clean first scan).
    .vulnora/assessments/ (backfill source) and cache/ (path-
    independent keys) are kept.
    """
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
    from vulnora_cli.normalize import Evidence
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


def set_disposition(root: Path, fid: str, disposition: str) -> None:
    with acquire_history_lock(root):
        history, status = load_history(root)
        assert status == "ok"
        history["findings"][fid]["disposition"] = disposition
        history["findings"][fid]["disposition_updated_at"] = "2026-11-30T00:00:00+00:00"
        save_history(root, history)


# --- Project identity ------------------------------------------------------
def test_project_id_deterministic_namespaced(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    pid = project_id_for(root)
    assert pid == project_id_for(root)
    expected = hashlib.sha256(
        f"{PROJECT_ID_NAMESPACE}|repository|{root.resolve()}".encode()).hexdigest()
    assert pid == expected
    other = tmp_path / "other"
    other.mkdir()
    assert project_id_for(other) != pid


# --- dedupe sources (correction A) -----------------------------------------
def test_dedupe_sources_trivy_osv_merge():
    trivy = make_finding(rule="CVE-2020-1", asset="package-lock.json",
                         scanner="trivy", line=None)
    osv = make_finding(rule="CVE-2020-1", asset="package-lock.json",
                       scanner="osv-scanner", line=None)
    assert trivy.id == osv.id
    merged = dedupe([trivy, osv])
    assert len(merged) == 1
    assert merged[0].sources == ["osv-scanner", "trivy"]
    assert merged[0].confidence == Confidence.corroborated


def test_dedupe_sources_unmerged():
    f = make_finding(scanner="gitleaks")
    assert dedupe([f])[0].sources == ["gitleaks"]


def test_finding_fields_survive_cache_round_trip(tmp_path):
    """Declared Pydantic fields survive model_validate (audit §5.1)."""
    f = make_finding()
    f.sources = ["semgrep"]
    f.lifecycle = "reappeared"
    f.possible_previous_id = "0123456789abcdef"
    f.disposition = "acknowledged"
    restored = Finding.model_validate(f.model_dump(mode="json"))
    assert restored.sources == ["semgrep"]
    assert restored.lifecycle == "reappeared"
    assert restored.possible_previous_id == "0123456789abcdef"
    assert restored.disposition == "acknowledged"


# --- Lifecycle rules 1-7 ----------------------------------------------------
def test_first_scan_all_new(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a, b = make_finding(asset="app/a.ts"), make_finding(rule="RULE-2", asset="app/b.ts")
    out = run_scan(root, [a, b])
    assert out["lifecycle_summary"] == {"new": 2, "existing": 0, "resolved": 0,
                                        "reappeared": 0, "coverage_gap": 0}
    assert out["previous_assessment_id"] is None
    assert out["resolved"] == []
    assert all(f.lifecycle == "new" for f in out["findings"])
    assert read_history(root)["findings"].keys() == {a.id, b.id}


def test_repeat_scan_all_existing_first_seen_preserved(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts")
    run_scan(root, [a], aid="111111111111")
    first_seen = read_history(root)["findings"][a.id]["first_seen"]
    out = run_scan(root, [make_finding(asset="app/a.ts")], aid="222222222222")
    assert out["lifecycle_summary"]["existing"] == 1
    assert out["lifecycle_summary"]["new"] == 0
    assert out["previous_assessment_id"] == "111111111111"
    f = out["findings"][0]
    assert f.lifecycle == "existing"
    assert f.first_seen == first_seen  # preserved verbatim
    assert f.last_seen >= first_seen


def test_resolved_then_reappeared(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts", rule="RULE-A")
    b = make_finding(asset="app/b.ts", rule="RULE-B")
    run_scan(root, [a, b], aid="111111111111")
    # B disappears with full coverage -> resolved, in the resolved array.
    out = run_scan(root, [make_finding(asset="app/a.ts", rule="RULE-A")],
                   aid="222222222222")
    assert out["lifecycle_summary"]["resolved"] == 1
    assert [f.id for f in out["resolved"]] == [b.id]
    resolved_f = out["resolved"][0]
    assert resolved_f.lifecycle == "resolved"
    assert resolved_f.first_seen == read_history(root)["findings"][b.id]["first_seen"]
    assert read_history(root)["findings"][b.id]["lifecycle"] == "resolved"
    assert read_history(root)["findings"][b.id]["resolved_at"] is not None
    # B comes back -> reappeared, count incremented, resolved_at cleared.
    out = run_scan(root, [make_finding(asset="app/a.ts", rule="RULE-A"),
                          make_finding(asset="app/b.ts", rule="RULE-B")],
                   aid="333333333333")
    assert out["lifecycle_summary"]["reappeared"] == 1
    rec = read_history(root)["findings"][b.id]
    assert rec["reappeared_count"] == 1
    assert rec["resolved_at"] is None
    assert out["findings"][1].lifecycle == "reappeared"


def test_disposition_persists_across_scans(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts")
    run_scan(root, [a], aid="111111111111")
    set_disposition(root, a.id, "acknowledged")
    out = run_scan(root, [make_finding(asset="app/a.ts")], aid="222222222222")
    f = out["findings"][0]
    assert f.disposition == "acknowledged"
    assert f.status == "acknowledged"
    assert read_history(root)["findings"][a.id]["disposition"] == "acknowledged"


def test_reappeared_despite_manual_resolution(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts", rule="RULE-A")
    b = make_finding(asset="app/b.ts", rule="RULE-B")
    run_scan(root, [a, b], aid="111111111111")
    run_scan(root, [make_finding(asset="app/a.ts", rule="RULE-A")],
             aid="222222222222")  # B resolved (lifecycle)
    set_disposition(root, b.id, "resolved")  # human marks it resolved too
    out = run_scan(root, [make_finding(asset="app/a.ts", rule="RULE-A"),
                          make_finding(asset="app/b.ts", rule="RULE-B")],
                   aid="333333333333")
    f = [x for x in out["findings"] if x.id == b.id][0]
    assert f.lifecycle == "reappeared"
    assert f.disposition == "resolved"  # never silently flipped to open
    assert f.reappeared_despite_manual_resolution is True


def test_possible_previous_id_single_candidate_only(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    old = make_finding(rule="RULE-1", asset="app/a.ts", line=10)
    run_scan(root, [old], aid="111111111111")
    # Line shifts 10 -> 20: new id, old id resolves (coverage ok).
    new = make_finding(rule="RULE-1", asset="app/a.ts", line=20)
    assert new.id != old.id
    out = run_scan(root, [new], aid="222222222222")
    assert out["findings"][0].possible_previous_id == old.id
    assert out["findings"][0].lifecycle == "new"
    # Nothing transferred: first_seen is now, disposition is open.
    assert out["findings"][0].first_seen != \
        read_history(root)["findings"][old.id]["first_seen"]
    assert out["findings"][0].disposition == "open"
    assert [f.id for f in out["resolved"]] == [old.id]


def test_possible_previous_id_ambiguous_none(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    old1 = make_finding(rule="RULE-1", asset="app/a.ts", line=10)
    old2 = make_finding(rule="RULE-1", asset="app/a.ts", line=30)
    run_scan(root, [old1, old2], aid="111111111111")
    new = make_finding(rule="RULE-1", asset="app/a.ts", line=20)
    out = run_scan(root, [new], aid="222222222222")
    assert out["findings"][0].possible_previous_id is None


# --- Coverage / safe resolution (§14e) --------------------------------------
@pytest.mark.parametrize("status", [STATUS_FAILED, STATUS_TIMEOUT,
                                    STATUS_INVALID_OUTPUT, STATUS_UNAVAILABLE,
                                    STATUS_NOT_APPLICABLE])
def test_scanner_failure_never_resolves(tmp_path, status):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts", rule="RULE-A", scanner="gitleaks")
    b = make_finding(asset="app/b.ts", rule="RULE-B", scanner="trivy")
    run_scan(root, [a, b], aid="111111111111")
    run_scan(root, [make_finding(asset="app/a.ts", rule="RULE-A", scanner="gitleaks"),
                    make_finding(asset="app/b.ts", rule="RULE-B", scanner="trivy")],
             aid="121212121212")  # both "existing" now
    results = ok_results("gitleaks", "semgrep", "osv-scanner")
    results["trivy"] = ScannerResult(status=status, detail="simulated")
    out = run_scan(root, [make_finding(asset="app/a.ts", rule="RULE-A",
                                       scanner="gitleaks")],
                   results=results, aid="222222222222")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["coverage_gap"] == 1
    assert out["resolved"] == []
    rec = read_history(root)["findings"][b.id]
    assert rec["lifecycle"] == "existing"  # no transition
    assert rec["coverage_gap"] is True


def test_partial_scanners_run_never_resolves_omitted(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts", rule="RULE-A", scanner="gitleaks")
    b = make_finding(asset="app/b.ts", rule="RULE-B", scanner="trivy")
    run_scan(root, [a, b], aid="111111111111")
    out = run_scan(root, [make_finding(asset="app/a.ts", rule="RULE-A",
                                       scanner="gitleaks")],
                   results=ok_results("gitleaks"),
                   wanted={"gitleaks"}, aid="222222222222")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["coverage_gap"] == 1


def test_scoped_semgrep_outside_target_never_resolves(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    s = make_finding(asset="app/a.ts", rule="RULE-S", scanner="semgrep")
    g = make_finding(asset="app/g.ts", rule="RULE-G", scanner="gitleaks")
    run_scan(root, [s, g], aid="111111111111")
    out = run_scan(root, [make_finding(asset="app/g.ts", rule="RULE-G",
                                       scanner="gitleaks")],
                   semgrep_targets=["app/other.ts"], aid="222222222222")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["coverage_gap"] == 1
    # Same run with the asset in the target set DOES resolve it.
    out = run_scan(root, [make_finding(asset="app/g.ts", rule="RULE-G",
                                       scanner="gitleaks")],
                   semgrep_targets=["app/a.ts"], aid="333333333333")
    assert out["lifecycle_summary"]["resolved"] == 1


def test_cache_hit_counts_as_coverage(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    b = make_finding(asset="package-lock.json", rule="CVE-2020-1",
                     scanner="trivy", line=None)
    run_scan(root, [b], aid="111111111111")
    results = ok_results("gitleaks", "semgrep", "osv-scanner")
    cached = ScannerResult(status=STATUS_OK)
    cached.cached = True
    cached.cache_status = "hit"
    results["trivy"] = cached
    out = run_scan(root, [], results=results, aid="222222222222")
    assert out["lifecycle_summary"]["resolved"] == 1


def test_first_scan_resolves_nothing_even_when_absent(tmp_path):
    """Backfill case: findings in old assessments but absent now are
    NOT resolved on the first Phase 4 scan."""
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts")
    b = make_finding(asset="app/b.ts", rule="RULE-B")
    # Craft two old assessments containing A and B.
    from vulnora_cli.discovery import discover
    disc = discover(root)
    save_assessment(root, disc, [a, b], {}, target=str(root))
    out = run_scan(root, [make_finding(asset="app/a.ts")], aid="222222222222")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["existing"] == 1  # A backfilled
    assert out["lifecycle_summary"]["new"] == 0


# --- Backfill (correction B) -------------------------------------------------
def test_backfill_from_assessments(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts")
    a_dict = a.model_dump(mode="json")
    a_dict["status"] = "acknowledged"
    a_dict["disposition"] = "acknowledged"
    b = make_finding(asset="app/b.ts", rule="RULE-B")
    assessments = [
        {"id": "111111111111", "created_at": "2026-11-01T00:00:00+00:00",
         "findings": [a_dict, b.model_dump(mode="json")], "resolved": []},
        {"id": "222222222222", "created_at": "2026-11-02T00:00:00+00:00",
         "findings": [a_dict], "resolved": []},
    ]
    history = backfill_history(root, project_id_for(root), assessments)
    assert set(history["findings"]) == {a.id, b.id}
    rec_a = history["findings"][a.id]
    assert rec_a["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert rec_a["last_seen"] == "2026-11-02T00:00:00+00:00"
    assert rec_a["lifecycle"] == "existing"
    assert rec_a["disposition"] == "acknowledged"  # from latest snapshot
    assert rec_a["last_assessment_id"] == "222222222222"
    rec_b = history["findings"][b.id]
    assert rec_b["first_seen"] == rec_b["last_seen"] == "2026-11-01T00:00:00+00:00"
    assert rec_b["disposition"] == "open"
    assert history["updated_by_assessment"] == "222222222222"


def test_backfill_includes_resolved_array(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    b = make_finding(asset="app/b.ts", rule="RULE-B")
    assessments = [
        {"id": "111111111111", "created_at": "2026-11-01T00:00:00+00:00",
         "findings": [], "resolved": [b.model_dump(mode="json")]},
    ]
    history = backfill_history(root, project_id_for(root), assessments)
    assert b.id in history["findings"]


# --- History file integrity --------------------------------------------------
def test_load_history_checksum_and_version(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    a = make_finding(asset="app/a.ts")
    run_scan(root, [a], aid="111111111111")
    path = root / ".vulnora" / "history.json"
    # Tamper without updating the checksum -> corrupt.
    data = json.loads(path.read_text())
    data["findings"][a.id]["lifecycle"] = "resolved"
    path.write_text(json.dumps(data))
    with acquire_history_lock(root):
        _, status = load_history(root)
    assert status == "corrupt"
    # Unknown higher format version -> corrupt (fail closed).
    data["format_version"] = 99
    data["checksum"] = compute_checksum(data["findings"])
    path.write_text(json.dumps(data))
    with acquire_history_lock(root):
        _, status = load_history(root)
    assert status == "corrupt"


def test_project_id_mismatch_discards_stored_history(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    pid = project_id_for(root)
    stale = new_history("0" * 64)
    stale["findings"]["0123456789abcdef"] = {
        "first_seen": "2026-01-01T00:00:00+00:00",
        "last_seen": "2026-01-01T00:00:00+00:00", "lifecycle": "existing",
        "disposition": "acknowledged", "disposition_unrecoverable": False,
        "disposition_updated_at": None, "last_assessment_id": "111111111111",
        "resolved_at": None, "reappeared_count": 0, "coverage_gap": False,
        "possible_previous_id": None, "scanner": "semgrep",
        "sources": ["semgrep"], "rule_id": "RULE-X", "asset": "app/x.ts",
        "severity": "high", "title": "stale finding"}
    with acquire_history_lock(root):
        save_history(root, stale)
    a = make_finding(asset="app/a.ts")
    out = run_scan(root, [a], aid="222222222222")
    assert out["project_id_mismatch"] == {"stored": "0" * 64, "computed": pid}
    assert "0" * 64 in out["warnings"][0] and pid in out["warnings"][0]
    assert out["previous_assessment_id"] is None
    assert out["lifecycle_summary"]["new"] == 1
    # Old content was NOT merged: only the observed finding is present.
    assert set(read_history(root)["findings"]) == {a.id}
    assert read_history(root)["project_id"] == pid


# --- Lock discipline (D7 / C1) ----------------------------------------------
def test_concurrent_writers_serialized_across_replace(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    pid = project_id_for(root)
    with acquire_history_lock(root):
        save_history(root, new_history(pid))

    def writer(i: int):
        fid = f"{i:016x}"
        with acquire_history_lock(root):
            history, status = load_history(root)
            assert status == "ok"
            history["findings"][fid] = {
                "first_seen": "2026-11-30T00:00:00+00:00",
                "last_seen": "2026-11-30T00:00:00+00:00",
                "lifecycle": "new", "disposition": "open",
                "disposition_unrecoverable": False,
                "disposition_updated_at": None,
                "last_assessment_id": "aabbccddeeff", "resolved_at": None,
                "reappeared_count": 0, "coverage_gap": False,
                "possible_previous_id": None, "scanner": "semgrep",
                "sources": ["semgrep"], "rule_id": "RULE-W",
                "asset": "app/w.ts", "severity": "low", "title": "w"}
            save_history(root, history)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    history = read_history(root)
    assert len(history["findings"]) == 8  # no lost update
    assert history["checksum"] == compute_checksum(history["findings"])


def test_concurrent_apply_scans_no_lost_updates(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    results = [None, None]

    def scan(i: int):
        f = make_finding(asset=f"app/f{i}.ts", rule=f"RULE-{i}")
        results[i] = run_scan(root, [f], aid=f"{i:012x}")

    threads = [threading.Thread(target=scan, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    history = read_history(root)
    assert len(history["findings"]) == 2
    assert history["checksum"] == compute_checksum(history["findings"])


def test_no_flock_targets_history_json():
    """The forbidden pattern (locking history.json itself) is absent:
    no flock call targets history.json — only the stable lock file."""
    src = Path(history_mod.__file__).read_text()
    for line in src.splitlines():
        # Only actual flock() calls count; docstrings/comments explaining
        # the discipline mention both words legitimately.
        assert not ("flock(" in line and "history.json" in line), line
    assert "history_lock_path" in src
    assert "acquire_history_lock" in src


# --- save_assessment extension ------------------------------------------------
def test_save_assessment_resolved_not_counted(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    from vulnora_cli.discovery import discover
    disc = discover(root)
    a = make_finding(asset="app/a.ts")
    b = make_finding(asset="app/b.ts", rule="RULE-B")
    b.lifecycle = "resolved"
    data = save_assessment(root, disc, [a], {}, target=str(root),
                           aid="aabbccddeeff", project_id="pid123",
                           previous_assessment_id="111111111111",
                           scan_mode="full",
                           change_summary={"added": [], "fallback_full_scan": True,
                                           "fallback_reason": "no-prior-state"},
                           lifecycle_summary={"new": 0, "existing": 1,
                                              "resolved": 1, "reappeared": 0,
                                              "coverage_gap": 0},
                           resolved=[b])
    assert data["summary"]["total"] == 1  # observed only
    assert len(data["resolved"]) == 1
    assert data["resolved"][0]["lifecycle"] == "resolved"
    assert data["project_id"] == "pid123"
    assert data["assessment_type"] == "repository"
    assert data["previous_assessment_id"] == "111111111111"


# --- Real vulnerable fixture: first Phase 4 scan -----------------------------
def test_first_phase4_scan_on_vulnerable_fixture_is_existing_not_new(tmp_path, monkeypatch):
    """Correction B on the real fixture, Stage 6 shape: the first
    Stage 6 scan on a fixture copy shows all 51 findings as
    `existing`, never `new` — the Stage 5 id_aliases migration runs
    in apply_scan, merging the old member records into the two
    canonical records (first_seen backfilled to the earliest member
    first_seen) instead of leaving the canonicals `new` and their
    member ids to resolve on the next scan. The 5 old member ids are
    superseded_by their canonical id and never appear as resolved.

    The prior state the backfill needs is built by the test itself
    (_build_legacy_fixture_state): four legacy + Stage 5 assessments
    in the copy's own .vulnora/assessments/, reproducing the old
    scan residue's backfill-visible shape (110 legacy ids + 2
    canonicals). No assertion below is weakened relative to the
    residue-fed version."""
    # /tmp is a 512 MB tmpfs on this VM; the 500 MB pre-flight floor
    # would otherwise fail spuriously as pytest tmp dirs accumulate.
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    from vulnora_cli.__main__ import main
    with fixture_copy(tmp_path) as copy:
        _build_legacy_fixture_state(copy)
        rc = main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        assessments = sorted((copy / ".vulnora" / "assessments").glob("*.json"),
                             key=lambda p: p.stat().st_mtime)
        data = json.loads(assessments[-1].read_text())
        assert data["summary"]["total"] == 51  # Stage 5: 54 -> 51
        by_sev = data["summary"]["by_severity"]
        assert (by_sev["critical"], by_sev["high"], by_sev["medium"], by_sev["low"]) == (5, 21, 21, 4)
        assert data["lifecycle_summary"] == {"new": 0, "existing": 51, "resolved": 0,
                                             "reappeared": 0, "coverage_gap": 0}
        assert data["previous_assessment_id"] is None
        assert data["scan_mode"] == "full"
        assert data["change_summary"]["fallback_full_scan"] is True
        assert data["change_summary"]["fallback_reason"] == "no-prior-state"
        history = read_history(copy)
        # Backfill groups across ALL accumulated assessments
        # (correction B), so history carries 112 records: the 110
        # Phase 4 records plus the 2 canonical records created by
        # the Stage 5 verification assessments. All 51 current
        # findings are "existing"; the canonicals' first_seen is
        # backfilled to the earliest member first_seen (the
        # pre-Stage-5 003-env predecessor for the service-role
        # canonical).
        assert len(history["findings"]) == 112
        current_ids = {f["id"] for f in data["findings"]}
        assert current_ids <= set(history["findings"])
        canonical_ids = {f["id"] for f in data["findings"]
                         if f.get("canonical_id")}
        assert len(canonical_ids) == 2
        assert all(history["findings"][fid]["lifecycle"] == "existing"
                   for fid in current_ids)
        assert all(history["findings"][fid]["first_seen"] is not None
                   for fid in current_ids)
        service_canon = next(
            fid for fid in canonical_ids
            if history["findings"][fid]["rule_id"] == "jwt"
            and len(history["findings"][fid]["sources"]) == 4)
        anon_canon = next(fid for fid in canonical_ids
                          if fid != service_canon)
        assert history["findings"][service_canon]["first_seen"] == \
            "2026-11-29T18:06:49.760749+00:00"
        assert history["findings"][anon_canon]["first_seen"] == \
            "2026-11-29T18:23:25.586031+00:00"
        for mid in ("8dd2447e12d41b24", "6eb312f93cfd2e19",
                    "b479de10d5e4965c", "efdd380f18febe19"):
            assert history["id_aliases"][mid] == service_canon
            assert history["findings"][mid]["superseded_by"] == service_canon
        assert history["id_aliases"]["cb26ebbe185aae17"] == anon_canon
        assert history["findings"]["cb26ebbe185aae17"]["superseded_by"] == \
            anon_canon

# --- Backfill provenance (review §1: sources must be a safe superset) -----
def _legacy_record(fid, scanner, rule, asset, confidence="corroborated",
                   first="2026-11-01T00:00:00+00:00",
                   last="2026-11-01T00:00:00+00:00", severity="high"):
    """One pre-Phase-4 finding entry: single source_scanner, no sources."""
    return {"id": fid, "source_scanner": scanner, "rule_id": rule,
            "asset": asset, "confidence": confidence, "severity": severity,
            "title": f"{rule} in {asset}",
            "first_seen": first, "last_seen": last, "status": "open"}


def _legacy_assessment(aid, created, records, scanners_ran):
    return {"id": aid, "created_at": created,
            "scanner_status": {n: "ok" for n in scanners_ran},
            "findings": records, "resolved": []}


# --- Self-built legacy state (PR #10 round 4) -------------------------------
# The two real-fixture tests below used to read the source fixture's
# git-ignored .vulnora/assessments/ (33 MB, 150+ files of old scan
# residue). On a fresh checkout that residue does not exist, so each
# test builds the same state itself: four assessments written into the
# copy's own .vulnora/assessments/ after removing any inherited files.
# The state reproduces the residue's backfill-visible shape exactly:
# 110 distinct pre-Stage-5 finding ids (54 in the latest legacy scan,
# 56 only in older scans) plus the 2 Stage 5 canonical findings, so
# the backfilled history still carries 112 records and the lifecycle
# outcomes below are unchanged. Only the backfill-visible fields are
# reproduced (id, rule, asset, scanner, confidence, severity); the
# finding ids are embedded verbatim — backfill never recomputes them.
_LEGACY_OLD1_CREATED = "2026-11-29T18:06:49.760749+00:00"   # earliest 003-env scan
_LEGACY_OLD2_CREATED = "2026-11-29T18:23:25.586031+00:00"   # earliest member scan
_LEGACY_LATEST_CREATED = "2026-11-30T12:56:22.255873+00:00"  # latest legacy scan
_LEGACY_STAGE5_CREATED = "2026-12-01T06:39:24.399781+00:00"  # golden assessment

# (id, rule_id, asset, source_scanner, confidence, severity) for the 56
# legacy finding ids present in older assessments but absent from the
# latest legacy scan: 41 corroborated CVE/GHSA findings (Trivy+OSV, so
# they are a coverage gap when OSV fails) and 15 single-source findings
# (which resolve). Asset strings are verbatim history — the absolute
# paths are pre-Stage-5 ids whose assets were never relativised, and
# the .***REDACTED***.json names are redaction artefacts. They must NOT
# be "cleaned": the canonical migration's D2 predecessor matching keys
# on (rule_id, asset), and a relativised asset would claim a wrong
# predecessor (e.g. the absolute-path jwt record would match the
# .env.local jwt member).
_HISTORICAL_LEGACY_FINDINGS = [
    ('008611d8c65db04e', 'CVE-2026-29057', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('00bac19f65c60a11', 'CVE-2026-64647', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('064df51ced641993', 'generic-api-key', '.***REDACTED***.json', 'gitleaks', 'single-source', 'high'),
    ('06870b13f70b7332', 'CVE-2026-64645', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('07a7b087a2ff40d5', 'CVE-2026-44577', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('08befae2b55ce504', 'jwt', '/home/hatch/workspace/vulnora/fixtures/vulnerable-nextjs-supabase/.env.local', 'gitleaks', 'single-source', 'high'),
    ('09f0e467290ac6d1', 'VULNORA-SUPABASE-001', 'supabase/migrations/001_init.sql', 'vulnora-check', 'single-source', 'high'),
    ('0dc2258e8f5d287c', 'CVE-2021-23337', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('0fab9662620901ad', 'VULNORA-NEXTJS-002', 'app/api/notes/route.ts', 'vulnora-check', 'single-source', 'high'),
    ('1b48cc71cf963d8c', 'CVE-2026-75604', 'package-lock.json', 'trivy', 'corroborated', 'critical'),
    ('23ce14fe784a3ecb', 'home.hatch.workspace.vulnora.rules.vulnora-supabase-service-role-in-code', 'lib/supabase-client.ts', 'semgrep', 'single-source', 'critical'),
    ('2927eaa4ee7bd82a', 'rules.vulnora-nextjs-dangerously-set-inner-html', '/home/hatch/workspace/vulnora/fixtures/vulnerable-nextjs-supabase/app/page.tsx', 'semgrep', 'single-source', 'medium'),
    ('2988f59d93784667', 'CVE-2026-64646', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('2fe53376badc71e0', 'CVE-2026-44572', 'package-lock.json', 'trivy', 'corroborated', 'low'),
    ('30acd80bb419251a', 'CVE-2026-4800', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('33e7f39f715f274e', 'CVE-2026-64643', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('36c1868b2c90959c', 'VULNORA-SUPABASE-002', 'supabase/migrations/001_init.sql', 'vulnora-check', 'single-source', 'high'),
    ('3c82222e9a9536b6', 'CVE-2026-64648', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('41ad919ca7b1aaf3', 'rules.vulnora-supabase-service-role-in-code', '/home/hatch/workspace/vulnora/fixtures/vulnerable-nextjs-supabase/lib/supabase-client.ts', 'semgrep', 'single-source', 'high'),
    ('48b8120d2635ddbd', 'GHSA-5j59-xgg2-r9c4', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('4fbce5aaaee9f241', 'CVE-2026-94482', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('5143eca868ac2e36', 'CVE-2026-44582', 'package-lock.json', 'trivy', 'corroborated', 'low'),
    ('53ca609e0452ecb9', 'CVE-2020-28500', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('5658e6f8105af015', 'CVE-2024-34351', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('583d54aaaf78d117', 'CVE-2026-44581', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('5a7937bec4d07bdc', 'CVE-2024-47831', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('5b2caa73c3ae6696', 'CVE-2026-44578', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('69069ea4256ef763', 'generic-api-key', '.vulnora/cache/index.json', 'gitleaks', 'single-source', 'high'),
    ('72bc28980754c09c', 'CVE-2025-48068', 'package-lock.json', 'trivy', 'corroborated', 'low'),
    ('7a0d5014e891fca2', 'VULNORA-NEXTJS-004', 'middleware.ts', 'vulnora-check', 'single-source', 'medium'),
    ('81292b56aaed4520', 'CVE-2025-13465', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('8289498758939f2a', 'CVE-2026-44573', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('8bfd1fb48624a5b3', 'CVE-2025-29927', 'package-lock.json', 'trivy', 'corroborated', 'critical'),
    ('926caa1102dd8e8a', 'GHSA-8h8q-6873-q5fj', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('950abb62cbf1ac7d', 'CVE-2025-55173', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('97055669f278c5f8', 'GHSA-q4gf-8mx6-v5v3', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('999f878afff177f2', 'CVE-2024-46982', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('9a317a0626b7739c', 'GHSA-2464-fhr4-w9xw', 'package-lock.json', 'trivy', 'corroborated', 'critical'),
    ('a09a96d4b3ac1ac8', 'GHSA-mwv6-3258-q52c', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('a269eb2242e8a8ef', 'GHSA-2xp9-vwfh-vxw4', 'package-lock.json', 'trivy', 'corroborated', 'critical'),
    ('a822d276c462190d', 'CVE-2025-59471', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('acb8dee1fd7988ab', 'VULNORA-SUPABASE-003', 'supabase/migrations/001_init.sql', 'vulnora-check', 'single-source', 'medium'),
    ('b49819eb55613c4c', 'generic-api-key', '.***REDACTED***.json', 'gitleaks', 'single-source', 'high'),
    ('ba07a1cb12f6808a', 'VULNORA-NEXTJS-001', 'app/actions/notes.ts', 'vulnora-check', 'single-source', 'high'),
    ('bad4aa8b3752bc53', 'CVE-2025-57822', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('bc3e3ccca600c590', 'CVE-2025-32421', 'package-lock.json', 'trivy', 'corroborated', 'low'),
    ('bcf3c7f5abf7b0e3', 'CVE-2024-56332', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('bf2166a87b94517e', 'CVE-2026-119348', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('c451d0fae399bef8', 'CVE-2024-51479', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('ccd79afa683d782c', 'CVE-2025-57752', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('cdd9c2016d4dec1c', 'home.hatch.workspace.vulnora.rules.vulnora-nextjs-dangerously-set-inner-html', 'app/page.tsx', 'semgrep', 'single-source', 'medium'),
    ('e4c4f759a2184c6c', 'CVE-2026-64641', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('f54835c1d2648d27', 'GHSA-h25m-26qc-wcjf', 'package-lock.json', 'trivy', 'corroborated', 'high'),
    ('f67afb2c60acb11f', 'CVE-2026-44580', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
    ('f8fa9be3ac3b5754', 'VULNORA-NEXTJS-003', '.env.local', 'vulnora-check', 'single-source', 'critical'),
    ('fe507f05163f5798', 'CVE-2026-27980', 'package-lock.json', 'trivy', 'corroborated', 'medium'),
]

# (member id, evidence line, confidence, provenance) for the 5 raw
# findings the Stage 5 canonicalisation merged into the 2 canonical
# findings. Title/description/category come from the golden file's
# merged_from entries at build time; the id is a fingerprint of
# (rule_id, asset, line), so rebuilding from those fields reproduces
# the pinned id exactly (asserted in _build_legacy_fixture_state).
_MEMBER_SPECS = [
    ("8dd2447e12d41b24", 3, "corroborated", "deterministic"),
    ("b479de10d5e4965c", 5, "single-source", "deterministic"),
    ("6eb312f93cfd2e19", 3, "single-source", "vulnora-check"),
    ("cb26ebbe185aae17", 2, "corroborated", "deterministic"),
    ("efdd380f18febe19", None, "single-source", "vulnora-check"),
]


def _member_finding(spec, merged_by_id):
    """Rebuild one pre-Stage-5 member finding from its golden
    merged_from entry. efdd380f18febe19 has no merged_from entry of
    its own: it is the same finding text as the 003-client member
    05059aa80e1ae932 with a None line (the line drifted between
    scans), so that entry supplies its title/description."""
    mid, line, conf, prov = spec
    src = merged_by_id.get(mid) or merged_by_id["05059aa80e1ae932"]
    return Finding.new(
        title=src["title"], description=src["description"],
        category=src.get("category", "secret"),
        severity=Severity(src["severity"]),
        confidence=Confidence(conf),
        source_scanner=src["source_scanner"], rule_id=src["rule_id"],
        asset=src["asset"],
        cwe=src.get("cwe"), owasp=src.get("owasp"),
        evidence=[Evidence(file=src["asset"], line=line,
                           excerpt=f"{src['rule_id']} in {src['asset']} "
                                   "(value redacted)",
                           scanner_rule_id=src["rule_id"])],
        impact=src.get("impact", ""), remediation=src.get("remediation", ""),
        provenance=Provenance(prov))


def _build_legacy_fixture_state(copy):
    """Write the four legacy + Stage 5 assessments the real-fixture
    tests need into copy/.vulnora/assessments/, after removing any
    inherited residue files (the source fixture's git-ignored
    assessments/ must not leak into the copy: on a fresh checkout it
    does not exist at all).

    * OLD1 (2026-11-29T18:06:49): the lone 003-env predecessor
      f8fa9be3ac3b5754 — the service canonical backfills its
      first_seen to this timestamp.
    * OLD2 (2026-11-29T18:23:25): the other 55 historical ids plus
      the 4 members first seen here — the anon canonical backfills
      its first_seen to this timestamp.
    * LATEST (2026-11-30T12:56:22): the 54 findings of the latest
      legacy scan (49 golden findings + the 5 members).
    * STAGE5 (2026-12-01T06:39:24): the golden file's 2 canonical
      findings, so backfill creates the canonical records and their
      alias map. The service canonical's merged_from gains the
      long-form semgrep member 23ce14fe784a3ecb, which an earlier
      Stage 5 verification scan merged; efdd380f18febe19 is
      deliberately NOT listed — the migration claims it as the D2
      predecessor of the 003-client member instead.
    """
    golden = json.loads(
        (REPO / "tests" / "fixtures" / "stored-vulnerable-assessment.json")
        .read_text())
    canonicals = [json.loads(json.dumps(f)) for f in golden["findings"]
                  if f.get("canonical_id")]
    regular = [f for f in golden["findings"] if not f.get("canonical_id")]
    assert len(canonicals) == 2 and len(regular) == 49
    merged_by_id = {}
    for f in canonicals:
        for m in f.get("merged_from") or []:
            merged_by_id[m["id"]] = m
    members = [_member_finding(spec, merged_by_id) for spec in _MEMBER_SPECS]
    for spec, f in zip(_MEMBER_SPECS, members):
        assert f.id == spec[0], (spec[0], f.id)
    current = [Finding.model_validate(f) for f in regular] + members
    assert len(current) == 54

    adir = copy / ".vulnora" / "assessments"
    if adir.exists():
        for p in adir.glob("*.json"):
            p.unlink()
    adir.mkdir(parents=True, exist_ok=True)
    scanners = ["gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check"]
    hist_by_id = {row[0]: row for row in _HISTORICAL_LEGACY_FINDINGS}
    assert len(hist_by_id) == 56

    def _historical_entry(row, created):
        # Row order is (id, rule, asset, scanner, confidence, severity);
        # _legacy_record takes (fid, scanner, rule, asset, ...).
        fid, rule, asset, scanner, confidence, severity = row
        return _legacy_record(fid, scanner, rule, asset, confidence,
                              first=created, last=created,
                              severity=severity)

    old1 = _legacy_assessment(
        "4247e9ecf390", _LEGACY_OLD1_CREATED,
        [_historical_entry(hist_by_id["f8fa9be3ac3b5754"],
                           _LEGACY_OLD1_CREATED)],
        scanners)
    old2_entries = [
        _historical_entry(hist_by_id[fid], _LEGACY_OLD2_CREATED)
        for fid in sorted(hist_by_id) if fid != "f8fa9be3ac3b5754"]
    old2_entries += [f.model_dump(mode="json") for f in members
                     if f.id != "efdd380f18febe19"]
    old2 = _legacy_assessment("ddef8612d703", _LEGACY_OLD2_CREATED,
                              old2_entries, scanners)
    latest = _legacy_assessment(
        "29212efb78de", _LEGACY_LATEST_CREATED,
        [f.model_dump(mode="json") for f in current], scanners)
    svc = next(f for f in canonicals if f["id"] == "814ff0f2385d19cd")
    svc["merged_from"].append(
        {"id": "23ce14fe784a3ecb",
         "rule_id": "home.hatch.workspace.vulnora.rules.vulnora-supabase-service-role-in-code",
         "source_scanner": "semgrep", "asset": "lib/supabase-client.ts",
         "title": "Service-role key referenced in code — it bypasses RLS; "
                  "it must stay server-only.",
         "severity": "critical"})
    stage5 = {"id": "815c6d0ee1f0", "created_at": _LEGACY_STAGE5_CREATED,
              "project": str(copy), "project_id": project_id_for(copy),
              "scanner_status": {n: "ok" for n in scanners},
              "findings": canonicals, "resolved": []}
    for name, data in (("4247e9ecf390", old1), ("ddef8612d703", old2),
                       ("29212efb78de", latest), ("815c6d0ee1f0", stage5)):
        (adir / f"{name}.json").write_text(json.dumps(data))


def test_backfill_corroborated_cve_reconstructs_both_sources(tmp_path):
    """A corroborated CVE whose old record names only Trivy is a
    Trivy+OSV finding: dedupe discarded the co-producer list, so the
    backfill must reconstruct the SUPERSET, never a guessed subset."""
    root = tmp_path / "proj"
    root.mkdir()
    rec = _legacy_record("0123456789abcdef", "trivy", "CVE-2020-1",
                         "package-lock.json")
    history = backfill_history(
        root, project_id_for(root),
        [_legacy_assessment("aabbccddeeff", "2026-11-01T00:00:00+00:00",
                            [rec], ["trivy", "osv-scanner"])])
    assert history["findings"]["0123456789abcdef"]["sources"] == [
        "osv-scanner", "trivy"]


def test_backfill_corroborated_jwt_reconstructs_both_sources(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    rec = _legacy_record("0123456789abcdef", "gitleaks", "jwt", ".env.local")
    history = backfill_history(
        root, project_id_for(root),
        [_legacy_assessment("aabbccddeeff", "2026-11-01T00:00:00+00:00",
                            [rec], ["gitleaks", "trivy"])])
    assert history["findings"]["0123456789abcdef"]["sources"] == [
        "gitleaks", "trivy"]


def test_backfill_unions_sources_across_occurrences(tmp_path):
    """A finding seen by OSV in an older run and by Trivy in a newer
    run is a two-source finding: the backfill must union across ALL
    occurrences, not keep only the newest record's singleton."""
    root = tmp_path / "proj"
    root.mkdir()
    old = _legacy_record("0123456789abcdef", "osv-scanner", "CVE-2020-1",
                         "package-lock.json", confidence="single_source",
                         first="2026-11-01T00:00:00+00:00",
                         last="2026-11-01T00:00:00+00:00")
    new = _legacy_record("0123456789abcdef", "trivy", "CVE-2020-1",
                         "package-lock.json", confidence="single_source",
                         first="2026-11-02T00:00:00+00:00",
                         last="2026-11-02T00:00:00+00:00")
    history = backfill_history(
        root, project_id_for(root),
        [_legacy_assessment("aabbccddeeff", "2026-11-01T00:00:00+00:00",
                            [old], ["osv-scanner"]),
         _legacy_assessment("112233445566", "2026-11-02T00:00:00+00:00",
                            [new], ["trivy"])])
    assert history["findings"]["0123456789abcdef"]["sources"] == [
        "osv-scanner", "trivy"]


def test_backfilled_cve_never_resolves_when_osv_fails(tmp_path, monkeypatch):
    """End-to-end on the real fixture: the 41 stale CVE/GHSA findings
    are corroborated Trivy+OSV findings. With OSV failed on the second
    full-coverage scan they must be coverage_gap, never resolved; only
    the 15 genuinely single-source stale findings may resolve.

    The legacy assessments are built by the test itself
    (_build_legacy_fixture_state) in the copy's own
    .vulnora/assessments/: the latest has the 54 pre-Stage-5 findings
    (no project_id), and older ones carry the 56 stale ids whose
    resolution behaviour this test pins. No assertion below is
    weakened relative to the residue-fed version."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        _build_legacy_fixture_state(copy)
        adir = copy / ".vulnora" / "assessments"
        pre = [json.loads(p.read_text()) for p in adir.glob("*.json")
               if "project_id" not in json.loads(p.read_text())]
        assert len(pre) >= 1
        latest = max(pre, key=lambda a: a["created_at"])
        current = [Finding.model_validate(f) for f in latest["findings"]]
        assert len(current) == 54
        all5 = set(ALL_SCANNERS) | {"vulnora-check"}
        ok5 = {n: ScannerResult(status=STATUS_OK) for n in all5}
        # Scan 1: first Phase 4 scan — backfill, resolves nothing.
        s1 = run_scan(
            copy, [Finding.model_validate(f.model_dump(mode="json"))
                   for f in current],
            results=dict(ok5), wanted=set(all5), aid="aabbccddeeff")
        assert s1["lifecycle_summary"] == {"new": 0, "existing": 54,
                                           "resolved": 0, "reappeared": 0,
                                           "coverage_gap": 0}
        # Stage 6: backfill now also carries the 2 canonical records
        # created by the Stage 5 verification assessments (110 + 2).
        assert len(read_history(copy)["findings"]) == 112
        # Scan 2: same 54 findings, OSV failed.
        failed_osv = dict(ok5)
        failed_osv["osv-scanner"] = ScannerResult(
            status=STATUS_FAILED, detail="simulated OSV failure")
        s2 = run_scan(
            copy, [Finding.model_validate(f.model_dump(mode="json"))
                   for f in current],
            results=failed_osv, wanted=set(all5), aid="112233445566")
        assert s2["lifecycle_summary"]["resolved"] == 15, s2["lifecycle_summary"]
        assert s2["lifecycle_summary"]["coverage_gap"] == 41, s2["lifecycle_summary"]
        resolved_rules = [f.rule_id for f in s2["resolved"]]
        assert not any(r.startswith(("CVE-", "GHSA-")) for r in resolved_rules), \
            f"CVE/GHSA findings resolved while OSV failed: {resolved_rules}"


def test_repair_backfilled_sources_widens_only(tmp_path):
    """repair_backfilled_sources widens a narrowed pre-fix record to
    the reconstructed superset and touches nothing else."""
    root = tmp_path / "proj"
    root.mkdir()
    pid = project_id_for(root)
    rec = _legacy_record("0123456789abcdef", "trivy", "CVE-2020-1",
                         "package-lock.json")
    assessment = _legacy_assessment("aabbccddeeff",
                                    "2026-11-01T00:00:00+00:00", [rec],
                                    ["trivy", "osv-scanner"])
    adir = root / ".vulnora" / "assessments"
    adir.mkdir(parents=True)
    (adir / "aabbccddeeff.json").write_text(json.dumps(assessment))
    history = backfill_history(root, pid, [assessment])
    assert history["findings"]["0123456789abcdef"]["sources"] == [
        "osv-scanner", "trivy"]
    # Simulate a pre-fix history: narrowed sources, no repair marker.
    history["findings"]["0123456789abcdef"]["sources"] = ["trivy"]
    history["findings"]["0123456789abcdef"]["disposition"] = "acknowledged"
    history.pop("sources_repair_version", None)
    save_history(root, history)
    with acquire_history_lock(root):
        loaded, status = load_history(root)
    assert status == "ok"
    assert repair_backfilled_sources(root, loaded) is True
    rec2 = loaded["findings"]["0123456789abcdef"]
    assert rec2["sources"] == ["osv-scanner", "trivy"]
    assert rec2["disposition"] == "acknowledged"  # untouched
    assert rec2["lifecycle"] == "existing"  # untouched
    assert rec2["first_seen"] == "2026-11-01T00:00:00+00:00"  # untouched
    assert loaded["sources_repair_version"] == 1
    assert repair_backfilled_sources(root, loaded) is False


def test_load_assessment_preserves_project_identity(tmp_path):
    """D-2: load_assessment must not redact project/project_id. A long
    digit-containing path used to be destroyed wholesale by
    whole-dict redaction; only finding payloads are redacted now."""
    root = tmp_path / "p4srv1234567890" / "proj"
    root.mkdir(parents=True)
    pid = project_id_for(root)
    assert len(str(root)) >= 32
    f = make_finding(scanner="gitleaks")
    f.evidence = [Evidence(file=".env", line=1,
                           excerpt="AWS key AKIAIOSFODNN7EXAMPLE leaked",
                           scanner_rule_id="aws-access-key-id")]
    data = {"id": "aabbccddeeff", "created_at": "2026-11-30T00:00:00+00:00",
            "project": str(root), "project_id": pid,
            "findings": [f.model_dump(mode="json")], "resolved": [],
            "summary": {"total": 1}}
    d = root / ".vulnora" / "assessments"
    d.mkdir(parents=True)
    (d / "aabbccddeeff.json").write_text(json.dumps(data))
    loaded = load_assessment(root, "aabbccddeeff")
    assert loaded["project"] == str(root)
    assert loaded["project_id"] == pid
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(loaded["findings"])
