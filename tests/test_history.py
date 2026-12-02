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
    superseded_by their canonical id and never appear as resolved."""
    # /tmp is a 512 MB tmpfs on this VM; the 500 MB pre-flight floor
    # would otherwise fail spuriously as pytest tmp dirs accumulate.
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    from vulnora_cli.__main__ import main
    with fixture_copy(tmp_path) as copy:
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
                   last="2026-11-01T00:00:00+00:00"):
    """One pre-Phase-4 finding entry: single source_scanner, no sources."""
    return {"id": fid, "source_scanner": scanner, "rule_id": rule,
            "asset": asset, "confidence": confidence, "severity": "high",
            "title": f"{rule} in {asset}",
            "first_seen": first, "last_seen": last, "status": "open"}


def _legacy_assessment(aid, created, records, scanners_ran):
    return {"id": aid, "created_at": created,
            "scanner_status": {n: "ok" for n in scanners_ran},
            "findings": records, "resolved": []}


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
    the 15 genuinely single-source stale findings may resolve."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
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
