"""Phase 4 tests: change detection, state.json, scoped Semgrep (D6).

Covers audit §8/§9/§14f/§14i (incremental). Unit tests use synthetic
projects; fixture tests use a copy of the vulnerable fixture (never the
real fixture). No real secrets are used.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import history as history_mod
from vulnora_cli import state as state_mod
from vulnora_cli.cache import Cache, build_cache_keys
from vulnora_cli.discovery import discover
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity
from vulnora_cli.scanners import (
    STATUS_OK, ScannerResult, run_all_scanners, run_semgrep,
)
from vulnora_cli import __main__ as main_mod

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"


@contextmanager
def fixture_copy(tmp_path: Path):
    """Copy of the vulnerable fixture, removed on exit (see
    test_history.py: /tmp headroom above the 500 MB pre-flight floor
    is only ~12 MB)."""
    copy = tmp_path / "vulnerable-nextjs-supabase"
    shutil.copytree(VULN, copy)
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


def make_project(tmp_path: Path, name: str = "proj") -> Path:
    root = tmp_path / name
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text(json.dumps({
        "name": name, "dependencies": {"next": "14.0.0", "react": "18.2.0"}}))
    (root / "package-lock.json").write_text(json.dumps(
        {"name": name, "lockfileVersion": 3, "packages": {}}))
    (root / "app" / "page.ts").write_text("export default function Page() { return 1; }\n")
    (root / "lib").mkdir()
    (root / "lib" / "a.ts").write_text("export const x = 1;\n")
    return root


def make_finding(rule="RULE-1", asset="app/page.ts", scanner="semgrep"):
    from vulnora_cli.normalize import Evidence
    return Finding.new(
        title=f"{rule}", description="test", category="test",
        severity=Severity.high, confidence=Confidence.single_source,
        source_scanner=scanner, rule_id=rule, asset=asset,
        evidence=[Evidence(file=asset, line=10, excerpt="x",
                           scanner_rule_id=rule)],
        provenance=Provenance.deterministic)


# --- snapshot / diff ---------------------------------------------------------
def test_snapshot_diff_added_modified_deleted(tmp_path):
    root = make_project(tmp_path)
    before = state_mod.snapshot(root)
    (root / "app" / "new.ts").write_text("export const n = 1;\n")
    (root / "lib" / "a.ts").write_text("export const x = 2;\n")
    (root / "app" / "page.ts").unlink()
    after = state_mod.snapshot(root)
    d = state_mod.diff(before, after)
    assert d["added"] == ["app/new.ts"]
    assert d["modified"] == ["lib/a.ts"]
    assert d["deleted"] == ["app/page.ts"]
    assert d["renamed"] == []


def test_snapshot_diff_rename(tmp_path):
    root = make_project(tmp_path)
    before = state_mod.snapshot(root)
    content = (root / "lib" / "a.ts").read_text()
    (root / "lib" / "a.ts").unlink()
    (root / "lib" / "b.ts").write_text(content)
    d = state_mod.diff(before, state_mod.snapshot(root))
    assert d["renamed"] == [["lib/a.ts", "lib/b.ts"]]
    assert d["added"] == [] and d["deleted"] == []


def test_snapshot_diff_ambiguous_duplicate_content_no_rename(tmp_path):
    root = make_project(tmp_path)
    before = state_mod.snapshot(root)
    content = (root / "lib" / "a.ts").read_text()
    (root / "lib" / "a.ts").unlink()
    (root / "lib" / "b.ts").write_text(content)
    (root / "lib" / "c.ts").write_text(content)
    d = state_mod.diff(before, state_mod.snapshot(root))
    assert d["renamed"] == []  # ambiguous: no guessing
    assert d["added"] == ["lib/b.ts", "lib/c.ts"]
    assert d["deleted"] == ["lib/a.ts"]


def test_snapshot_diff_rename_with_changes_is_added_plus_deleted(tmp_path):
    root = make_project(tmp_path)
    before = state_mod.snapshot(root)
    (root / "lib" / "a.ts").unlink()
    (root / "lib" / "b.ts").write_text("export const x = 99;\n")
    d = state_mod.diff(before, state_mod.snapshot(root))
    assert d["renamed"] == []
    assert d["added"] == ["lib/b.ts"]
    assert d["deleted"] == ["lib/a.ts"]


def test_snapshot_no_mtime_behavior(tmp_path):
    """Touching mtime only (no content change) detects no change."""
    root = make_project(tmp_path)
    before = state_mod.snapshot(root)
    now = time.time() + 100000
    for p in root.rglob("*"):
        if p.is_file():
            os.utime(p, (now, now))
    d = state_mod.diff(before, state_mod.snapshot(root))
    assert d == {"added": [], "modified": [], "deleted": [], "renamed": []}


def test_snapshot_hashing_failure_raises(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    monkeypatch.setattr(state_mod, "hash_file",
                        lambda p: (_ for _ in ()).throw(OSError("unreadable")))
    with pytest.raises(OSError):
        state_mod.snapshot(root)


def test_snapshot_skips_vulnora_dir(tmp_path):
    root = make_project(tmp_path)
    (root / ".vulnora").mkdir()
    (root / ".vulnora" / "history.json").write_text("{}")
    snap = state_mod.snapshot(root)
    assert not any(k.startswith(".vulnora") for k in snap)


# --- state.json round-trip ---------------------------------------------------
def test_state_round_trip_and_corrupt(tmp_path):
    root = make_project(tmp_path)
    disc = discover(root)
    cache = Cache(root)
    keys = build_cache_keys(root, RULES, disc, cache)
    pid = history_mod.project_id_for(root)
    state = state_mod.build_state(root, pid, "aabbccddeeff", keys, disc)
    assert state["format_version"] == 1
    assert state["project_id"] == pid
    assert state["assessment_type"] == "repository"
    assert state["rules_hash"] != ""
    assert state["lockfiles_hash"] != ""
    assert set(state["versions"]) >= {"gitleaks", "semgrep", "trivy", "osv-scanner"}
    assert state["discovery_fingerprint"] != ""
    assert state["files"] == state_mod.snapshot(root)
    with history_mod.acquire_history_lock(root):
        state_mod.save_state(root, state)
    loaded, status = state_mod.load_state(root)
    assert status == "ok"
    assert loaded["files"] == state["files"]
    assert loaded["checksum"] == state["checksum"]
    # Corrupt the file -> "corrupt" (never raises).
    (root / ".vulnora" / "state.json").write_text("{not json")
    _, status = state_mod.load_state(root)
    assert status == "corrupt"
    # Missing file -> "missing".
    (root / ".vulnora" / "state.json").unlink()
    _, status = state_mod.load_state(root)
    assert status == "missing"


# --- Semgrep audit gate (D6 / §14f) -----------------------------------------
def test_semgrep_audit_gate_passes_for_audited_pack():
    assert main_mod._semgrep_audit_ok(RULES) is True


def test_semgrep_audit_gate_fails_for_tampered_pack(tmp_path):
    tampered = tmp_path / "rules"
    shutil.copytree(RULES, tampered)
    (tampered / "vulnora-nextjs.yaml").write_text(
        (tampered / "vulnora-nextjs.yaml").read_text()
        + "\n# tampered\n")
    assert main_mod._semgrep_audit_ok(tampered) is False


def test_semgrep_audit_gate_fails_without_audit_file(tmp_path):
    rules = tmp_path / "rules"
    shutil.copytree(RULES, rules)
    (rules / "FILE-LOCALITY-AUDIT.md").unlink()
    assert main_mod._semgrep_audit_ok(rules) is False


# --- Scoped Semgrep ----------------------------------------------------------
def test_scoped_vs_full_equivalence_on_fixture():
    """§14f(3): scoped findings are identical to the full-run findings
    for the same target files (same ids, same rule/asset/line)."""
    full = run_semgrep(VULN, RULES)
    assert full.status == STATUS_OK
    targets = ["lib/supabase-client.ts", "app/page.tsx"]
    scoped = run_semgrep(VULN, RULES, targets=targets)
    assert scoped.status == STATUS_OK
    assert scoped.scoped is True
    assert full.scoped is False
    expected = [f for f in full.findings if f.asset in targets]
    assert {f.id for f in scoped.findings} == {f.id for f in expected}
    assert sorted((f.rule_id, f.asset) for f in scoped.findings) == \
        sorted((f.rule_id, f.asset) for f in expected)


def test_scoped_results_not_cached(tmp_path):
    """D6: a scoped run stores nothing; a later cache lookup is a miss."""
    root = make_project(tmp_path)
    (root / "app" / "evil.ts").write_text("eval(userInput);\n")
    cache = Cache(root)
    disc = discover(root)
    keys = build_cache_keys(root, RULES, disc, cache)
    results = run_all_scanners(root, RULES, wanted={"semgrep"},
                               cache=cache, cache_keys=keys,
                               semgrep_targets=["app/evil.ts"])
    sem = results["semgrep"]
    assert sem.status == STATUS_OK
    assert sem.scoped is True
    assert any(f.rule_id.endswith("vulnora-nextjs-eval") for f in sem.findings)
    lookup = cache.lookup(keys["semgrep"])
    assert lookup.status == "miss"


def test_scoped_run_only_scopes_semgrep(tmp_path, monkeypatch):
    """Gitleaks/Trivy/OSV are never scoped; checks always run whole."""
    import vulnora_cli.scanners as scanners
    seen: dict[str, dict] = {}

    def fake(name):
        def run(*a, **k):
            seen[name] = {"args": a, "kwargs": k}
            return ScannerResult(status=STATUS_OK, findings=[])
        return run

    monkeypatch.setattr(scanners, "run_gitleaks", fake("gitleaks"))
    monkeypatch.setattr(scanners, "run_trivy", fake("trivy"))
    monkeypatch.setattr(scanners, "run_osv", fake("osv-scanner"))
    monkeypatch.setattr(scanners, "run_semgrep", fake("semgrep"))
    checks_ran = []
    results = run_all_scanners(
        tmp_path, RULES, wanted={"gitleaks", "semgrep", "trivy", "osv-scanner"},
        cache=None, cache_keys={},
        extra_tasks={"vulnora-check": lambda: checks_ran.append(True) or ScannerResult(status=STATUS_OK)},
        semgrep_targets=["app/page.ts"])
    assert set(results) == {"gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check"}
    assert seen["semgrep"]["kwargs"].get("targets") == ["app/page.ts"]
    assert results["semgrep"].scoped is False  # fake does not set it; real runner does
    assert checks_ran == [True]  # checks always run whole


# --- OSV TTL ------------------------------------------------------------------
def test_osv_ttl_expiry_invalidates(tmp_path):
    root = make_project(tmp_path)
    cache = Cache(root, osv_ttl_hours=24)
    disc = discover(root)
    keys = build_cache_keys(root, RULES, disc, cache)
    key = keys["osv-scanner"]
    result = ScannerResult(status=STATUS_OK, findings=[make_finding(
        rule="CVE-2020-1", asset="package-lock.json", scanner="osv-scanner")])
    assert cache.store(key, result) is True
    assert cache.lookup(key).status == "hit"
    # Backdate the entry past the TTL -> invalidated, never served stale.
    entry_path = cache.dir / f"osv-scanner-{key.key[:24]}.json"
    entry = json.loads(entry_path.read_text())
    entry["_cache_created_epoch"] = time.time() - 25 * 3600
    entry_path.write_text(json.dumps(entry))
    lookup = cache.lookup(key)
    assert lookup.status == "invalidated"
    assert "expired" in lookup.reason


# --- cmd_scan wiring: scoped gate both ways -----------------------------------
def _fake_run_all_scanners(captured):
    def fake(root, rules_dir, wanted=None, max_workers=None, extra_tasks=None,
             tmpdir=None, total_timeout=None, cache=None, cache_keys=None,
             semgrep_targets=None, identity_key=None, progress_cb=None):
        captured["semgrep_targets"] = semgrep_targets
        captured["wanted"] = wanted
        # Mimic the real contract: a semgrep result exists when semgrep
        # was wanted, and it is scoped exactly when targets were passed.
        if wanted is None or "semgrep" in wanted:
            return {"semgrep": ScannerResult(
                status=STATUS_OK, scoped=semgrep_targets is not None)}
        return {}
    return fake


def _latest_assessment(root: Path) -> dict:
    files = sorted((root / ".vulnora" / "assessments").glob("*.json"),
                   key=lambda p: p.stat().st_mtime)
    return json.loads(files[-1].read_text())


def test_cmd_scan_scoped_wiring(tmp_path, monkeypatch):
    """Scan 1 (no state) -> full; modify a file -> scan 2 scoped on the
    changed file with scan_mode incremental; tampered pack -> full."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    root = make_project(tmp_path)
    captured: dict = {}
    monkeypatch.setattr(main_mod, "run_all_scanners",
                        _fake_run_all_scanners(captured))
    assert main_mod.main(["scan", str(root)]) == 0
    assert captured["semgrep_targets"] is None
    data1 = _latest_assessment(root)
    assert data1["scan_mode"] == "full"
    assert data1["change_summary"]["fallback_reason"] == "no-prior-state"
    assert (root / ".vulnora" / "state.json").is_file()
    assert (root / ".vulnora" / "history.json").is_file()
    # Modify one file -> scoped Semgrep on exactly that file.
    (root / "lib" / "a.ts").write_text("export const x = 2;\n")
    assert main_mod.main(["scan", str(root)]) == 0
    assert captured["semgrep_targets"] == ["lib/a.ts"]
    data2 = _latest_assessment(root)
    assert data2["scan_mode"] == "incremental"
    assert data2["change_summary"]["added"] == []
    assert data2["change_summary"]["modified"] == ["lib/a.ts"]
    assert data2["change_summary"]["fallback_full_scan"] is False
    assert data2["previous_assessment_id"] == data1["id"]
    # Tampered pack hash -> full scan with the audit fallback reason.
    monkeypatch.setattr(main_mod, "_semgrep_audit_ok", lambda rules_dir: False)
    (root / "lib" / "a.ts").write_text("export const x = 3;\n")
    assert main_mod.main(["scan", str(root)]) == 0
    assert captured["semgrep_targets"] is None
    data3 = _latest_assessment(root)
    assert data3["scan_mode"] == "full"
    assert data3["change_summary"]["fallback_reason"] == "semgrep-scope-audit"


def test_cmd_scan_corrupt_state_falls_back_to_full(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    root = make_project(tmp_path)
    monkeypatch.setattr(main_mod, "run_all_scanners",
                        _fake_run_all_scanners({}))
    assert main_mod.main(["scan", str(root)]) == 0
    (root / ".vulnora" / "state.json").write_text("{corrupt")
    assert main_mod.main(["scan", str(root)]) == 0
    data = _latest_assessment(root)
    assert data["scan_mode"] == "full"
    assert data["change_summary"]["fallback_reason"] == "corrupt-state"
    assert data["change_summary"]["added"] == []


# --- Real fixture: warm scan + delete-a-secret resolution ---------------------
def test_warm_scan_all_existing_first_seen_preserved(tmp_path, monkeypatch):
    """Second scan on the vulnerable fixture: observed findings all
    existing (0 new), first_seen preserved; the stale backfilled pile
    reconciles under full coverage. (Stage 5: 54 -> 51; the history
    after scan 1 holds 110 backfilled records + 2 canonical records
    = 112. Of the 61 non-current records, 7 are superseded
    member/predecessor records — the 5 old service-role/anon member
    ids plus the pre-Stage-5 003-env predecessor plus
    23ce14fe784a3ecb (a stale absolute-path rule id that can never
    be re-observed) — which never resolve as standalone findings.
    Three of the seven (23ce14fe784a3ecb, efdd380f18febe19,
    f8fa9be3ac3b5754) are already resolved by scan 1's
    member-coverage finalize, so scan 2 newly resolves 54, not 55.
    The expected set is derived from h1's actual states, not a
    fixed number, because the backfill input (the fixture's stored
    assessments) evolves as scans accumulate. Proven not a Phase 9
    regression: the same assertion fails identically on unmodified
    Phase 8 main (2014b4d) against the current fixture state.)"""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        _assert_real_scan_exit(main_mod.main(["scan", str(copy)]), copy)
        with history_mod.acquire_history_lock(copy):
            h1, _ = history_mod.load_history(copy)
        first_seen = {fid: rec["first_seen"] for fid, rec in h1["findings"].items()}
        _assert_real_scan_exit(main_mod.main(["scan", str(copy)]), copy)
        data = _latest_assessment(copy)
        assert data["summary"]["total"] == 51
        ls = data["lifecycle_summary"]
        assert ls["new"] == 0 and ls["existing"] == 51
        live_ids = {f["id"] for f in data["findings"]}
        # Coverage-aware expectation (Phase 10): a stale record is
        # resolved only when every scanner in its sources ran ok. On
        # this VM OSV is unavailable, so the 41 stale records whose
        # sources include osv-scanner are coverage gaps, not
        # resolutions — a partial scan must never resolve findings it
        # could not observe (D6). On a host with OSV available the
        # incomplete set is empty and this reduces to the original
        # expectation: all 54 stale records resolved, 0 gaps.
        incomplete = set(data.get("incomplete_scanners") or [])
        stale = {
            fid for fid, rec in h1["findings"].items()
            if fid not in live_ids
            and rec.get("lifecycle") != "resolved"
            and not rec.get("superseded_by")
        }
        expected_resolved = {
            fid for fid in stale
            if not (set(h1["findings"][fid].get("sources") or [])
                    & incomplete)
        }
        expected_gaps = stale - expected_resolved
        assert ls["resolved"] == len(expected_resolved)
        assert ls["coverage_gap"] == len(expected_gaps)
        assert ls["reappeared"] == 0
        resolved_ids = {f["id"] for f in data.get("resolved", [])}
        assert resolved_ids == expected_resolved
        assert not (resolved_ids & {
            "8dd2447e12d41b24", "6eb312f93cfd2e19", "b479de10d5e4965c",
            "efdd380f18febe19", "cb26ebbe185aae17", "f8fa9be3ac3b5754",
            "23ce14fe784a3ecb"})
        with history_mod.acquire_history_lock(copy):
            h2, _ = history_mod.load_history(copy)
        for fid, seen in first_seen.items():
            if fid in {f["id"] for f in data["findings"]}:
                assert h2["findings"][fid]["first_seen"] == seen


# --- Constructed prior state (PR #10 round 4) -------------------------------
# test_delete_secret_file_resolves_its_findings used to rely on the
# git-ignored residue the source fixture accumulates on a dev VM: the
# inherited snapshots contained the Semgrep service-role member
# b479de10d5e4965c as a STANDALONE finding, so backfill already had its
# history record and the member read `existing` when it survived the
# .env.local deletion as a standalone finding. A scan only ever
# observes that member as a canonical MEMBER, which creates no
# standalone history record — so on a fresh checkout (no residue) the
# member reads `new` on the second scan instead. The seeder below
# constructs that one standalone record from the committed golden
# assessment, in the copy's own assessments/; nothing else is needed.
# (The 003 client member 05059aa80e1ae932 stays `new` on purpose: its
# scan-1 id is the old line-None id, which is not in history under the
# new id — see the test docstring.)

_GOLDEN_ASSESSMENT = REPO / "tests" / "fixtures" / "stored-vulnerable-assessment.json"

# Finding key set of the Nov 29 legacy snapshots: pre-Stage-5 entries
# carry no canonical_id, merged_from, lifecycle or disposition fields.
_LEGACY_FINDING_KEYS = frozenset({
    "asset", "category", "confidence", "cve", "cvss_score",
    "cvss_source", "cwe", "description", "evidence", "first_seen",
    "fixed_version", "id", "impact", "installed_version", "last_seen",
    "nvd_score", "owasp", "package", "provenance", "remediation",
    "rule_id", "severity", "source_scanner", "status", "title",
})


def _seed_semgrep_member_standalone(copy: Path) -> None:
    """Clear any inherited assessments from the copy, then write one
    legacy snapshot holding the Semgrep service-role member
    b479de10d5e4965c as a standalone finding (taken from the golden
    file's merged_from, re-shaped to the legacy format), so backfill
    creates its standalone history record before the first scan."""
    golden = json.loads(_GOLDEN_ASSESSMENT.read_text())
    member = next(
        m for f in golden["findings"] for m in f.get("merged_from") or []
        if m["id"] == "b479de10d5e4965c")
    adir = copy / ".vulnora" / "assessments"
    shutil.rmtree(adir, ignore_errors=True)
    adir.mkdir(parents=True)
    created = "2026-11-29T18:23:25.586031+00:00"
    entry = {k: v for k, v in member.items() if k in _LEGACY_FINDING_KEYS}
    entry["first_seen"] = created
    entry["last_seen"] = created
    legacy = {
        "id": "ddef8612d703", "project": str(copy),
        "project_name": copy.name, "target": str(copy),
        "created_at": created, "discovery": {"root": str(copy)},
        "scanner_status": {s: "ok" for s in
                           ("gitleaks", "semgrep", "trivy", "osv-scanner",
                            "vulnora-check")},
        "findings": [entry],
        "summary": {"total": 1,
                    "by_severity": {entry["severity"]: 1},
                    "by_scanner": {entry["source_scanner"]: 1}},
    }
    (adir / "ddef8612d703.json").write_text(json.dumps(legacy))


def test_delete_secret_file_resolves_its_findings(tmp_path, monkeypatch):
    """Deleting .env.local from a COPY of the fixture resolves the
    anon canonical secret finding (both its members lived in
    .env.local) — and, Stage 6 (PD-13), NOT the service-role
    canonical: its two lib/supabase-client.ts members survive as
    standalone UNRESOLVED findings (no .env file left to resolve the
    credential against) — the Semgrep member as `existing` (id
    b479de10d5e4965c, already in history) and the 003 client member
    as `new` (its new Stage 5 id 05059aa80e1ae932, line 5 — the old
    line-None id is not in history under the new id). The canonical
    finding resolves only when every member is observed or
    resolved-with-coverage, and its lib members are still observed,
    so its record survives with member_coverage recording the env
    members "resolved" and the lib members "observed". So the total
    stays 51: -2 canonicals +2 survivors — not 54 - len(env_ids).

    Fresh-checkout note: the Semgrep member's standalone history
    record is constructed by the test itself
    (_seed_semgrep_member_standalone) — a scan only observes that
    member inside the canonical, which creates no standalone record,
    so without the seed it would read `new` instead of `existing`."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        _seed_semgrep_member_standalone(copy)
        _assert_real_scan_exit(main_mod.main(["scan", str(copy)]), copy)
        data1 = _latest_assessment(copy)
        env_ids = {f["id"] for f in data1["findings"] if f["asset"] == ".env.local"}
        assert len(env_ids) == 2  # the two canonical secret findings
        service_canon = "814ff0f2385d19cd"
        anon_canon = "4cb89a29aea32ec6"
        assert env_ids == {service_canon, anon_canon}
        (copy / ".env.local").unlink()
        _assert_real_scan_exit(main_mod.main(["scan", str(copy)]), copy)
        data2 = _latest_assessment(copy)
        assert data2["summary"]["total"] == 51  # -2 canonicals, +2 survivors
        resolved_ids = {f["id"] for f in data2.get("resolved", [])}
        assert anon_canon in resolved_ids
        # PD-13: the service-role canonical does NOT resolve while its
        # lib members are still observed as standalone findings.
        assert service_canon not in resolved_ids
        with history_mod.acquire_history_lock(copy):
            history, _ = history_mod.load_history(copy)
        service_rec = history["findings"][service_canon]
        assert service_rec["lifecycle"] != "resolved"
        assert service_rec["coverage_gap"] is False
        assert service_rec["member_coverage"]["05059aa80e1ae932"] == "observed"
        assert service_rec["member_coverage"]["b479de10d5e4965c"] == "observed"
        assert service_rec["member_coverage"]["8dd2447e12d41b24"] == "resolved"
        assert data2["lifecycle_summary"]["new"] == 1
        survivors = {f["id"]: f for f in data2["findings"]
                     if f["asset"] == "lib/supabase-client.ts"
                     and f.get("credential_token") is None}
        assert set(survivors) == {"05059aa80e1ae932", "b479de10d5e4965c"}
        assert survivors["05059aa80e1ae932"]["rule_id"] == "VULNORA-NEXTJS-003"
        assert "service-role" in survivors["b479de10d5e4965c"]["rule_id"]
