"""Phase 10 §6 — CACHE / INCREMENTAL REGRESSIONS.

Two layers, kept distinct and labelled in every test:
- REAL CLI scans of fixture copies (cold / warm / --no-cache,
  invalidation, incremental lifecycle, fallback, disposition).
- REAL Cache-class behaviour (store / lookup / validate) with a
  synthetic input where the real input cannot be changed in a test:
  a scanner version bump, a Trivy DB update, a rules change. Those
  cases monkeypatch ONLY the input (the version string, the DB
  metadata dict, the rules directory — a temp COPY of rules/, never
  the repo's rules/), while key computation, storage, validation and
  lookup are the product's own code. The repo's rules/ and fixtures
  are never modified.

Environment notes (this VM, 2026-12-02): OSV offline DBs cannot be
provisioned (DB host returns 403), so every real scan is partial
(exit 3) with OSV the sole incomplete scanner; the OSV cache entry
in the fixture is past its 24 h TTL, so OSV is ``invalidated`` on
every run. Canonical partial-run baseline: 51 findings (5/21/21/4),
risk bands 8/17/22/4. /tmp is a 512 MB tmpfs vs the 500 MB pre-flight
floor: every test sets VULNORA_MIN_TMP_MB=10.

Scoped-Semgrep note (D6): when files are added/modified, Semgrep
runs SCOPED over exactly those files. A finding whose only source is
Semgrep and whose asset is outside the scope is NOT re-observed that
run: history keeps it ``existing`` with ``coverage_gap: true`` — it
is never silently resolved — and the next full scan re-observes it
as ``existing``. Tests below assert that behaviour rather than
assuming a scoped run re-finds everything.
"""
from __future__ import annotations

import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import __main__ as main_mod
from vulnora_cli import cache as cache_mod
from vulnora_cli import history as history_mod
from vulnora_cli.cache import (
    CACHE_FORMAT_VERSION,
    Cache,
    build_cache_keys,
    get_trivy_db_metadata,
    resolve_osv_cache_ttl_hours,
)
from vulnora_cli.discovery import discover
from vulnora_cli.scanners import (
    STATUS_FAILED,
    STATUS_OK,
    ScannerResult,
)

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

# The one Semgrep-only finding: its asset (app/page.tsx) is outside
# any single-file change scope, so it is the canary for scoped-run
# coverage-gap behaviour.
SEMGREP_ONLY_ID = "ce3cbb0fb27fc838"
ANON_CANON = "4cb89a29aea32ec6"
# The fixture's own fake anon-key line (documented test vector:
# iss+role only, signature of repeated "a"s). Copied into a NEW file
# it is flagged by Gitleaks as a fresh jwt finding.
NEW_SECRET_ID = "f22313afb3603791"


@contextmanager
def fixture_copy(tmp_path: Path):
    """Copy of the vulnerable fixture, removed on exit. Excludes
    path-bound identity state (.vulnora/history.json, state.json,
    history.lock) while keeping assessments/ (backfill source) and
    cache/ (path-independent keys) — the prior phases' helper."""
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
    when OSV is the only incomplete scanner (see module docstring)."""
    if rc == 0:
        return
    assert rc == 3, rc
    adir = copy / ".vulnora" / "assessments"
    data = json.loads(sorted(adir.glob("*.json"),
                             key=lambda p: p.stat().st_mtime)[-1].read_text())
    assert data["incomplete_scanners"] == ["osv-scanner"], \
        data.get("incomplete_scanners")


def _latest_assessment(copy: Path) -> dict:
    assessments = sorted((copy / ".vulnora" / "assessments").glob("*.json"),
                         key=lambda p: p.stat().st_mtime)
    return json.loads(assessments[-1].read_text())


def _strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items()
                if k not in {"id", "created_at", "previous_assessment_id",
                             "first_seen", "last_seen", "lifecycle",
                             "remediation_state_updated_at",
                             "assessed_at", "verified_at", "computed_at"}}
    if isinstance(obj, list):
        return [_strip_volatile(v) for v in obj]
    return obj


def _substantive_findings(data: dict) -> dict[str, str]:
    return {f["id"]: json.dumps(_strip_volatile(f), sort_keys=True)
            for f in data["findings"]}


def _history(copy: Path) -> dict:
    with history_mod.acquire_history_lock(copy):
        history, status = history_mod.load_history(copy)
    assert status == "ok", status
    return history


# --- §6.1: cold vs warm vs --no-cache ---------------------------------------

def test_cold_warm_no_cache_equivalence(tmp_path, monkeypatch):
    """Cold (--no-cache), warm (cache populated) and a second --no-cache
    run of the same fixture copy produce identical substantive findings
    AND identical risk content. Warm == --no-cache is the cache
    correctness bar: the cache must never change what a scan reports."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        # A: true cold — --no-cache disables reads AND writes.
        rc = main_mod.main(["scan", str(copy), "--no-cache"])
        _assert_real_scan_exit(rc, copy)
        cold = _latest_assessment(copy)
        assert cold["cache"]["disabled"] is True
        assert cold["summary"]["total"] == 51
        # B: warm — populates the cache from the real scanners.
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        warm = _latest_assessment(copy)
        assert warm["cache"]["disabled"] is False
        assert sorted(warm["cache"]["hit"]) == [
            "gitleaks", "semgrep", "trivy", "vulnora-check"]
        assert warm["cache"]["invalidated"] == ["osv-scanner"]
        assert warm["summary"]["total"] == 51
        # C: cold again — must agree with both previous runs.
        rc = main_mod.main(["scan", str(copy), "--no-cache"])
        _assert_real_scan_exit(rc, copy)
        cold2 = _latest_assessment(copy)
        assert cold2["cache"]["disabled"] is True
        assert cold2["summary"]["total"] == 51
        assert _substantive_findings(cold) == _substantive_findings(warm) \
            == _substantive_findings(cold2)
        assert cold["summary"]["by_risk_band"] == \
            warm["summary"]["by_risk_band"] == \
            cold2["summary"]["by_risk_band"] == {
                "critical": 8, "high": 17, "medium": 22, "low": 4,
                "minimal": 0, "unassessed": 0}


def test_cache_info_and_clear_cache(tmp_path, monkeypatch, capsys):
    """--cache-info reports real entries after a scan; --clear-cache
    removes them all (and reports the count); a later scan repopulates
    from the real scanners."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        capsys.readouterr()
        assert main_mod.main(["scan", str(copy), "--cache-info"]) == 0
        info = capsys.readouterr().out
        assert "Format version: 3" in info
        assert "Entries:" in info
        assert "gitleaks" in info and "trivy" in info
        capsys.readouterr()
        assert main_mod.main(["scan", str(copy), "--clear-cache"]) == 0
        cleared = capsys.readouterr().out
        assert "Cache cleared:" in cleared
        n = int(cleared.split("Cache cleared:")[1].split("entries")[0].strip())
        assert n >= 4, cleared  # the four ok scanners, at least
        capsys.readouterr()
        assert main_mod.main(["scan", str(copy), "--cache-info"]) == 0
        assert "Entries: 0" in capsys.readouterr().out


# --- §6.2: invalidation ------------------------------------------------------

def test_cache_invalidation_on_tree_change(tmp_path, monkeypatch):
    """Appending a comment to one source file changes the tree hash, so
    the tree-keyed scanners are invalidated on the next run and Semgrep
    runs scoped over the changed file (never cached). The Semgrep-only
    finding outside the scope becomes a coverage gap — history keeps it
    ``existing``, it is NOT resolved — and a following no-change run
    (full Semgrep) re-observes it as ``existing`` with all 51 live."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        base = _latest_assessment(copy)
        assert base["summary"]["total"] == 51
        (copy / "lib" / "supabase-client.ts").write_text(
            (copy / "lib" / "supabase-client.ts").read_text()
            + "\n// phase-10 cache probe comment\n")
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        changed = _latest_assessment(copy)
        assert changed["scan_mode"] == "incremental"
        assert changed["change_summary"]["modified"] == \
            ["lib/supabase-client.ts"]
        # Tree-keyed scanners invalidate; vulnora-check invalidates
        # too (its key hashes the discovery files, which include the
        # changed Supabase client). Semgrep runs scoped, never cached.
        assert sorted(changed["cache"]["invalidated"]) == [
            "gitleaks", "osv-scanner", "trivy", "vulnora-check"]
        assert changed["cache"]["miss"] == ["semgrep"]  # scoped, uncached
        # The out-of-scope Semgrep-only finding drops out of the live
        # set but is a coverage gap, never a resolution.
        assert SEMGREP_ONLY_ID not in {f["id"] for f in changed["findings"]}
        assert changed["summary"]["total"] == 50
        assert SEMGREP_ONLY_ID not in {f["id"] for f in changed.get("resolved", [])}
        rec = _history(copy)["findings"][SEMGREP_ONLY_ID]
        assert rec["lifecycle"] == "existing"
        assert rec["coverage_gap"] is True
        # No-change run: full Semgrep re-observes it; everything is
        # back to the 51-finding baseline, byte-identical in substance.
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        restored = _latest_assessment(copy)
        assert restored["summary"]["total"] == 51
        assert SEMGREP_ONLY_ID in {f["id"] for f in restored["findings"]}
        assert _substantive_findings(restored) == _substantive_findings(base)


def test_cache_invalidation_on_gitleaks_config_change(tmp_path, monkeypatch):
    """REAL key computation + REAL store/lookup: adding a project
    .gitleaks.toml changes the gitleaks key's ``config`` component, so
    the stored entry is invalidated with the reason naming the config
    change. (The tree hash changes too — any new file does that — so
    the assertion is on the reason naming the config component, and on
    the other scanners' keys changing ONLY via the tree.)"""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        cache = Cache(copy)
        keys1 = build_cache_keys(copy, RULES, discover(copy), cache)
        assert cache.store(keys1["gitleaks"],
                           ScannerResult(findings=[], status=STATUS_OK))
        assert cache.lookup(keys1["gitleaks"]).status == "hit"
        (copy / ".gitleaks.toml").write_text(
            "# phase-10 probe config\n[allowlist]\n")
        keys2 = build_cache_keys(copy, RULES, discover(copy), cache)
        assert keys2["gitleaks"].components["config"] != \
            keys1["gitleaks"].components["config"]
        assert keys2["gitleaks"].components["config"] != "default"
        lookup = cache.lookup(keys2["gitleaks"])
        assert lookup.status == "invalidated", lookup
        assert "scanner configuration changed" in lookup.reason, lookup.reason
        # The other scanners' keys moved only because the tree did.
        for name in ("semgrep", "trivy", "osv-scanner", "vulnora-check"):
            if keys1[name] is None or keys2[name] is None:
                continue
            changed = {c for c in keys2[name].components
                       if keys2[name].components[c] != keys1[name].components.get(c)}
            assert changed <= {"tree", "lockfiles", "files", "discovery"}, \
                (name, changed)


def test_cache_invalidation_on_rules_change(tmp_path, monkeypatch):
    """REAL key computation + REAL store/lookup against a TEMP COPY of
    rules/ (the repo's rules/ is never touched): editing one rule file
    changes the semgrep key's ``rules`` component, so the stored entry
    is invalidated with the reason naming the rules change."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    rules_copy = tmp_path / "rules-copy"
    shutil.copytree(RULES, rules_copy)
    with fixture_copy(tmp_path) as copy:
        cache = Cache(copy)
        keys1 = build_cache_keys(copy, rules_copy, discover(copy), cache)
        assert cache.store(keys1["semgrep"],
                           ScannerResult(findings=[], status=STATUS_OK))
        assert cache.lookup(keys1["semgrep"]).status == "hit"
        rule_file = next(rules_copy.rglob("*.yaml"))
        rule_file.write_text(rule_file.read_text()
                             + "\n# phase-10 probe comment\n")
        keys2 = build_cache_keys(copy, rules_copy, discover(copy), cache)
        assert keys2["semgrep"].key != keys1["semgrep"].key
        assert keys2["semgrep"].components["rules"] != \
            keys1["semgrep"].components["rules"]
        lookup = cache.lookup(keys2["semgrep"])
        assert lookup.status == "invalidated", lookup
        assert "scanner rules changed" in lookup.reason, lookup.reason


def test_cache_invalidation_on_scanner_version_change(tmp_path, monkeypatch):
    """SIMULATED version bump (the version string only): every key's
    ``version`` component changes, so stored entries are invalidated
    with the reason naming the version change. Key computation, storage
    and lookup are the product's own code; only the version input is
    faked, because no test may replace a pinned scanner binary."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        cache = Cache(copy)
        keys1 = build_cache_keys(copy, RULES, discover(copy), cache)
        assert cache.store(keys1["trivy"],
                           ScannerResult(findings=[], status=STATUS_OK))
        assert cache.lookup(keys1["trivy"]).status == "hit"
        real_get = cache._versions.get
        monkeypatch.setattr(cache._versions, "get",
                            lambda name: "99.99.99-test")
        keys2 = build_cache_keys(copy, RULES, discover(copy), cache)
        assert keys2["trivy"].key != keys1["trivy"].key
        assert keys2["trivy"].components["version"] == "99.99.99-test"
        lookup = cache.lookup(keys2["trivy"])
        assert lookup.status == "invalidated", lookup
        assert "scanner version changed" in lookup.reason, lookup.reason
        monkeypatch.setattr(cache._versions, "get", real_get)
        assert cache.lookup(
            build_cache_keys(copy, RULES, discover(copy), cache)["trivy"]
        ).status == "hit"  # the real version still hits


def test_cache_invalidation_on_trivy_db_change(tmp_path, monkeypatch):
    """SIMULATED DB update (the metadata dict only): the trivy key's
    ``db`` component is the DB version + UpdatedAt, so a DB update
    invalidates the stored entry with the reason naming the database.
    First asserts the REAL metadata is what the real key carries."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        cache = Cache(copy)
        keys1 = build_cache_keys(copy, RULES, discover(copy), cache)
        assert keys1["trivy"] is not None  # None would mean "refuse to cache"
        real_db = get_trivy_db_metadata()
        assert real_db is not None
        assert keys1["trivy"].components["db"] == \
            f"{real_db['version']}@{real_db['updated_at']}"
        assert cache.store(keys1["trivy"],
                           ScannerResult(findings=[], status=STATUS_OK))
        assert cache.lookup(keys1["trivy"]).status == "hit"
        monkeypatch.setattr(cache_mod, "get_trivy_db_metadata",
                            lambda: {"version": "v999",
                                     "updated_at": "2099-01-01T00:00:00Z"})
        keys2 = build_cache_keys(copy, RULES, discover(copy), cache)
        assert keys2["trivy"].components["db"] == "v999@2099-01-01T00:00:00Z"
        lookup = cache.lookup(keys2["trivy"])
        assert lookup.status == "invalidated", lookup
        assert "vulnerability database updated" in lookup.reason, \
            lookup.reason


def test_cache_never_stores_unsuccessful_results(tmp_path, monkeypatch):
    """store() itself refuses non-ok results, and a failed scanner run
    leaves no entry a later scan could mistake for a clean result.
    (The end-to-end half — a failed Semgrep run followed by a good
    51-finding scan — is test_determinism_real's
    test_failure_semgrep_invalid_rules_is_invalid_output_not_clean.)"""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        cache = Cache(copy)
        keys = build_cache_keys(copy, RULES, discover(copy), cache)
        failed = ScannerResult(findings=[], status=STATUS_FAILED,
                               detail="boom")
        assert cache.store(keys["trivy"], failed) is False
        # No result is returned for the failed run's key: a miss when
        # nothing was ever stored for this scanner, or invalidated
        # when the fixture copy's cache holds an entry under a
        # different (older-tree) key. Either way nothing was stored.
        failed_lookup = cache.lookup(keys["trivy"])
        assert failed_lookup.status in ("miss", "invalidated"), failed_lookup
        assert failed_lookup.result is None
        assert cache.store(keys["gitleaks"],
                           ScannerResult(findings=[], status=STATUS_OK))
        assert cache.lookup(keys["gitleaks"]).status == "hit"


def test_cache_format_version_mismatch_invalidates(tmp_path, monkeypatch):
    """An entry written with a stale format version is invalidated at
    lookup, never trusted: the format version is validated before the
    findings are re-validated, so a v2 entry cannot be read as v3."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        cache = Cache(copy)
        keys = build_cache_keys(copy, RULES, discover(copy), cache)
        key = keys["gitleaks"]
        assert cache.store(key, ScannerResult(findings=[], status=STATUS_OK))
        assert cache.lookup(key).status == "hit"
        entry_path = cache._entry_path(key)
        entry = json.loads(entry_path.read_text())
        assert entry["format_version"] == CACHE_FORMAT_VERSION == 3
        entry["format_version"] = 2
        entry_path.write_text(json.dumps(entry))
        lookup = cache.lookup(key)
        assert lookup.status == "invalidated", lookup
        assert "format version 2 != 3" in lookup.reason, lookup.reason


# --- §6.3: OSV TTL ------------------------------------------------------------

def test_osv_cache_ttl(tmp_path, monkeypatch):
    """OSV entries are TTL-bound (default 24 h, configurable via
    VULNORA_OSV_CACHE_TTL_HOURS); a stale entry is invalidated at
    lookup, never reused. Live half: on THIS VM the fixture's OSV
    entry is past its TTL *and* the offline DBs cannot be provisioned
    (the DB host returns 403), so every real scan reports OSV
    ``invalidated`` and the scanner ``unavailable`` — the scan is
    partial with OSV the sole incomplete scanner, and the finding
    totals are unaffected. A host with provisioned DBs would refresh
    the entry and scan complete; that path cannot be verified here."""
    assert resolve_osv_cache_ttl_hours() == 24.0
    monkeypatch.setenv("VULNORA_OSV_CACHE_TTL_HOURS", "48")
    assert resolve_osv_cache_ttl_hours() == 48.0
    monkeypatch.delenv("VULNORA_OSV_CACHE_TTL_HOURS")

    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        # TTL 0: even a just-stored OSV entry is immediately stale.
        cache0 = Cache(copy, osv_ttl_hours=0)
        keys0 = build_cache_keys(copy, RULES, discover(copy), cache0)
        assert cache0.store(keys0["osv-scanner"],
                            ScannerResult(findings=[], status=STATUS_OK))
        lookup = cache0.lookup(keys0["osv-scanner"])
        assert lookup.status == "invalidated", lookup
        # Default TTL: the entry is fresh and hits.
        cache = Cache(copy)
        assert cache.osv_ttl_hours == 24.0
        keys = build_cache_keys(copy, RULES, discover(copy), cache)
        assert cache.store(keys["osv-scanner"],
                           ScannerResult(findings=[], status=STATUS_OK))
        assert cache.lookup(keys["osv-scanner"]).status == "hit"
        # Live: the fixture's real OSV entry is expired, so a real
        # scan invalidates it and reports OSV unavailable.
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        data = _latest_assessment(copy)
        assert data["cache"]["invalidated"] == ["osv-scanner"]
        assert data["scanner_status"]["osv-scanner"].startswith("unavailable:")
        assert data["summary"]["total"] == 51


# --- §6.4: incremental lifecycle ----------------------------------------------

def test_incremental_new_resolve_reappear(tmp_path, monkeypatch):
    """Full incremental lifecycle on REAL scans: a new secret file
    appears as a ``new`` finding; deleting it resolves the finding;
    re-adding the identical file makes it ``reappear``. The AKIA
    example key is NOT used here — Gitleaks allowlists the documented
    example key, so the new file carries the fixture's own (fake)
    anon-key JWT line, which Gitleaks flags in any file."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        rc = main_mod.main(["scan", str(copy), "--no-cache"])
        _assert_real_scan_exit(rc, copy)
        assert _latest_assessment(copy)["summary"]["total"] == 51
        anon_line = next(
            line for line in (copy / ".env.local").read_text().splitlines()
            if "ANON" in line)
        secret_file = copy / "extra-secret.txt"
        secret_file.write_text(anon_line + "\n")
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        added = _latest_assessment(copy)
        assert added["scan_mode"] == "incremental"
        assert added["lifecycle_summary"]["new"] == 1
        new = [f for f in added["findings"] if f["lifecycle"] == "new"]
        assert [f["id"] for f in new] == [NEW_SECRET_ID]
        assert new[0]["rule_id"] == "jwt"
        assert new[0]["asset"] == "extra-secret.txt"
        assert new[0]["source_scanner"] == "gitleaks"
        # The scoped Semgrep run leaves its only finding as a coverage
        # gap (see module docstring), so the live total stays 51.
        assert added["summary"]["total"] == 51
        assert SEMGREP_ONLY_ID not in {f["id"] for f in added["findings"]}
        secret_file.unlink()
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        deleted = _latest_assessment(copy)
        assert deleted["scan_mode"] == "full"  # deletion alone: no scope
        assert deleted["summary"]["total"] == 51
        assert NEW_SECRET_ID in {f["id"] for f in deleted.get("resolved", [])}
        assert SEMGREP_ONLY_ID in {f["id"] for f in deleted["findings"]}
        secret_file.write_text(anon_line + "\n")
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        readded = _latest_assessment(copy)
        assert readded["summary"]["total"] == 51
        assert readded["lifecycle_summary"]["reappeared"] == 1
        back = next(f for f in readded["findings"] if f["id"] == NEW_SECRET_ID)
        assert back["lifecycle"] == "reappeared"


def test_full_scan_fallback_on_corrupt_or_missing_state(tmp_path, monkeypatch):
    """A missing state.json falls back to a full scan (no-prior-state);
    a corrupt state.json falls back to a full scan (corrupt-state).
    Either way the scan completes with the 51-finding baseline — the
    fallback never loses findings or invents coverage."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        assert _latest_assessment(copy)["summary"]["total"] == 51
        (copy / ".vulnora" / "state.json").unlink()
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        missing = _latest_assessment(copy)
        assert missing["change_summary"]["fallback_full_scan"] is True
        assert missing["change_summary"]["fallback_reason"] == "no-prior-state"
        assert missing["scan_mode"] == "full"
        assert missing["summary"]["total"] == 51
        (copy / ".vulnora" / "state.json").write_text("{corrupt")
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        corrupt = _latest_assessment(copy)
        assert corrupt["change_summary"]["fallback_full_scan"] is True
        assert corrupt["change_summary"]["fallback_reason"] == "corrupt-state"
        assert corrupt["scan_mode"] == "full"
        assert corrupt["summary"]["total"] == 51


def test_partial_coverage_never_resolves_unobserved(tmp_path, monkeypatch):
    """On this VM every scan is partial (OSV unavailable). The stale
    backfilled pile must reconcile exactly as: resolved = stale
    records whose sources are all ok scanners; coverage_gap = stale
    records touching an incomplete scanner. No record with OSV in its
    sources is ever marked resolved by a scan that could not observe
    it — the D6 partial-coverage guarantee, checked against history
    rather than a fixed count (the pile evolves as scans accumulate)."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        h1 = _history(copy)
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        data = _latest_assessment(copy)
        incomplete = set(data.get("incomplete_scanners") or [])
        assert incomplete == {"osv-scanner"}
        live_ids = {f["id"] for f in data["findings"]}
        stale = {fid for fid, rec in h1["findings"].items()
                 if fid not in live_ids
                 and rec.get("lifecycle") != "resolved"
                 and not rec.get("superseded_by")}
        expected_resolved = {fid for fid in stale
                             if not (set(h1["findings"][fid].get("sources") or [])
                                     & incomplete)}
        expected_gaps = stale - expected_resolved
        assert data["lifecycle_summary"]["resolved"] == len(expected_resolved)
        assert data["lifecycle_summary"]["coverage_gap"] == len(expected_gaps)
        assert expected_gaps  # the OSV-sourced pile is non-empty here
        assert {f["id"] for f in data.get("resolved", [])} == expected_resolved
        for fid in expected_resolved:
            assert "osv-scanner" not in (h1["findings"][fid].get("sources") or [])


def test_disposition_persists_and_reopens_on_reappearance(
        tmp_path, monkeypatch):
    """Human remediation state survives rescans untouched, and the one
    scan-driven change — completed -> reopened when a completed
    finding reappears — fires exactly once, on the reappearance. The
    anon-key canonical is completed, resolved by deleting .env.local,
    then reappears when the file is restored."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        assert _latest_assessment(copy)["summary"]["total"] == 51
        rc = main_mod.main(["history", "remediation-state",
                            "--project", str(copy),
                            "--finding", ANON_CANON,
                            "--state", "completed"])
        assert rc == 0
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        data = _latest_assessment(copy)
        anon = next(f for f in data["findings"] if f["id"] == ANON_CANON)
        assert anon["remediation_state"] == "completed"
        env_bytes = (copy / ".env.local").read_bytes()
        (copy / ".env.local").unlink()
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        gone = _latest_assessment(copy)
        assert ANON_CANON in {f["id"] for f in gone.get("resolved", [])}
        assert _history(copy)["findings"][ANON_CANON]["remediation_state"] \
            == "completed"  # resolving does not clear the human state
        (copy / ".env.local").write_bytes(env_bytes)
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        back = _latest_assessment(copy)
        anon2 = next(f for f in back["findings"] if f["id"] == ANON_CANON)
        assert anon2["lifecycle"] == "reappeared"
        assert anon2["remediation_state"] == "reopened"
        assert _history(copy)["findings"][ANON_CANON]["remediation_state"] \
            == "reopened"
