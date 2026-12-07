"""Phase 10 §5 — PARALLEL DETERMINISM with REAL scanners.

Unlike tests/test_parallel.py, whose determinism/concurrency tests run
against monkeypatched fake scanners (patched_scanners), every scan in
this file runs the REAL scanner binaries (Gitleaks 8.30.1, Semgrep,
Trivy 0.76.2, OSV-Scanner, vulnora-check) against real copies of the
vulnerable fixture — except where a case is explicitly labelled
SIMULATED, and then only the *scanner process* is a stand-in: the
Phase 9 integrity gate (scanners.py run_* -> verify_scanner_tool)
refuses to execute any binary whose hash is not pinned in
tools/checksums.json, so a fake binary cannot be injected through the
CLI at all. In those cases the stand-in goes through the REAL
``scanners._run`` (subprocess, process-group kill, output caps),
the REAL ``_classify_returncode`` and the REAL ``_result_from_error``
mapping, so the orchestration, cache, merge and CLI layers under
test are the product's own.

Environment notes (this VM, 2026-12-02):
- OSV offline DBs cannot be provisioned (the DB host returns 403), so
  every real scan is PARTIAL (CLI exit 3) with osv-scanner the sole
  incomplete scanner. Canonical baseline on a partial run: 51 findings
  (5/21/21/4), risk bands 8/17/22/4 — CVE-2026-75604 drops 50.0 high
  to 45.0 medium via the documented D6 confidence mechanism. The
  full-coverage bands (8/18/21/4) apply only where OSV is available.
- /tmp is a 512 MB tmpfs vs the 500 MB pre-flight floor: fixture
  copies live under pytest's tmp_path and every test sets
  VULNORA_MIN_TMP_MB=10. Never run live scans concurrently with a
  full suite run.

Fields that legitimately vary between identical scans (and are
therefore stripped or asserted separately, never compared raw):
- assessment ``id`` and ``created_at`` (fresh per scan);
- ``previous_assessment_id`` (chains forward);
- per-finding ``first_seen`` / ``last_seen`` (first observation time;
  preserved across re-scans of the SAME copy, but scan 1 of a fresh
  copy observes everything for the first time);
- per-finding ``lifecycle`` (the first scan of a copy backfills the
  copy's stored assessments — constructed by the test since round 4,
  no longer inherited residue — so all 51 read ``existing``; a later
  scan of the same copy also reads ``existing`` — asserted separately);
- ``remediation_state_updated_at``, risk ``assessed_at`` /
  ``computed_at`` and remediation ``verified_at`` (timestamps);
- the assessment ``cache`` section and ``scanner_details`` durations
  (cold vs warm runs, wall-clock timing);
- ``change_summary`` and ``lifecycle_summary`` (the first scan is a
  first-scan fallback; later scans reconcile the stale backfilled pile).

Everything else — finding ids, canonical ids, titles, severity,
confidence, evidence, sources, risk scores/bands, remediation
content, scanner statuses — must be byte-identical across runs.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import __main__ as main_mod
from vulnora_cli import scanners as scanners_mod
from vulnora_cli.cache import Cache, build_cache_keys
from vulnora_cli.discovery import discover
from vulnora_cli.identity import identity_key_id, load_or_create_identity_key
from vulnora_cli.sandbox import reset_probe_cache
from vulnora_cli.scanners import (
    STATUS_FAILED,
    STATUS_INVALID_OUTPUT,
    STATUS_OK,
    ScannerResult,
    _Attempt,
    _classify_returncode,
    _result_from_error,
    _run,
    _validate_report,
    run_all_scanners,
)

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

# Volatile keys, stripped recursively before any cross-scan comparison.
VOLATILE_KEYS = {
    "id", "created_at", "previous_assessment_id",  # assessment level
    "first_seen", "last_seen", "lifecycle",
    "remediation_state_updated_at",
    "assessed_at", "verified_at", "computed_at",  # risk / remediation timestamps
}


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
    """Recursively drop every volatile key (timestamps, ids, lifecycle)."""
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items()
                if k not in VOLATILE_KEYS}
    if isinstance(obj, list):
        return [_strip_volatile(v) for v in obj]
    return obj


def _substantive_findings(data: dict) -> dict[str, str]:
    """{finding id: canonical JSON} of everything that must be
    deterministic: ids, canonical ids, severity, confidence, evidence,
    sources, risk score/band, remediation content. Order-independent."""
    out = {}
    for f in data["findings"]:
        out[f["id"]] = json.dumps(_strip_volatile(f), sort_keys=True)
    return out


def _raw_counts_from_stdout(out: str) -> dict[str, tuple[int, str]]:
    """Parse the CLI per-scanner summary lines:
    `  gitleaks: 2 findings (ok) [cached] [0.0s]`."""
    counts = {}
    for m in re.finditer(
            r"^  ([\w-]+): (\d+) findings \((\w+)", out, re.M):
        counts[m.group(1)] = (int(m.group(2)), m.group(3))
    return counts


# --- §5.1: three consecutive real scans ------------------------------------

# --- Constructed backfill state (PR #10 round 4) ---------------------------
# The determinism test used to rely on the git-ignored residue the
# source fixture accumulates on a dev VM (.vulnora/assessments/ + cache/,
# absent on a fresh checkout): inherited snapshots backfilled the 51
# live findings as `existing` and left a 54-record stale pile (41
# OSV-corroborated coverage gaps + 13 resolvable) for later scans to
# reconcile, and the inherited cache made every run a warm hit. The
# helpers below construct the same state in the copy's own tmp dir,
# from the committed golden assessment plus a synthetic stale pile.
# Stale-pile ids/rules are synthetic (16-hex `f00d…` ids, fake
# CVE-2020-90xxx rules) and collide with no live finding, so the D2
# predecessor matcher and the canonical grouping never claim them;
# only their `sources` matter to reconciliation (OSV in sources ->
# coverage gap while OSV is unavailable; Trivy-only -> resolvable).
# Verified by probe: warm-up + 3 scans on this state reproduce the
# residue's numbers exactly (resolved 13/0/0, coverage_gap 41).

_GOLDEN_ASSESSMENT = REPO / "tests" / "fixtures" / "stored-vulnerable-assessment.json"


def _seed_determinism_state(copy: Path) -> None:
    """Clear any inherited assessments/cache from the copy, then write
    the Stage 5 golden snapshot verbatim (its 51 canonical findings
    backfill as `existing` on the first scan) plus one legacy snapshot
    carrying the synthetic 54-record stale pile."""
    adir = copy / ".vulnora" / "assessments"
    shutil.rmtree(adir, ignore_errors=True)
    adir.mkdir(parents=True)
    shutil.rmtree(copy / ".vulnora" / "cache", ignore_errors=True)
    (adir / "815c6d0ee1f0.json").write_text(_GOLDEN_ASSESSMENT.read_text())
    created = "2026-11-29T18:23:25.586031+00:00"
    stale = []
    for i in range(41):
        stale.append({
            "id": f"f00d{i + 1:012x}",
            "source_scanner": "osv-scanner",
            "sources": ["trivy", "osv-scanner"],
            "rule_id": f"CVE-2020-{90001 + i}",
            "asset": "package-lock.json",
            "severity": "high",
            "title": "Synthetic stale OSV finding (test-constructed)",
            "disposition": "open", "status": "open",
        })
    for i in range(13):
        stale.append({
            "id": f"f00d{100 + i + 1:012x}",
            "source_scanner": "trivy",
            "sources": ["trivy"],
            "rule_id": f"CVE-2020-{90101 + i}",
            "asset": "package-lock.json",
            "severity": "medium",
            "title": "Synthetic stale Trivy finding (test-constructed)",
            "disposition": "open", "status": "open",
        })
    by_severity: dict[str, int] = {}
    by_scanner: dict[str, int] = {}
    for f in stale:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_scanner[f["source_scanner"]] = \
            by_scanner.get(f["source_scanner"], 0) + 1
    legacy = {
        "id": "ddef8612d703", "project": str(copy),
        "project_name": copy.name, "target": str(copy),
        "created_at": created, "discovery": {"root": str(copy)},
        "scanner_status": {s: "ok" for s in
                           ("gitleaks", "semgrep", "trivy", "osv-scanner",
                            "vulnora-check")},
        "findings": stale,
        "summary": {"total": len(stale), "by_severity": by_severity,
                    "by_scanner": by_scanner},
    }
    (adir / "ddef8612d703.json").write_text(json.dumps(legacy))


def _plant_expired_osv_entry(copy: Path) -> None:
    """Store a real OSV cache entry under this scan's own key, then age
    it past the 24 h TTL — the fresh-checkout replacement for the
    fixture's expired inherited OSV entry. Built with the product's own
    Cache.store under the product's own key (computed with the copy's
    identity key, exactly as the scan computes it); a real scan never
    stores one here because OSV is unavailable on this VM, so only its
    creation timestamp is backdated. A later scan must report
    osv-scanner ``invalidated``, never a hit and never a miss."""
    key_bytes, _warnings = load_or_create_identity_key(copy)
    cache = Cache(copy)
    keys = build_cache_keys(copy, RULES, discover(copy), cache,
                            identity_key_id=identity_key_id(key_bytes))
    osv_key = keys["osv-scanner"]
    assert osv_key is not None
    assert cache.store(osv_key,
                       ScannerResult(findings=[], status=STATUS_OK))
    entry_path = cache._entry_path(osv_key)
    entry = json.loads(entry_path.read_text())
    aged = datetime.now(timezone.utc) - timedelta(hours=25)
    entry["_cache_created_epoch"] = aged.timestamp()
    entry["created_at"] = aged.isoformat()
    entry_path.write_text(json.dumps(entry, sort_keys=True))


def test_three_consecutive_real_scans_deterministic(tmp_path, monkeypatch, capsys):
    """Three consecutive REAL scans of the same fixture copy produce
    identical substantive findings: same id set, same canonical ids,
    same severity, same risk scores/bands, same evidence, same
    remediation content, same scanner statuses. All three runs hit
    the copy's warm cache for the four ok scanners (a genuinely cold
    run is covered by the --no-cache test in test_cache_regression.py);
    the merged assessment must not depend on cache temperature. (OSV
    is unavailable on every run here, so the partial-variant bands
    8/17/22/4 apply; see module docstring.)

    PR #10 round 4: the copy's backfill state and warm cache used to
    come from the git-ignored residue the source fixture accumulates
    on a dev VM (absent on a fresh checkout). The test now constructs
    both itself (_seed_determinism_state + a warm-up scan +
    _plant_expired_osv_entry). The three asserted scans are scans 1-3
    overall: scan 0 is the first-scan fallback (all 51 read `existing`
    via backfill, nothing resolved, cold cache), so asserted scan 1
    resolves the 13 stale records and scans 2-3 resolve nothing — the
    same dynamics the residue used to produce, one scan later."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with fixture_copy(tmp_path) as copy:
        _seed_determinism_state(copy)
        # Warm-up scan (scan 0): first scan after backfill — all 51
        # read `existing`, nothing resolved, cold cache. It populates
        # the v4 cache for the four ok scanners and establishes
        # history; the expired OSV entry is planted after it so every
        # asserted scan invalidates exactly ["osv-scanner"].
        rc = main_mod.main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        _plant_expired_osv_entry(copy)
        datas, raw_counts = [], []
        for i in range(3):
            capsys.readouterr()
            rc = main_mod.main(["scan", str(copy)])
            out = capsys.readouterr().out
            _assert_real_scan_exit(rc, copy)
            datas.append(_latest_assessment(copy))
            raw_counts.append(_raw_counts_from_stdout(out))

        for i, d in enumerate(datas):
            assert d["summary"]["total"] == 51, f"scan {i+1}: {d['summary']}"
            assert (d["summary"]["by_severity"]["critical"],
                    d["summary"]["by_severity"]["high"],
                    d["summary"]["by_severity"]["medium"],
                    d["summary"]["by_severity"]["low"]) == (5, 21, 21, 4)
            assert d["summary"]["by_risk_band"] == {
                "critical": 8, "high": 17, "medium": 22, "low": 4,
                "minimal": 0, "unassessed": 0}, f"scan {i+1} bands"
            assert d["incomplete_scanners"] == ["osv-scanner"]
            assert d["scanner_status"]["osv-scanner"].startswith("unavailable:")
            # Raw per-scanner output is stable too: dedup merges
            # 56 raw findings (2+2+43+0+9) into the 51 canonicals.
            assert raw_counts[i] == {
                "gitleaks": (2, "ok"), "semgrep": (2, "ok"),
                "trivy": (43, "ok"),
                "osv-scanner": (0, "unavailable"),
                "vulnora-check": (9, "ok")}, f"scan {i+1} raw: {raw_counts[i]}"
            assert sum(n for n, _ in raw_counts[i].values()) == 56

        # Scanner statuses are byte-identical across all three runs
        # (the OSV unavailability detail is a fixed string).
        assert datas[0]["scanner_status"] == datas[1]["scanner_status"] \
            == datas[2]["scanner_status"]

        # Substantive finding content: scan 1 (cold) == scan 2 == scan 3.
        sub = [_substantive_findings(d) for d in datas]
        assert sub[0] == sub[1] == sub[2]
        assert len(sub[0]) == 51
        # The two multi-scanner canonicals keep their stable ids and
        # their full member evidence in every run.
        assert "814ff0f2385d19cd" in sub[0]  # service-role canonical
        assert "4cb89a29aea32ec6" in sub[0]  # anon-key canonical
        svc = json.loads(sub[0]["814ff0f2385d19cd"])
        assert {e["scanner_rule_id"] for e in svc["evidence"]} == {
            "VULNORA-NEXTJS-003", "jwt", "jwt-token",
            "rules.vulnora-supabase-service-role-in-code"}
        assert svc["risk"]["score"] == 100.0
        assert svc["risk"]["band"] == "critical"
        anon = json.loads(sub[0]["4cb89a29aea32ec6"])
        assert anon["risk"]["score"] == 70.0
        assert anon["risk"]["band"] == "high"
        # The D6 partial-coverage case is deterministic too:
        # CVE-2026-75604 sits at 45.0 medium (not 50.0 high) on every
        # OSV-unavailable run.
        cve = next(f for f in datas[0]["findings"]
                   if f.get("cve") == "CVE-2026-75604")
        assert cve["risk"]["score"] == 45.0
        assert cve["risk"]["band"] == "medium"
        assert json.loads(sub[1][cve["id"]])["risk"] == \
            _strip_volatile(cve["risk"])

        # Lifecycle is identical on asserted scans 2 and 3 per finding:
        # asserted scan 1 (second scan overall, after the warm-up)
        # resolves the 13 stale records reconcilable under full
        # coverage, so scans 2-3 have nothing left to resolve (0).
        # The 41 coverage gaps persist on all three asserted scans.
        # The live 51 read `existing` on every asserted scan.
        assert all(f["lifecycle"] == "existing" for f in datas[0]["findings"])
        assert datas[0]["lifecycle_summary"]["resolved"] == 13
        assert {f["id"]: f["lifecycle"] for f in datas[1]["findings"]} == \
            {f["id"]: f["lifecycle"] for f in datas[2]["findings"]}
        assert datas[1]["lifecycle_summary"]["resolved"] == 0
        assert datas[2]["lifecycle_summary"]["resolved"] == 0
        assert datas[0]["lifecycle_summary"]["coverage_gap"] == \
            datas[1]["lifecycle_summary"]["coverage_gap"] == \
            datas[2]["lifecycle_summary"]["coverage_gap"] == 41
        assert {f["id"] for f in datas[0].get("resolved", [])} != set()
        assert datas[1].get("resolved", []) == []
        assert datas[2].get("resolved", []) == []

        # Cache behaviour is itself stable across all three runs: the
        # warm-up scan populated the cache for the four ok scanners,
        # so every asserted run hits for them; OSV is invalidated on
        # every run (the planted entry is past the 24 h TTL — see the
        # OSV TTL test in test_cache_regression.py). A genuinely cold
        # run is covered by the --no-cache test in test_cache_regression.
        for i, d in enumerate(datas):
            assert sorted(d["cache"]["hit"]) == [
                "gitleaks", "semgrep", "trivy", "vulnora-check"], \
                f"scan {i+1} cache: {d['cache']}"
            assert d["cache"]["invalidated"] == ["osv-scanner"], \
                f"scan {i+1} cache: {d['cache']}"


def test_scanner_execution_order_does_not_change_merged_assessment(
        tmp_path, monkeypatch):
    """The same real scan run with --max-workers 1 (strictly serial)
    and --max-workers 5 (fully parallel) must produce the identical
    merged assessment: results are re-assembled in canonical order
    and dedupe() is a union merge, so completion order cannot change
    the survivor object or any finding content."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    subs = []
    for workers in (1, 5):
        with fixture_copy(tmp_path) as copy:
            rc = main_mod.main(["scan", str(copy),
                                "--max-workers", str(workers)])
            _assert_real_scan_exit(rc, copy)
            data = _latest_assessment(copy)
            assert data["summary"]["total"] == 51
            subs.append(_substantive_findings(data))
    assert subs[0] == subs[1]
    assert len(subs[0]) == 51


# --- §5.2: failure cases ----------------------------------------------------

def test_failure_semgrep_invalid_rules_is_invalid_output_not_clean(
        tmp_path, monkeypatch):
    """REAL (no monkeypatching of scanner behaviour): Semgrep run
    against an empty rules directory — the real binary, the real
    subprocess, the real parser. Semgrep exits non-zero with a
    non-empty ``errors`` array and a structurally valid but empty
    report; the product must record ``invalid_output``, never a clean
    ok run with 0 findings (fail-closed, Phase 10 §5/§7). The other
    scanners still run and their findings are preserved; the failed
    result is never cached."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    empty_rules = tmp_path / "empty-rules"
    empty_rules.mkdir()
    with fixture_copy(tmp_path) as copy:
        cache = Cache(copy)
        disc = discover(copy)
        keys = build_cache_keys(copy, RULES, disc, cache)
        results = run_all_scanners(
            copy, empty_rules, cache=cache, cache_keys=keys,
            extra_tasks={"vulnora-check": lambda: ScannerResult(
                findings=[], status=STATUS_OK)},
            tmpdir=tmp_path)
        semgrep = results["semgrep"]
        assert semgrep.status == STATUS_INVALID_OUTPUT, semgrep.detail
        assert semgrep.findings == []
        assert "semgrep reported errors" in semgrep.detail
        # Every other scanner ran to completion (OSV unavailable is
        # the pre-existing environment condition, not this failure).
        assert results["gitleaks"].status == STATUS_OK
        assert results["trivy"].status == STATUS_OK
        assert results["osv-scanner"].status.startswith("unavailable")
        assert results["vulnora-check"].status == STATUS_OK
        assert len(results["gitleaks"].findings) == 2
        assert len(results["trivy"].findings) == 43
        # The failed result was NOT stored: a later lookup returns no
        # result (a miss when nothing was ever stored for this key, or
        # invalidated when the key differs from a stored entry — either
        # way no failed result can be reused as a clean one).
        failed_lookup = cache.lookup(keys["semgrep"])
        assert failed_lookup.status in ("miss", "invalidated"), failed_lookup
        assert failed_lookup.result is None
        # ... and a good run against the real rules still finds them.
        results2 = run_all_scanners(copy, RULES, cache=cache,
                                    cache_keys=keys, tmpdir=tmp_path)
        assert results2["semgrep"].status == STATUS_OK
        assert len(results2["semgrep"].findings) == 2


def test_failure_scanner_timeout_real(tmp_path, monkeypatch, capsys):
    """REAL timeout: a cold Semgrep run against a sub-second cumulative
    budget. The real semgrep process is started and then terminated
    at the deadline (process-group kill); the scanner is recorded
    ``timeout``, the scan is partial (exit 3), vulnora-check still
    completes, and no finding claims Semgrep coverage.

    The budget is driven through the resolution seam
    (``resolve_scan_timeout``) rather than the CLI flag: the CLI floor
    is 1 s by design (clamped to [1, MAX_SCAN_TIMEOUT]), but Semgrep
    finishes a cold run in ~0.8 s on the faster GitHub runner, so a
    1 s budget never fires there (PR #10, fifth check failure). The
    deadline machinery itself takes a float: 0.2 s is four poll cycles
    of the 0.05 s drain loop (so the kill lands deterministically,
    not on a knife's edge), long enough for the process to be spawned
    and running when the deadline fires, and 4x below the fastest
    observed Semgrep runtime. The CLI path stays fully real — only the
    budget value is test-controlled."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setattr(main_mod, "resolve_scan_timeout",
                        lambda explicit: 0.2)
    with fixture_copy(tmp_path) as copy:
        capsys.readouterr()
        rc = main_mod.main(["scan", str(copy), "--scanners", "semgrep",
                            "--scan-timeout", "1", "--no-cache"])
        out = capsys.readouterr().out
        assert rc == 3, out[-2000:]
        data = _latest_assessment(copy)
        assert data["scanner_status"]["semgrep"].startswith("timeout"), \
            data["scanner_status"]
        assert data["scanner_status"]["vulnora-check"] == "ok"
        assert data["incomplete_scanners"] == ["semgrep"]
        assert data["summary"]["total"] > 0  # vulnora-check findings kept
        assert not any("semgrep" in (f.get("sources") or [])
                       for f in data["findings"])
        assert "semgrep: 0 findings (timeout" in out


def _standin_runner(status_error: str):
    """Build a trivy-spec runner whose *scanner process* is a stand-in
    shell command, while every Vulnora layer stays real: the real
    ``scanners._run`` executes it, the real ``_classify_returncode``
    maps the exit, the real report validation runs, and the real
    ``_result_from_error`` maps the error to a status.

    SIMULATED at the process level only: the Phase 9 integrity gate
    refuses to execute any binary whose hash is not pinned in
    tools/checksums.json, so no fake trivy binary can be injected
    through resolve_tool at all. ``status_error`` selects the case:
    "killed" (the process SIGKILLs itself) or "exited-2" (the process
    exits 2 after writing a structurally valid but empty trivy
    report — mirroring run_trivy's own nonzero-exit branch).
    """
    def runner(root, tmpdir=None, deadline=None, identity_key=None):
        # Signature mirrors run_trivy(root, tmpdir, deadline): the spec
        # lambda calls run_trivy(root, tmpdir, deadline, **identity).
        from vulnora_cli.scanners import _validate_report as _vr
        t0 = time.monotonic()
        if status_error == "killed":
            rc, _so, se = _run(["/bin/sh", "-c", "kill -9 $$"],
                               deadline=deadline, tmpdir=tmpdir)
            err = _classify_returncode(rc, deadline)
            assert err == "scanner killed by signal 9", err
            return _result_from_error(
                "trivy", _Attempt(error=err, stderr=se, returncode=rc),
                t0, 0)
        # exited-2: valid empty report + nonzero exit, exactly the
        # shape run_trivy maps to "trivy exited {rc}" -> failed.
        import tempfile
        with tempfile.TemporaryDirectory(dir=tmpdir) as td:
            out = Path(td) / "trivy.json"
            rc, _so, se = _run(
                ["/bin/sh", "-c",
                 "printf '{\"Results\": []}' > \"$1\"; exit 2",
                 "sh", str(out)],
                deadline=deadline, tmpdir=tmpdir)
            assert _classify_returncode(rc, deadline) is None
            data, verr, size = _vr(out, "trivy")
            assert verr is None
            return _result_from_error(
                "trivy",
                _Attempt(data=data, error=f"trivy exited {rc}",
                         stderr=se, report_bytes=size, returncode=rc),
                t0, 0)
    return runner


def test_failure_scanner_terminated_is_failed_not_clean(tmp_path, monkeypatch):
    """SIMULATED process (see _standin_runner): the trivy process is
    SIGKILLed mid-run. The product must record ``failed`` with the
    signal in the detail, keep every other scanner's findings, and
    never interpret the killed scanner as zero findings."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setattr(scanners_mod, "run_trivy",
                        _standin_runner("killed"))
    with fixture_copy(tmp_path) as copy:
        results = run_all_scanners(copy, RULES, tmpdir=tmp_path)
        trivy = results["trivy"]
        assert trivy.status == STATUS_FAILED, trivy.detail
        assert "signal 9" in trivy.detail
        assert trivy.findings == []
        assert results["gitleaks"].status == STATUS_OK
        assert results["semgrep"].status == STATUS_OK
        assert results["osv-scanner"].status.startswith("unavailable")
        assert len(results["gitleaks"].findings) == 2
        assert len(results["semgrep"].findings) == 2


def test_failure_scanner_nonzero_exit_is_failed_not_clean(tmp_path, monkeypatch):
    """SIMULATED process (see _standin_runner): the trivy process
    exits 2 after writing a valid empty report. The product must
    record ``failed`` (``trivy exited 2``), not ok-with-zero-findings,
    and the other scanners must still complete."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setattr(scanners_mod, "run_trivy",
                        _standin_runner("exited-2"))
    with fixture_copy(tmp_path) as copy:
        results = run_all_scanners(copy, RULES, tmpdir=tmp_path)
        trivy = results["trivy"]
        assert trivy.status == STATUS_FAILED, trivy.detail
        assert "trivy exited 2" in trivy.detail
        assert trivy.findings == []
        assert results["gitleaks"].status == STATUS_OK
        assert results["semgrep"].status == STATUS_OK


def test_failure_sandbox_unavailable_fails_closed_real(
        tmp_path, monkeypatch, capsys):
    """REAL, environment-driven: with ``bwrap`` absent from PATH the
    sandbox probe genuinely fails (reset_probe_cache() clears the
    per-process cached probe first). Every binary scanner then fails
    closed to ``unavailable`` — none runs unsandboxed — while the
    pure-Python vulnora-check still runs. The scan is partial (exit
    3) with the 8 merged vulnora-check findings (the 9 raw
    vulnora-check findings merge to 8: the two 003 members form one
    canonical), never a clean 0."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    empty_path = tmp_path / "no-bwrap"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    reset_probe_cache()
    try:
        with fixture_copy(tmp_path) as copy:
            capsys.readouterr()
            rc = main_mod.main(["scan", str(copy), "--no-cache"])
            out = capsys.readouterr().out
            assert rc == 3, out[-2000:]
            data = _latest_assessment(copy)
            assert sorted(data["incomplete_scanners"]) == [
                "gitleaks", "osv-scanner", "semgrep", "trivy"], \
                data["incomplete_scanners"]
            for name in ("gitleaks", "semgrep", "trivy", "osv-scanner"):
                assert data["scanner_status"][name].startswith("unavailable"), \
                    (name, data["scanner_status"][name])
            assert data["scanner_status"]["vulnora-check"] == "ok"
            assert data["summary"]["total"] == 8, data["summary"]
            assert data["summary"]["by_scanner"] == {"vulnora-check": 8}
            assert all(f["source_scanner"] == "vulnora-check"
                       for f in data["findings"])
    finally:
        # Re-probe healthy for any later test in this process.
        reset_probe_cache()
