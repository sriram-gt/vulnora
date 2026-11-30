"""Phase 1 tests: parallel scanner execution (PLAN-PHASES.md, Phase 1).

Covers: scanners actually overlap in time, the concurrency limit is
respected, one scanner failing never kills the assessment (its error
status is recorded, not reported as clean), results are deterministic
regardless of completion order (canonical scanner order before dedupe),
and max-workers resolution (flag > env var > default).

Real scanners are NOT run here: fake runners with controlled sleeps
make the timing assertions deterministic. End-to-end fixture counts
are verified by manual CLI runs (see the Phase 1 report), not by CI.
"""
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import scanners
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity, dedupe
from vulnora_cli.scanners import (
    CANONICAL_ORDER, SCANNER_SPECS, ScannerResult, run_all_scanners,
    resolve_max_workers,
)


def _results_maps(results):
    """Split {name: ScannerResult} into the old (findings, status-string) maps."""
    findings = {n: r.findings for n, r in results.items()}
    status = {n: r.status_string() for n, r in results.items()}
    return findings, status

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / "fixtures" / "vulnerable-nextjs-supabase"
RULES = REPO / "rules"


def _finding(rule_id, asset="package-lock.json", line=None, title="t", scanner="gitleaks"):
    return Finding.new(title=title, description="d", category="dependency",
                       severity=Severity.high, confidence=Confidence.single_source,
                       source_scanner=scanner, rule_id=rule_id, asset=asset,
                       provenance=Provenance.deterministic)


class _Tracker:
    """Records overlap of fake runner executions."""
    def __init__(self):
        self.lock = threading.Lock()
        self.current = 0
        self.max_seen = 0
        self.calls = []

    def enter(self, name):
        with self.lock:
            self.current += 1
            self.max_seen = max(self.max_seen, self.current)
            self.calls.append(name)

    def exit(self, name):
        with self.lock:
            self.current -= 1


def _sleepy_runner(name, tracker, delay, findings=None, status="ok", detail="", fail=None):
    # Signature matches the spec runners (root, rules_dir, tmpdir,
    # deadline): accept all, ignore the extras. Returns ScannerResult
    # (Phase 2); `status` is a canonical status, `detail` its detail.
    def run(root, rules_dir=None, tmpdir=None, deadline=None):
        tracker.enter(name)
        try:
            time.sleep(delay)
            if fail is not None:
                raise fail
            return ScannerResult(findings=list(findings or []),
                                 status=status, detail=detail)
        finally:
            tracker.exit(name)
    return run


@pytest.fixture
def patched_scanners(monkeypatch):
    """Patch all four real runners with controllable fakes. Returns tracker."""
    tracker = _Tracker()
    fakes = {
        "run_gitleaks": _sleepy_runner("gitleaks", tracker, 0.3,
                                       [_finding("jwt", asset=".env.local", line=1, title="gitleaks jwt", scanner="gitleaks")]),
        "run_semgrep": _sleepy_runner("semgrep", tracker, 0.3,
                                      [_finding("rule-1", asset="a.ts", line=5, title="semgrep rule", scanner="semgrep")]),
        "run_trivy": _sleepy_runner("trivy", tracker, 0.3,
                                    [_finding("CVE-2026-0001", title="trivy cve", scanner="trivy")]),
        "run_osv": _sleepy_runner("osv-scanner", tracker, 0.3,
                                  [_finding("CVE-2026-0002", title="osv cve", scanner="osv-scanner")]),
    }
    for attr, fn in fakes.items():
        monkeypatch.setattr(scanners, attr, fn)
    return tracker


def test_scanners_run_in_parallel(patched_scanners):
    tracker = patched_scanners
    start = time.perf_counter()
    findings, status = _results_maps(run_all_scanners(ROOT, RULES, max_workers=4))
    elapsed = time.perf_counter() - start
    # Sequential would take ~4 x 0.3 = 1.2 s; parallel must be well under that.
    assert elapsed < 0.9, f"scanners did not overlap: {elapsed:.2f}s for 4 x 0.3s runners"
    assert tracker.max_seen == 4, f"expected all 4 runners overlapping, max seen {tracker.max_seen}"
    assert status == {"gitleaks": "ok", "semgrep": "ok", "trivy": "ok", "osv-scanner": "ok"}
    assert sum(len(v) for v in findings.values()) == 4


def test_concurrency_limit_respected(patched_scanners):
    tracker = patched_scanners
    run_all_scanners(ROOT, RULES, max_workers=2)
    assert tracker.max_seen == 2, f"max_workers=2 allowed {tracker.max_seen} concurrent runners"

    # max_workers=1 must fully serialize: 4 x 0.3 s sleeps take >= 1.2 s.
    # (tracker is shared with the first run: max_seen stays 2, proving the
    # max_workers=1 run never overlapped.)
    start = time.perf_counter()
    run_all_scanners(ROOT, RULES, max_workers=1)
    elapsed = time.perf_counter() - start
    assert elapsed >= 1.1, f"max_workers=1 did not serialize: {elapsed:.2f}s"
    assert tracker.max_seen == 2  # unchanged: the max_workers=1 run never overlapped


def test_one_scanner_failure_does_not_kill_assessment(monkeypatch):
    tracker = _Tracker()
    monkeypatch.setattr(scanners, "run_gitleaks",
                        _sleepy_runner("gitleaks", tracker, 0.0, fail=RuntimeError("boom: binary crashed")))
    monkeypatch.setattr(scanners, "run_semgrep",
                        _sleepy_runner("semgrep", tracker, 0.0,
                                       [_finding("rule-1", asset="a.ts", line=5, scanner="semgrep")]))
    monkeypatch.setattr(scanners, "run_trivy",
                        _sleepy_runner("trivy", tracker, 0.0, status="failed",
                                       detail="simulated trivy failure"))
    monkeypatch.setattr(scanners, "run_osv",
                        _sleepy_runner("osv-scanner", tracker, 0.0,
                                       [_finding("CVE-2026-0002", scanner="osv-scanner")]))
    findings, status = _results_maps(run_all_scanners(ROOT, RULES, max_workers=4))
    # Crashed runner: error status recorded, zero findings — NOT reported clean.
    assert status["gitleaks"].startswith("error:"), status["gitleaks"]
    assert findings["gitleaks"] == []
    # Error-string runner: status preserved verbatim, other scanners unaffected.
    assert status["trivy"] == "error: simulated trivy failure"
    assert findings["trivy"] == []
    assert len(findings["semgrep"]) == 1 and len(findings["osv-scanner"]) == 1
    assert status["semgrep"] == "ok" and status["osv-scanner"] == "ok"


def test_canonical_order_despite_completion_order(monkeypatch):
    """Trivy finishes first but Gitleaks must still win the dedupe merge.

    Both report the same fingerprint (rule jwt, same file:line) with
    different titles; dedupe is first-wins, so the combined list fed to
    it must be in canonical order regardless of who finished first.
    """
    tracker = _Tracker()
    shared = dict(rule_id="jwt", asset=".env.local", line=1)
    monkeypatch.setattr(scanners, "run_gitleaks",
                        _sleepy_runner("gitleaks", tracker, 0.3,
                                       [_finding(title="gitleaks jwt", scanner="gitleaks", **shared)]))
    monkeypatch.setattr(scanners, "run_trivy",
                        _sleepy_runner("trivy", tracker, 0.0,
                                       [_finding(title="trivy jwt", scanner="trivy", **shared)]))
    monkeypatch.setattr(scanners, "run_semgrep", _sleepy_runner("semgrep", tracker, 0.0))
    monkeypatch.setattr(scanners, "run_osv", _sleepy_runner("osv-scanner", tracker, 0.0))
    findings, _ = _results_maps(run_all_scanners(ROOT, RULES, max_workers=4))
    combined = []
    for name in CANONICAL_ORDER:
        combined += findings.get(name, [])
    merged = dedupe(combined)
    assert len(merged) == 1
    assert merged[0].title == "gitleaks jwt", "canonical order lost: trivy won the merge"
    assert merged[0].confidence == Confidence.corroborated


def test_determinism_across_parallel_runs(monkeypatch):
    """Same fake inputs give identical finding ids and merged content, 3 runs."""
    tracker = _Tracker()
    shared = dict(rule_id="jwt", asset=".env.local", line=1)
    monkeypatch.setattr(scanners, "run_gitleaks",
                        _sleepy_runner("gitleaks", tracker, 0.05,
                                       [_finding(title="gitleaks jwt", scanner="gitleaks", **shared)]))
    monkeypatch.setattr(scanners, "run_semgrep",
                        _sleepy_runner("semgrep", tracker, 0.05,
                                       [_finding("rule-1", asset="a.ts", line=5, title="s", scanner="semgrep")]))
    monkeypatch.setattr(scanners, "run_trivy",
                        _sleepy_runner("trivy", tracker, 0.05,
                                       [_finding(title="trivy jwt", scanner="trivy", **shared),
                                        _finding("CVE-2026-0001", title="cve", scanner="trivy")]))
    monkeypatch.setattr(scanners, "run_osv",
                        _sleepy_runner("osv-scanner", tracker, 0.05,
                                       [_finding("CVE-2026-0002", title="o", scanner="osv-scanner")]))
    snapshots = []
    for _ in range(3):
        findings, status = _results_maps(run_all_scanners(ROOT, RULES, max_workers=4))
        combined = []
        for name in CANONICAL_ORDER:
            combined += findings.get(name, [])
        merged = dedupe(combined)
        snapshots.append([(f.id, f.title, f.description, f.severity.value,
                           f.confidence.value, f.source_scanner) for f in merged])
        assert status == {"gitleaks": "ok", "semgrep": "ok", "trivy": "ok", "osv-scanner": "ok"}
    assert snapshots[0] == snapshots[1] == snapshots[2]
    assert len(snapshots[0]) == 4  # jwt merged, rule-1, CVE-0001, CVE-0002


def test_extra_tasks_run_in_pool(monkeypatch):
    """Vulnora checks (extra task) run concurrently and their findings land."""
    tracker = _Tracker()
    monkeypatch.setattr(scanners, "run_gitleaks", _sleepy_runner("gitleaks", tracker, 0.3))
    monkeypatch.setattr(scanners, "run_semgrep", _sleepy_runner("semgrep", tracker, 0.3))
    monkeypatch.setattr(scanners, "run_trivy", _sleepy_runner("trivy", tracker, 0.3))
    monkeypatch.setattr(scanners, "run_osv", _sleepy_runner("osv-scanner", tracker, 0.3))

    def checks():
        tracker.enter("vulnora-check")
        try:
            time.sleep(0.3)
            return ScannerResult(findings=[_finding("VULNORA-NEXTJS-003", asset="lib/x.ts", line=2,
                                                    title="checks finding", scanner="vulnora-check")],
                                 status="ok")
        finally:
            tracker.exit("vulnora-check")

    start = time.perf_counter()
    findings, status = _results_maps(run_all_scanners(ROOT, RULES, max_workers=4,
                                                      extra_tasks={"vulnora-check": checks}))
    elapsed = time.perf_counter() - start
    assert elapsed < 1.2, f"checks task did not overlap: {elapsed:.2f}s"
    assert len(findings["vulnora-check"]) == 1
    assert status["vulnora-check"] == "ok"
    assert list(findings.keys()) == ["gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check"]


def test_resolve_max_workers(monkeypatch):
    monkeypatch.delenv("VULNORA_MAX_WORKERS", raising=False)
    assert resolve_max_workers() == 4
    assert resolve_max_workers(2) == 2
    assert resolve_max_workers(1) == 1
    assert resolve_max_workers(0) == 1
    assert resolve_max_workers(99) == 8
    monkeypatch.setenv("VULNORA_MAX_WORKERS", "2")
    assert resolve_max_workers() == 2
    assert resolve_max_workers(3) == 3  # explicit flag beats env var
    monkeypatch.setenv("VULNORA_MAX_WORKERS", "bogus")
    assert resolve_max_workers() == 4
    monkeypatch.setenv("VULNORA_MAX_WORKERS", "0")
    assert resolve_max_workers() == 1


def test_scanner_specs_complete():
    # A1 fix: Semgrep was missing from the old SCANNERS dict.
    assert [s.name for s in SCANNER_SPECS] == ["gitleaks", "semgrep", "trivy", "osv-scanner"]
    assert set(scanners.SCANNERS) == {"gitleaks", "semgrep", "trivy", "osv-scanner"}
    assert list(scanners.CANONICAL_ORDER)[:4] == [s.name for s in SCANNER_SPECS]


def test_no_preexec_fn_in_scanners():
    # B5 fix: preexec_fn must never be *used* again (the word still appears
    # in _limit_prefix's docstring explaining why it was removed).
    src = (REPO / "cli" / "vulnora_cli" / "scanners.py").read_text()
    assert "preexec_fn=" not in src
    assert "prlimit" in src
