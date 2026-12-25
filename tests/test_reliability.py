"""Phase 2 tests: scanner reliability and process management (PLAN-PHASES.md).

Covers: structured ScannerResult, report validation, pre-flight temp-dir
checks, bounded transient retries, cumulative-timeout process termination
(verified on REAL subprocesses, not just Future timeouts), honest CLI
exit codes, and server handling of exit code 3.

Real scanners are NOT run here except where a test explicitly needs a
real process tree (the sleeper scripts below). End-to-end fixture counts
are verified by real CLI runs (see the Phase 2 report), not by CI.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import scanners
from vulnora_cli.sandbox import Sandbox
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity
from vulnora_cli.scanners import (
    ScannerResult, _Attempt, _backoff_delay, _is_transient_network,
    _normalize_semgrep_check_id, _retry_loop, _validate_report,
    choose_temp_dir, resolve_min_tmp_mb, resolve_scan_timeout,
    run_all_scanners, terminate_tracked_processes,
)

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / "fixtures" / "vulnerable-nextjs-supabase"
RULES = REPO / "rules"

# A fake scanner that spawns a child and sleeps: used to prove the
# timeout path kills the WHOLE process tree, not just the direct child.
SLEEPER_SCRIPT = """\
import os, subprocess, sys, time
child = subprocess.Popen(["sleep", "30"])
with open(sys.argv[1], "w") as f:
    f.write(f"{os.getpid()} {child.pid}")
time.sleep(30)
"""

# A fake scanner that spews 300 MB to stdout, then writes a marker
# ONLY if it runs to clean exit: used to prove the output cap kills
# the process instead of buffering everything (Phase 9, M2).
SPEW_SCRIPT = """\
import sys
chunk = "x" * 1_000_000
for _ in range(300):
    sys.stdout.write(chunk)
    sys.stdout.flush()
with open(sys.argv[1], "w") as f:
    f.write("clean-exit")
"""


def _finding(rule_id, asset="package-lock.json", line=None, title="t", scanner="gitleaks"):
    return Finding.new(title=title, description="d", category="dependency",
                       severity=Severity.high, confidence=Confidence.single_source,
                       source_scanner=scanner, rule_id=rule_id, asset=asset,
                       provenance=Provenance.deterministic)


def _pid_gone(pid: int) -> bool:
    """True when the process no longer exists, or is a zombie (already
    terminated, awaiting reap by its parent — counts as terminated)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(") ", 1)[1].split()[0] == "Z"
    except OSError:
        return True


def _wait_pid_gone(pid: int, timeout: float = 3.0) -> bool:
    """Poll until the process is gone (or a zombie), up to `timeout`.
    Signal delivery and teardown are asynchronous — asserting immediately
    after a kill flakes under load."""
    deadline = time.monotonic() + timeout
    while True:
        if _pid_gone(pid):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _report_path_from_cmd(cmd):
    for flag in ("--report-path", "--output"):
        if flag in cmd:
            return Path(cmd[cmd.index(flag) + 1])
    return None


def _fake_run(write=None, rc=0, stderr="", calls=None):
    """Fake scanners._run: optionally writes `write` to the report path
    found in the command, then returns (rc, stdout, stderr)."""
    def fake(cmd, timeout=180, deadline=None, tmpdir=None):
        if calls is not None:
            calls.append(list(cmd))
        out = _report_path_from_cmd(cmd)
        if write is not None and out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(write)
        return rc, "", stderr
    return fake


def _ok_runner(name, findings=None):
    def run(root, rules_dir=None, tmpdir=None, deadline=None):
        return ScannerResult(findings=list(findings or []), status="ok")
    return run


# --- ScannerResult -------------------------------------------------------
def test_scanner_result_defaults_and_status_strings():
    r = ScannerResult()
    assert r.status == "ok" and r.findings == [] and r.detail == ""
    assert r.status_string() == "ok"
    assert r.to_dict()["status"] == "ok" and r.to_dict()["findings"] == 0
    assert ScannerResult(status="unavailable", detail="gitleaks binary not found").status_string() == \
        "unavailable: gitleaks binary not found"
    assert ScannerResult(status="not_applicable", detail="no lockfile").status_string() == \
        "not-applicable: no lockfile"
    assert ScannerResult(status="timeout", detail="x").status_string() == "timeout: x"
    assert ScannerResult(status="failed", detail="boom").status_string() == "error: boom"
    assert ScannerResult(status="invalid_output", detail="empty report").status_string() == \
        "error: empty report"


def test_scanner_result_preserves_findings_on_failure():
    f = _finding("CVE-2026-0001", scanner="osv-scanner")
    r = ScannerResult(findings=[f], status="failed", detail="osv-scanner exited 127")
    assert len(r.findings) == 1 and r.findings[0].rule_id == "CVE-2026-0001"


# --- Report validation ----------------------------------------------------
def test_validate_report(tmp_path):
    missing = tmp_path / "no.json"
    data, err, size = _validate_report(missing, "gitleaks")
    assert data is None and err == "no report produced" and size == 0
    empty = tmp_path / "empty.json"
    empty.write_text("   \n")
    _, err, _ = _validate_report(empty, "gitleaks")
    assert err == "empty report"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    _, err, _ = _validate_report(bad, "gitleaks")
    assert err.startswith("malformed JSON report")
    wrong = tmp_path / "wrong.json"
    wrong.write_text('{"results": []}')
    _, err, _ = _validate_report(wrong, "gitleaks")
    assert err.startswith("invalid report structure")
    good = tmp_path / "good.json"
    good.write_text('[{"File": "a", "RuleID": "jwt"}]')
    data, err, size = _validate_report(good, "gitleaks")
    assert err is None and data == [{"File": "a", "RuleID": "jwt"}] and size > 0
    sg = tmp_path / "sg.json"
    sg.write_text('{"results": []}')
    data, err, _ = _validate_report(sg, "semgrep")
    assert err is None and data == {"results": []}
    sg.write_text('{"nope": true}')
    _, err, _ = _validate_report(sg, "semgrep")
    assert err.startswith("invalid report structure")
    tr = tmp_path / "tr.json"
    tr.write_text('{"Results": []}')
    data, err, _ = _validate_report(tr, "trivy")
    assert err is None
    tr.write_text('{"Results": "nope"}')
    _, err, _ = _validate_report(tr, "trivy")
    assert err.startswith("invalid report structure")
    osv = tmp_path / "osv.json"
    osv.write_text('{"results": []}')
    data, err, _ = _validate_report(osv, "osv")
    assert err is None


# --- Return-code classification ---------------------------------------------
def test_classify_returncode():
    assert scanners._classify_returncode(0, None) is None
    assert scanners._classify_returncode(-1, None) == "timeout"
    assert scanners._classify_returncode(-2, None) == "scanner binary not found at execution"
    assert scanners._classify_returncode(-3, None) == "scanner output too large"
    assert scanners._classify_returncode(1, None) is None  # scanner's own business (OSV)
    assert scanners._classify_returncode(2, None) is None
    # Killed by a signal: timeout when the deadline has passed (the
    # deadline path's SIGTERM/SIGKILL), a failure otherwise.
    assert scanners._classify_returncode(-15, time.monotonic() - 1) == "timeout"
    assert scanners._classify_returncode(-9, time.monotonic() - 1) == "timeout"
    assert scanners._classify_returncode(-15, time.monotonic() + 600) == \
        "scanner killed by signal 15"
    assert scanners._classify_returncode(-11, None) == "scanner killed by signal 11"


# --- Missing binary / timeout / exit codes ---------------------------------
def test_gitleaks_missing_binary_is_unavailable(monkeypatch):
    monkeypatch.setattr(scanners, "resolve_tool", lambda name: None)
    r = scanners.run_gitleaks(ROOT)
    assert r.status == "unavailable" and r.findings == []
    assert r.status_string() == "unavailable: gitleaks binary not found"


def test_gitleaks_timeout_is_timeout_not_invalid_output(monkeypatch):
    monkeypatch.setattr(scanners, "_run", lambda *a, **k: (-1, "", "timeout"))
    r = scanners.run_gitleaks(ROOT)
    assert r.status == "timeout" and r.findings == []


def test_gitleaks_oversized_output_is_failed(monkeypatch):
    # Output over the cap is a failure of the RUN, not a malformed report.
    monkeypatch.setattr(scanners, "_run", lambda *a, **k: (-3, "", "output too large, truncated"))
    r = scanners.run_gitleaks(ROOT)
    assert r.status == "failed"
    assert "output too large" in r.detail


def test_empty_report_retried_then_invalid_output(monkeypatch):
    calls = []
    monkeypatch.setattr(scanners, "_run", _fake_run(write="  ", rc=0, calls=calls))
    r = scanners.run_gitleaks(ROOT)
    assert r.status == "invalid_output" and r.detail == "empty report"
    assert len(calls) == 3, f"expected initial + 2 retries, got {len(calls)}"


def test_malformed_json_retried_once_then_invalid_output(monkeypatch):
    calls = []
    monkeypatch.setattr(scanners, "_run", _fake_run(write="{bad json", rc=0, calls=calls))
    r = scanners.run_semgrep(ROOT, RULES)
    assert r.status == "invalid_output"
    assert r.detail.startswith("malformed JSON report")
    assert len(calls) == 2, f"persistent malformed JSON must be retried once only, got {len(calls)}"


def test_normalize_semgrep_check_id():
    """PR #10 round 4: Semgrep builds check_id from the --config path,
    relativized against its own cwd — the same rule reports as
    `rules.<id>` from the repo root but as
    `<abs-path-dot-joined>.rules.<id>` from anywhere else. The parser
    must normalize to the repo-relative `rules.<rule-id>` form so
    finding ids do not depend on the invoker's cwd."""
    norm = _normalize_semgrep_check_id
    # Already the pinned form: no-op.
    assert norm("rules.vulnora-supabase-service-role-in-code") == \
        "rules.vulnora-supabase-service-role-in-code"
    # Absolute-path forms observed on fresh checkouts: last segment wins.
    assert norm("home.hatch.workspace.vulnora.rules.vulnora-supabase-service-role-in-code") == \
        "rules.vulnora-supabase-service-role-in-code"
    assert norm("home.hatch.workspace.vulnora-fresh.rules.vulnora-nextjs-dangerously-set-inner-html") == \
        "rules.vulnora-nextjs-dangerously-set-inner-html"
    # Bare rule id: gets the `rules.` prefix.
    assert norm("vulnora-supabase-service-role-in-code") == \
        "rules.vulnora-supabase-service-role-in-code"
    # Empty stays empty (never fabricate a rule id).
    assert norm("") == ""


def _semgrep_result(check_id, path, severity="WARNING", message="m", line=None):
    result = {"path": path, "check_id": check_id,
              "extra": {"severity": severity, "message": message,
                        "metadata": {}, "lines": ""}}
    if line is not None:
        result["start"] = {"line": line}
    return result


def test_semgrep_parser_normalizes_long_form_check_id(monkeypatch):
    """PR #10 round 4: a report whose check_ids carry the absolute
    checkout path must yield the same rule_id, evidence
    scanner_rule_id and finding id as the short `rules.` form — and
    the pinned member ids must be reproduced exactly, not re-derived."""
    long_service = ("home.hatch.workspace.vulnora.rules."
                    "vulnora-supabase-service-role-in-code")
    long_html = ("home.hatch.workspace.vulnora-fresh.rules."
                 "vulnora-nextjs-dangerously-set-inner-html")
    report = json.dumps({"results": [
        _semgrep_result(long_service, "lib/supabase-client.ts",
                        severity="ERROR", line=5),
        _semgrep_result(long_html, "app/page.tsx", line=4)], "errors": []})
    monkeypatch.setattr(scanners, "_run", _fake_run(write=report, rc=0))
    r = scanners.run_semgrep(ROOT, RULES)
    assert r.status == "ok"
    by_id = {f.id: f for f in r.findings}
    # Pinned member ids reproduced exactly from the long form.
    assert "b479de10d5e4965c" in by_id
    assert "ce3cbb0fb27fc838" in by_id
    service = by_id["b479de10d5e4965c"]
    assert service.rule_id == "rules.vulnora-supabase-service-role-in-code"
    assert service.severity == Severity.critical
    assert service.evidence[0].scanner_rule_id == \
        "rules.vulnora-supabase-service-role-in-code"
    assert service.canonical_rule == "vulnora-supabase-service-role-in-code"
    html = by_id["ce3cbb0fb27fc838"]
    assert html.rule_id == "rules.vulnora-nextjs-dangerously-set-inner-html"
    assert html.evidence[0].scanner_rule_id == \
        "rules.vulnora-nextjs-dangerously-set-inner-html"


def test_invalid_structure_retried_once(monkeypatch):
    calls = []
    monkeypatch.setattr(scanners, "_run", _fake_run(write='{"results": []}', rc=0, calls=calls))
    r = scanners.run_gitleaks(ROOT)
    assert r.status == "invalid_output"
    assert r.detail.startswith("invalid report structure")
    assert len(calls) == 2


def test_no_report_retried(monkeypatch):
    calls = []
    monkeypatch.setattr(scanners, "_run", _fake_run(write=None, rc=0, calls=calls))
    r = scanners.run_trivy(ROOT)
    assert r.status == "invalid_output" and r.detail == "no report produced"
    assert len(calls) == 3


def test_no_report_detail_carries_process_stderr(monkeypatch):
    """Phase 9 integration: a bare "no report produced" hides the cause
    (e.g. prlimit failing to exec a ".." tool path inside the sandbox).
    When the process wrote stderr, a short redacted snippet is appended
    to the detail so the failure is diagnosable from the assessment."""
    calls = []
    monkeypatch.setattr(scanners, "_run", _fake_run(
        write=None, rc=0, stderr="prlimit: failed to execute /x/bin/semgrep: "
        "No such file or directory", calls=calls))
    r = scanners.run_trivy(ROOT)
    assert r.status == "invalid_output"
    assert r.detail.startswith("no report produced (stderr: prlimit: failed to execute")
    assert len(calls) == 3


# --- OSV exit-code handling (B6) -------------------------------------------
def _osv_report(vulns=1):
    pkgs = []
    if vulns:
        pkgs = [{"package": {"name": "lodash", "version": "4.17.20"},
                 "vulnerabilities": [{"id": "GHSA-1234", "aliases": ["CVE-2026-0001"],
                                      "summary": "s",
                                      "database_specific": {"severity": "HIGH"},
                                      "affected": [{"ranges": [{"type": "ECOSYSTEM",
                                                                "events": [{"introduced": "0"},
                                                                           {"fixed": "4.17.21"}]}]}]}]}]
    return json.dumps({"results": [{"source": {"path": "package-lock.json", "type": "lockfile"},
                                    "packages": pkgs}]})


def test_osv_exit_1_with_findings_is_ok(monkeypatch):
    # OSV exits 1 when vulnerabilities are found — a normal outcome, not
    # a failure (verified on the real fixtures, 2026-11-30).
    monkeypatch.setattr(scanners, "_run",
                        _fake_run(write=_osv_report(1), rc=1, stderr="Scanning dir\nEnd status: ok"))
    r = scanners.run_osv(ROOT)
    assert r.status == "ok", r.detail
    assert len(r.findings) == 1 and r.findings[0].rule_id == "CVE-2026-0001"


def test_osv_exit_1_with_error_signal_is_failed_with_findings(monkeypatch):
    monkeypatch.setattr(scanners, "_run",
                        _fake_run(write=_osv_report(1), rc=1,
                                  stderr="Error during extraction: max retries exceeded"))
    r = scanners.run_osv(ROOT)
    assert r.status == "failed"
    assert len(r.findings) == 1, "valid partial findings must be preserved"
    assert "partial" in r.detail


def test_osv_nonzero_exit_other_than_1_is_failed(monkeypatch):
    # The real network-failure case: exit 127 with a valid-looking EMPTY
    # report. Only the exit code + stderr reveal the failure.
    monkeypatch.setattr(scanners, "_run",
                        _fake_run(write='{"results": []}', rc=127,
                                  stderr='Error during extraction: Post "https://api.osv.dev/v1/querybatch": '
                                         'proxyconnect tcp: connection refused'))
    sleeps = []
    monkeypatch.setattr(scanners.time, "sleep", lambda s: sleeps.append(s))
    r = scanners.run_osv(ROOT)
    assert r.status == "failed"
    assert "127" in r.detail
    assert r.findings == []
    # The patch is global (scanners.time IS the time module), so the
    # integrity gate's version-probe subprocess waits are recorded too.
    # Retry backoffs are ~2 s then ~4 s; anything sub-second is not a
    # retry. Count only the backoffs.
    retry_sleeps = [s for s in sleeps if s >= 1.0]
    assert len(retry_sleeps) == 2, "transient network failure must be retried twice"


def test_osv_partial_findings_with_failed_status(monkeypatch):
    monkeypatch.setattr(scanners, "_run",
                        _fake_run(write=_osv_report(1), rc=2, stderr="boom: bad flag"))
    r = scanners.run_osv(ROOT)
    assert r.status == "failed"
    assert len(r.findings) == 1
    assert "osv-scanner exited 2" in r.detail


def test_osv_no_lockfile_is_not_applicable(monkeypatch, tmp_path):
    r = scanners.run_osv(tmp_path)
    assert r.status == "not_applicable"
    assert r.status_string().startswith("not-applicable:")


def test_trivy_nonzero_exit_with_valid_report_is_failed_with_findings(monkeypatch):
    report = json.dumps({"Results": [{"Target": "package-lock.json", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2026-0001", "PkgName": "lodash", "InstalledVersion": "4.17.20",
         "FixedVersion": "4.17.21", "Severity": "HIGH", "Title": "t", "CVSS": {}}]}]})
    monkeypatch.setattr(scanners, "_run",
                        _fake_run(write=report, rc=2, stderr="fatal: something broke"))
    r = scanners.run_trivy(ROOT)
    assert r.status == "failed"
    assert len(r.findings) == 1
    assert "trivy exited 2" in r.detail


# --- Transient detection + backoff ------------------------------------------
def test_is_transient_network():
    assert _is_transient_network("connection refused")
    assert _is_transient_network("Post https://api.osv.dev/v1/querybatch: proxyconnect tcp: connection refused")
    assert _is_transient_network("max retries exceeded: attempt 4: request failed")
    assert _is_transient_network("TLS handshake timeout")
    assert _is_transient_network("failed to download trivy.db: 503 Service Unavailable")
    assert not _is_transient_network("Scanning dir\nEnd status: ok")
    assert not _is_transient_network("invalid argument: unknown flag")
    assert not _is_transient_network("")


def test_backoff_delay_grows_with_jitter():
    d0 = _backoff_delay(0)
    d1 = _backoff_delay(1)
    assert 2.0 <= d0 < 2.5, d0
    assert 4.0 <= d1 < 4.5, d1


def test_retry_loop_transient_then_success():
    attempts = {"n": 0}

    def attempt(idx):
        attempts["n"] += 1
        if idx == 0:
            return _Attempt(error="no report produced", stderr="connection reset by peer")
        return _Attempt(data={"ok": True}, error=None, stderr="")

    sleeps = []
    att, retries = _retry_loop(attempt, sleep_fn=lambda s: sleeps.append(s))
    assert att.error is None and att.data == {"ok": True}
    assert retries == 1 and len(sleeps) == 1 and 2.0 <= sleeps[0] < 2.5


def test_retry_loop_persistent_transient_failure_hits_limit():
    calls = {"n": 0}

    def attempt(idx):
        calls["n"] += 1
        return _Attempt(error="no report produced", stderr="connection refused")

    sleeps = []
    att, retries = _retry_loop(attempt, sleep_fn=lambda s: sleeps.append(s))
    assert att.error == "no report produced"
    assert calls["n"] == 3 and retries == 2
    assert len(sleeps) == 2 and 2.0 <= sleeps[0] < 2.5 and 4.0 <= sleeps[1] < 4.5


def test_retry_loop_no_retry_for_non_transient():
    calls = {"n": 0}

    def attempt(idx):
        calls["n"] += 1
        return _Attempt(error="trivy exited 2", stderr="invalid argument: unknown flag")

    att, retries = _retry_loop(attempt, sleep_fn=lambda s: (_ for _ in ()).throw(AssertionError("must not sleep")))
    assert calls["n"] == 1 and retries == 0 and att.error == "trivy exited 2"


def test_retry_loop_timeout_never_retried():
    calls = {"n": 0}

    def attempt(idx):
        calls["n"] += 1
        return _Attempt(error="timeout", stderr="")

    att, retries = _retry_loop(attempt)
    assert calls["n"] == 1 and att.error == "timeout"


def test_retry_loop_deadline_blocks_retry():
    def attempt(idx):
        return _Attempt(error="no report produced", stderr="")

    att, retries = _retry_loop(attempt, deadline=time.monotonic() - 1)
    assert att.error == "timeout" and retries == 0


# --- Pre-flight --------------------------------------------------------------
# The /tmp tmpfs is 512 MB against the 500 MB pre-flight floor, so a
# REAL disk_usage() on a tmp_path (pytest puts tmp_path under /tmp)
# is load-dependent in the full suite: pytest scratch alone can push
# free space below the floor and make a fallback choice fail
# spuriously. The tests below therefore fake shutil.disk_usage for
# paths under tmp_path (spacious, unless listed in `full`), while
# delegating every other path to the real call. The product floor
# (500 MB) and the fail-closed behaviour are untouched, and the
# floor itself stays pinned by test_preflight_min_tmp_mb_resolution.


class _SpaciousUsage:
    total = 10 ** 12
    used = 10 ** 9
    free = 10 ** 12 - 10 ** 9  # ~1 TB free — far above the 500 MB floor


class _FullUsage:
    total = 10 ** 9
    used = 10 ** 9
    free = 1024  # 1 KB free — far below the 500 MB floor


def _fake_disk_usage(monkeypatch, tmp_path, full_paths=()):
    """Fake shutil.disk_usage for tmp_path and everything under it.

    Paths in `full_paths` report ~1 KB free; every other path under
    tmp_path reports ~1 TB free. Paths outside tmp_path use the real
    disk_usage. Note the fallback <tmp_path>/.vulnora/tmp is a
    subpath of tmp_path, so it must be faked too — faking only the
    TMPDIR path (as the old insufficient-space test did) still left
    the fallback on the real, nearly-full /tmp tmpfs."""
    real_disk_usage = shutil.disk_usage
    full = {Path(p) for p in full_paths}

    def fake(p):
        pp = Path(p)
        if pp == tmp_path or tmp_path in pp.parents:
            return _FullUsage() if pp in full else _SpaciousUsage()
        return real_disk_usage(p)

    monkeypatch.setattr(shutil, "disk_usage", fake)


def test_preflight_valid_tmpdir(monkeypatch, tmp_path):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    _fake_disk_usage(monkeypatch, tmp_path)
    choice, err = choose_temp_dir(tmp_path)
    assert err == "" and choice is not None
    assert choice.path == tmp_path and choice.source == "TMPDIR"


def test_preflight_missing_tmpdir_uses_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("TMPDIR", "/proc/definitely-not-a-real-dir/tmp")
    _fake_disk_usage(monkeypatch, tmp_path)
    choice, err = choose_temp_dir(tmp_path)
    assert err == "" and choice is not None
    assert choice.source.startswith("fallback")
    assert choice.path == tmp_path / ".vulnora" / "tmp"


def test_preflight_tmpdir_is_a_file_uses_fallback(monkeypatch, tmp_path):
    f = tmp_path / "not-a-dir"
    f.write_text("x")
    monkeypatch.setenv("TMPDIR", str(f))
    _fake_disk_usage(monkeypatch, tmp_path)
    choice, err = choose_temp_dir(tmp_path)
    assert err == "" and choice is not None
    assert choice.source.startswith("fallback")


def test_preflight_unwritable_tmpdir_uses_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    _fake_disk_usage(monkeypatch, tmp_path)

    def fake_probe(p):
        if p == tmp_path:
            return False
        p.mkdir(parents=True, exist_ok=True)  # the real probe creates the dir
        return True

    monkeypatch.setattr(scanners, "_probe_dir_writable", fake_probe)
    choice, err = choose_temp_dir(tmp_path)
    assert err == "" and choice is not None
    assert choice.source.startswith("fallback")


def test_preflight_insufficient_space_uses_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    # Only the system TMPDIR looks full; the fallback is genuinely fine.
    _fake_disk_usage(monkeypatch, tmp_path, full_paths=(tmp_path,))
    choice, err = choose_temp_dir(tmp_path)
    assert err == "" and choice is not None
    assert choice.source.startswith("fallback")


def test_preflight_both_dirs_full_fails_closed(monkeypatch, tmp_path):
    """Fail-closed regression pin: with a faked full disk on BOTH
    candidates (TMPDIR and the repo-local fallback), choose_temp_dir
    must return (None, reason) — never silently pick a full dir."""
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    _fake_disk_usage(monkeypatch, tmp_path,
                     full_paths=(tmp_path, tmp_path / ".vulnora" / "tmp"))
    choice, err = choose_temp_dir(tmp_path)
    assert choice is None and "no usable temporary directory" in err
    assert "TMPDIR" in err and "fallback" in err


def test_preflight_both_dirs_unusable(monkeypatch, tmp_path):
    monkeypatch.setenv("TMPDIR", "/proc/definitely-not-a-real-dir/tmp")
    # Fallback under /proc cannot be created either.
    choice, err = choose_temp_dir(Path("/proc/definitely-not-a-real-dir"))
    assert choice is None and "no usable temporary directory" in err
    assert "TMPDIR" in err and "fallback" in err


def test_preflight_min_tmp_mb_resolution(monkeypatch):
    monkeypatch.delenv("VULNORA_MIN_TMP_MB", raising=False)
    assert resolve_min_tmp_mb() == 500
    assert resolve_min_tmp_mb(100) == 100
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "50")
    assert resolve_min_tmp_mb() == 50
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "bogus")
    assert resolve_min_tmp_mb() == 500


def test_missing_binary_does_not_abort_assessment(monkeypatch):
    monkeypatch.setattr(scanners, "resolve_tool",
                        lambda name: None if name == "gitleaks" else "/bin/true")
    monkeypatch.setattr(scanners, "run_semgrep", _ok_runner("semgrep", [_finding("r1", scanner="semgrep")]))
    monkeypatch.setattr(scanners, "run_trivy", _ok_runner("trivy", [_finding("CVE-1", scanner="trivy")]))
    monkeypatch.setattr(scanners, "run_osv", _ok_runner("osv-scanner", [_finding("CVE-2", scanner="osv-scanner")]))
    results = run_all_scanners(ROOT, RULES, max_workers=4)
    assert results["gitleaks"].status == "unavailable"
    assert results["gitleaks"].findings == []
    assert results["semgrep"].status == "ok" and len(results["semgrep"].findings) == 1
    assert results["trivy"].status == "ok" and results["osv-scanner"].status == "ok"


# --- Timeout: real process termination --------------------------------------
def test_run_kills_scanner_and_its_child_on_timeout(tmp_path):
    script = tmp_path / "sleeper.py"
    script.write_text(SLEEPER_SCRIPT)
    pidfile = tmp_path / "pids.txt"
    start = time.monotonic()
    rc, _so, _se = scanners._run([sys.executable, str(script), str(pidfile)], timeout=1)
    elapsed = time.monotonic() - start
    assert rc == -1, f"expected timeout return code -1, got {rc}"
    assert elapsed < 8, f"timeout path took too long: {elapsed:.1f}s"
    assert pidfile.exists()
    parent_pid, child_pid = (int(x) for x in pidfile.read_text().split())
    assert _wait_pid_gone(parent_pid), f"sleeper process {parent_pid} still alive after timeout"
    assert _wait_pid_gone(child_pid), f"sleeper child {child_pid} still alive after timeout"


def test_terminate_tracked_processes_kills_registered_group(tmp_path):
    script = tmp_path / "sleeper.py"
    script.write_text(SLEEPER_SCRIPT)
    pidfile = tmp_path / "pids.txt"
    proc = subprocess.Popen([sys.executable, str(script), str(pidfile)],
                            start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    scanners._register_proc(proc)
    try:
        time.sleep(0.5)  # let the sleeper spawn its child and write the pidfile
        assert pidfile.exists()
        killed = terminate_tracked_processes()
        assert proc.pid in killed
        assert proc.poll() is not None, "process was not reaped"
        parent_pid, child_pid = (int(x) for x in pidfile.read_text().split())
        assert _wait_pid_gone(parent_pid)
        assert _wait_pid_gone(child_pid)
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def test_cumulative_deadline_terminates_slow_scanner_and_preserves_others(tmp_path, monkeypatch):
    script = tmp_path / "sleeper.py"
    script.write_text(SLEEPER_SCRIPT)
    pidfile = tmp_path / "pids.txt"

    def slow_gitleaks(root, tmpdir=None, deadline=None):
        rc, _so, _se = scanners._run([sys.executable, str(script), str(pidfile)],
                                     timeout=120, deadline=deadline, tmpdir=tmpdir)
        # Same rule as the real runners: a process killed by the deadline
        # path's SIGTERM/SIGKILL (rc -15/-9) is a timeout, not an "ok".
        err = scanners._classify_returncode(rc, deadline)
        if err == "timeout":
            return ScannerResult(status="timeout", detail="gitleaks timed out")
        if err is not None:
            return ScannerResult(status="failed", detail=err)
        return ScannerResult(status="ok")

    monkeypatch.setattr(scanners, "run_gitleaks", slow_gitleaks)
    monkeypatch.setattr(scanners, "run_semgrep",
                        _ok_runner("semgrep", [_finding("r1", scanner="semgrep")]))
    monkeypatch.setattr(scanners, "run_trivy", _ok_runner("trivy"))
    monkeypatch.setattr(scanners, "run_osv", _ok_runner("osv-scanner"))
    start = time.monotonic()
    results = run_all_scanners(ROOT, RULES, max_workers=4, total_timeout=1)
    elapsed = time.monotonic() - start
    assert elapsed < 20, f"cumulative deadline did not bound the scan: {elapsed:.1f}s"
    assert results["gitleaks"].status == "timeout", results["gitleaks"]
    assert len(results["semgrep"].findings) == 1, "completed scanners' findings must be preserved"
    assert results["trivy"].status == "ok" and results["osv-scanner"].status == "ok"
    assert pidfile.exists()
    parent_pid, child_pid = (int(x) for x in pidfile.read_text().split())
    assert _wait_pid_gone(parent_pid), "slow scanner process still alive after cumulative deadline"
    assert _wait_pid_gone(child_pid), "slow scanner child still alive after cumulative deadline"


def test_cumulative_timeout_forces_timeout_status(monkeypatch):
    """§2 (review): a runner that returns `ok` AFTER the cumulative
    deadline expired must not be trusted — the late result is forced
    to `timeout` (findings dropped), so a follow-up apply_scan can
    never resolve on it."""
    def slow_ok(name):
        def _runner(*a, **k):
            time.sleep(3)
            return ScannerResult(status="ok", findings=[])
        return _runner

    monkeypatch.setattr(scanners, "run_gitleaks", slow_ok("gitleaks"))
    monkeypatch.setattr(scanners, "run_semgrep", slow_ok("semgrep"))
    monkeypatch.setattr(scanners, "run_trivy", slow_ok("trivy"))
    monkeypatch.setattr(scanners, "run_osv", slow_ok("osv-scanner"))
    results = run_all_scanners(ROOT, RULES, max_workers=4, total_timeout=1)
    for name in ("gitleaks", "semgrep", "trivy", "osv-scanner"):
        assert results[name].status == "timeout", (name, results[name])
        assert results[name].findings == []
        assert "deadline" in results[name].detail.lower()


def test_resolve_scan_timeout(monkeypatch):
    monkeypatch.delenv("VULNORA_SCAN_TIMEOUT", raising=False)
    assert resolve_scan_timeout() == 600
    assert resolve_scan_timeout(30) == 30
    assert resolve_scan_timeout(0) == 1
    assert resolve_scan_timeout(99999) == 3600
    monkeypatch.setenv("VULNORA_SCAN_TIMEOUT", "120")
    assert resolve_scan_timeout() == 120
    monkeypatch.setenv("VULNORA_SCAN_TIMEOUT", "bogus")
    assert resolve_scan_timeout() == 600


# --- CLI exit codes ------------------------------------------------------------
def _cli_results(failed=None):
    results = {
        "gitleaks": ScannerResult(findings=[_finding("jwt", scanner="gitleaks")], status="ok"),
        "semgrep": ScannerResult(findings=[_finding("r1", scanner="semgrep")], status="ok"),
        "trivy": ScannerResult(findings=[_finding("CVE-1", scanner="trivy")], status="ok"),
        "osv-scanner": ScannerResult(findings=[_finding("CVE-2", scanner="osv-scanner")], status="ok"),
        "vulnora-check": ScannerResult(findings=[_finding("VULNORA-NEXTJS-003", scanner="vulnora-check")], status="ok"),
    }
    for name in (failed or []):
        results[name] = ScannerResult(findings=[], status="failed",
                                      detail=f"{name} simulated failure")
    return results


def _run_cli(monkeypatch, tmp_path, results=None, argv_extra=None, preflight_ok=True):
    import vulnora_cli.__main__ as cli_main

    # The /tmp tmpfs is 512 MB against a 500 MB pre-flight floor: a
    # long test session accumulates enough pytest scratch that the
    # floor trips spuriously (rc 2, "only 499 MB free"). The
    # established mitigation is VULNORA_MIN_TMP_MB=10 for tests that
    # run the real cmd_scan pre-flight; the floor itself is pinned by
    # test_preflight_min_tmp_mb_resolution, not by these tests.
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    if not preflight_ok:
        monkeypatch.setattr(cli_main, "choose_temp_dir", lambda root: (None, "no usable temp dir"))
    monkeypatch.setattr(cli_main, "run_all_scanners",
                        lambda *a, **k: dict(results if results is not None else _cli_results()))
    return cli_main, cli_main.main(["scan", str(tmp_path)] + (argv_extra or []))


def test_cli_exit_0_all_ok(monkeypatch, tmp_path, capsys):
    cli_main, rc = _run_cli(monkeypatch, tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "scanners failed" not in out  # (the isolation warning still contains "WARNING")
    assert "PARTIAL" not in out
    assert (tmp_path / ".vulnora" / "assessments").glob("*.json")
    # Phase 9: the CLI prints the live sandbox probe result instead of
    # the unconditional warning (the warning survives only when the
    # sandbox is unavailable or unsafe mode is on).
    assert "Scanner isolation: bubblewrap sandbox active" in out


def test_cli_exit_3_scanner_failure(monkeypatch, tmp_path, capsys):
    cli_main, rc = _run_cli(monkeypatch, tmp_path, results=_cli_results(failed=["trivy", "osv-scanner"]))
    assert rc == 3
    out = capsys.readouterr().out
    assert "WARNING: 2 of 5 scanners failed. Results are incomplete. Review scanner_status." in out
    assert "PARTIAL" in out
    # The assessment is still written, with the successful scanners' findings.
    files = list((tmp_path / ".vulnora" / "assessments").glob("*.json"))
    assert len(files) == 1
    data = json.loads(files[0].read_text())
    assert data["summary"]["total"] == 3
    assert data["scanner_status"]["trivy"].startswith("error:")
    assert data["incomplete_scanners"] == ["trivy", "osv-scanner"]
    assert data["scanner_details"]["trivy"]["status"] == "failed"


def test_cli_exit_2_preflight_failure(monkeypatch, tmp_path, capsys):
    cli_main, rc = _run_cli(monkeypatch, tmp_path, preflight_ok=False)
    assert rc == 2
    assert "unusable scan environment" in capsys.readouterr().err
    assert not (tmp_path / ".vulnora" / "assessments").exists()


def test_cli_no_fail_on_error_restores_exit_0(monkeypatch, tmp_path, capsys):
    cli_main, rc = _run_cli(monkeypatch, tmp_path, results=_cli_results(failed=["gitleaks"]),
                            argv_extra=["--no-fail-on-error"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "WARNING: 1 of 5 scanners failed" in out, "the warning must still be shown"
    files = list((tmp_path / ".vulnora" / "assessments").glob("*.json"))
    assert len(files) == 1


def test_cli_unavailable_scanner_counts_as_incomplete(monkeypatch, tmp_path):
    results = _cli_results()
    results["gitleaks"] = ScannerResult(status="unavailable", detail="gitleaks binary not found")
    cli_main, rc = _run_cli(monkeypatch, tmp_path, results=results)
    assert rc == 3


def test_cli_not_applicable_does_not_fail(monkeypatch, tmp_path):
    results = _cli_results()
    results["osv-scanner"] = ScannerResult(status="not_applicable",
                                           detail="no lockfile found (osv-scanner needs a lockfile)")
    cli_main, rc = _run_cli(monkeypatch, tmp_path, results=results)
    assert rc == 0


# --- Server: exit code 3 handling ------------------------------------------------
def _server_app():
    sys.path.insert(0, str(REPO / "server"))
    import app as server_app
    return server_app


def _fake_completed(returncode, stdout="", stderr=""):
    class R:
        pass
    r = R()
    r.returncode = returncode
    r.stdout = stdout
    r.stderr = stderr
    return r


def _write_assessment(target, aid="a" * 12, statuses=None, incomplete=None):
    from vulnora_cli.normalize import Finding as _F
    f = _F.new(title="t", description="d", category="dependency",
               severity=Severity.high, confidence=Confidence.single_source,
               source_scanner="gitleaks", rule_id="jwt", asset="x",
               provenance=Provenance.deterministic)
    data = {"id": aid, "project": str(target), "project_name": target.name,
            "target": str(target), "created_at": "2026-01-01",
            "discovery": {}, "scanner_status": statuses or {"gitleaks": "ok"},
            "incomplete_scanners": ["trivy"] if incomplete is None else incomplete,
            "findings": [f.model_dump(mode="json")],
            "summary": {"total": 1, "by_severity": {"critical": 0, "high": 1,
                        "medium": 0, "low": 0, "info": 0}, "by_scanner": {"gitleaks": 1}}}
    d = target / ".vulnora" / "assessments"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{aid}.json").write_text(json.dumps(data))
    return data


def _run_job_to_completion(server_app, target: Path) -> dict:
    """Run one scan job synchronously in the test thread and return
    the finished job dict.

    Phase 8 Milestone 3: POST /api/scans is async now (202 + job
    id), so these tests drive the job worker directly instead of
    calling the old synchronous run_scan — the exit-code mapping
    (0 = completed, 3 = partial, other = failed, timeout = failed)
    is what is being pinned here, and it lives in _run_scan_job."""
    # Phase 9: _run_scan_job re-validates the target against the
    # default-deny scan roots before executing. These tests drive the job
    # worker directly, so permit exactly this target for the duration.
    import os as _os
    _old_roots = _os.environ.get("VULNORA_SCAN_ROOTS")
    _os.environ["VULNORA_SCAN_ROOTS"] = str(target)
    try:
        job = server_app.scan_jobs.JOBS.create(str(target))
        server_app._run_scan_job(job["id"], str(target))
    finally:
        if _old_roots is None:
            del _os.environ["VULNORA_SCAN_ROOTS"]
        else:
            _os.environ["VULNORA_SCAN_ROOTS"] = _old_roots
    finished = server_app.scan_jobs.JOBS.get(job["id"])
    assert finished is not None
    return finished


def test_server_exit_3_returns_partial_assessment(monkeypatch, tmp_path):
    server_app = _server_app()
    saved = {}

    def fake_save(data):
        saved["data"] = data
        return {"status": "ok", "mode": "projection-only"}

    monkeypatch.setattr(server_app.store, "save_assessment", fake_save)

    def fake_streaming(target, line_cb, job_id=None):
        _write_assessment(tmp_path)  # the CLI "writes" this during the run
        return 3, "WARNING: 1 of 5 scanners failed", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", fake_streaming)
    job = _run_job_to_completion(server_app, tmp_path)
    assert job["status"] == "partial"
    assert job["partial"] is True
    assert job["incomplete_scanners"] == ["trivy"]
    assert job["scanner_status"] == {"gitleaks": "ok"}
    assert job["summary"]["total"] == 1
    assert saved["data"]["id"] == "a" * 12


def test_server_exit_0_is_not_partial(monkeypatch, tmp_path):
    server_app = _server_app()
    monkeypatch.setattr(server_app.store, "save_assessment",
                        lambda data: {"status": "ok", "mode": "projection-only"})

    def fake_streaming(target, line_cb, job_id=None):
        _write_assessment(tmp_path, statuses={"gitleaks": "ok"}, incomplete=[])
        return 0, "Assessment ok", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", fake_streaming)
    job = _run_job_to_completion(server_app, tmp_path)
    assert job["status"] == "completed"
    assert job["partial"] is False
    assert job["incomplete_scanners"] == []


def test_server_exit_2_fails_job(monkeypatch, tmp_path):
    """Phase 8 Milestone 3: exit 2 used to be a synchronous 500. The
    async endpoint returns 202 and the failure is reported on the
    job — no assessment is produced or imported."""
    server_app = _server_app()
    monkeypatch.setattr(server_app, "_run_cli_streaming",
                        lambda *a, **k: (2, "", "error: unusable scan environment", False, False))
    job = _run_job_to_completion(server_app, tmp_path)
    assert job["status"] == "failed"
    assert "unusable scan environment" in (job["error"] or "")
    assert job["assessment_id"] is None
    assert job["summary"] is None


def test_server_scan_timeout_fails_job(monkeypatch, tmp_path):
    """Phase 8 Milestone 3: a scan timeout used to be a synchronous
    504. The async endpoint returns 202 and the timeout is reported
    on the job."""
    server_app = _server_app()
    monkeypatch.setattr(server_app, "_run_cli_streaming",
                        lambda *a, **k: (None, "", "", True, False))
    job = _run_job_to_completion(server_app, tmp_path)
    assert job["status"] == "failed"
    assert "timed out" in (job["error"] or "")
    assert job["assessment_id"] is None


def test_server_cli_streaming_timeout_kills_process_group(monkeypatch, tmp_path):
    """The real _run_cli_streaming timeout path: with a 50 ms budget
    the real CLI (Python startup alone exceeds it) is terminated as
    a process group and the run reports timed_out — no hang, no
    orphaned scanner tree left running."""
    server_app = _server_app()
    # The child CLI inherits this process's env: lower the pre-flight
    # floor the same way other tests do, so a nearly-full /tmp tmpfs
    # cannot turn this timeout test into a fast exit-2 instead.
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setattr(server_app, "_SCAN_TIMEOUT_S", 0.05)
    rc, stdout, stderr, timed_out, cancelled = server_app._run_cli_streaming(
        tmp_path, lambda line: None)
    assert timed_out is True
    assert cancelled is False
    # Phase 9: the timeout path now returns the real returncode — the
    # CLI died from the SIGTERM group kill (-15), not None.
    assert rc == -15


# --- Phase 9 review fixes (M2, M3, L2, L3) ---------------------------------

def _procs_with_arg(needle: str) -> list[str]:
    """Pids of live processes whose argv contains `needle` (best
    effort, /proc scan). Used to prove a killed scanner left no
    orphan behind."""
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            argv = (proc / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if any(needle.encode() in a for a in argv):
            found.append(proc.name)
    return found


def test_run_kills_spewing_scanner_at_output_cap(monkeypatch, tmp_path):
    """Phase 9, M2: a scanner printing 300 MB to stdout used to be
    fully buffered by communicate() before any length check ran
    (reviewer reproduction: peak RSS 920 MB, rc=-3). _run now reads
    incrementally and kills the process group once the cap is
    passed, so retained output stays bounded.

    The cap is lowered to 1 MB for speed; what is asserted is prompt
    termination (the spewer never reaches its clean-exit marker),
    the -3/truncated contract, and no orphaned spewer process.
    Peak RSS is not asserted in-process (the retained buffer is
    capped by construction at STDOUT_CAP characters)."""
    monkeypatch.setattr(scanners, "STDOUT_CAP", 1_000_000)
    script = tmp_path / "spewer.py"
    script.write_text(SPEW_SCRIPT)
    marker = tmp_path / "clean-exit.txt"
    start = time.monotonic()
    rc, out, err = scanners._run(
        [sys.executable, str(script), str(marker)], timeout=60)
    elapsed = time.monotonic() - start
    assert rc == -3, f"expected over-cap return code -3, got {rc}"
    assert err == "output too large, truncated"
    assert len(out) == 1_000_000, f"retained output must be capped, got {len(out)}"
    assert not marker.exists(), \
        "spewer ran to clean exit — it was not killed at the cap"
    assert elapsed < 20, f"spewer was not killed promptly: {elapsed:.1f}s"
    assert _procs_with_arg(str(script)) == [], "orphaned spewer process left running"


def test_cpu_limit_kills_burning_scanner(monkeypatch):
    """Optional Phase 9 verification: the prlimit CPU limit
    (600/660 s in production) is exercised here with a SHORTENED
    limit (1 s soft / 2 s hard) through _run, proving the mechanism
    kills a CPU-burning scanner instead of letting it run to the
    per-scanner timeout."""
    if not shutil.which("prlimit"):
        pytest.skip("prlimit not available on this machine")
    monkeypatch.setattr(scanners, "_PRLIMIT_PREFIX",
                        ["prlimit", "--cpu=1:2", "--"])
    start = time.monotonic()
    rc, _so, _se = scanners._run(
        [sys.executable, "-c", "while True: pass"], timeout=30)
    elapsed = time.monotonic() - start
    assert rc in (-24, -9), f"expected SIGXCPU/SIGKILL kill, got rc={rc}"
    assert elapsed < 10, f"CPU limit did not kill promptly: {elapsed:.1f}s"


def test_semgrep_path_fallback_not_executed(monkeypatch, tmp_path):
    """Phase 9, M3: with no semgrep in the trusted locations
    (resolve_tool returns None) and a fake semgrep first on PATH,
    run_semgrep must NOT execute it — it returns unavailable. The
    old shutil.which("semgrep") fallback executed the PATH binary
    after a check that said nothing about it."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake = fake_bin / "semgrep"
    marker = tmp_path / "marker.txt"
    fake.write_text(f"#!/bin/sh\ntouch {marker}\n")
    fake.chmod(0o755)
    monkeypatch.setattr(scanners, "resolve_tool", lambda name: None)
    monkeypatch.setenv("PATH", str(fake_bin) + os.pathsep +
                       os.environ.get("PATH", ""))
    r = scanners.run_semgrep(ROOT, RULES)
    assert r.status == "unavailable"
    assert not marker.exists(), "fake semgrep on PATH was executed"


def test_osv_broken_sandbox_reports_unavailable_not_not_applicable(tmp_path):
    """Phase 9, L2: with a broken sandbox and no lockfile, OSV must
    report unavailable — the sandbox gate runs before the lockfile
    check, as in the other three runners. (Without a sandbox at all,
    the same root is still not_applicable — see
    test_osv_no_lockfile_is_not_applicable.)"""
    sb = Sandbox.for_root(tmp_path / "no-such-dir")
    assert not sb.available, "expected a broken sandbox for a missing root"
    with scanners.sandbox_scope(sb):
        r = scanners.run_osv(tmp_path)
    assert r.status == "unavailable"
    assert "sandbox unavailable" in r.detail


def test_strip_proxy_userinfo():
    """Phase 9, L3 (unit): proxy URLs keep scheme/host/port/path,
    lose only the userinfo; unparseable values are dropped (None)."""
    f = scanners._strip_proxy_userinfo
    assert f("http://user:pass@proxy.example:8080") == "http://proxy.example:8080"
    assert f("http://user@proxy.example:8080") == "http://proxy.example:8080"
    assert f("https://proxy.example:3128") == "https://proxy.example:3128"
    assert f("http://proxy.example") == "http://proxy.example"
    assert f("http://user:pass@proxy.example:8080/path?q=1") == \
        "http://proxy.example:8080/path?q=1"
    assert f("socks5://u:p@[::1]:1080") == "socks5://[::1]:1080"
    assert f("proxy.example:8080") == "proxy.example:8080"  # schemeless: unchanged
    assert f("http:///no-host") is None


def _proxy_env(monkeypatch):
    """Proxy vars with embedded credentials, plus a marker API token
    that must never reach a scanner child."""
    monkeypatch.setenv("HTTP_PROXY", "http://proxy-user:proxy-password@proxy.example:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy-user:proxy-password@proxy.example:3128")
    monkeypatch.setenv("http_proxy", "http://proxy-user:proxy-password@proxy.example:8080")
    monkeypatch.setenv("https_proxy", "http://proxy-user:proxy-password@proxy.example:3128")
    monkeypatch.setenv("ALL_PROXY", "socks5://proxy-user:proxy-password@proxy.example:1080")
    monkeypatch.setenv("all_proxy", "socks5://proxy-user:proxy-password@proxy.example:1080")
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1")
    monkeypatch.setenv("no_proxy", "localhost,127.0.0.1")
    monkeypatch.setenv("VULNORA_API_TOKEN", "marker-api-token-value")


def _env_dict(output: str) -> dict:
    env = {}
    for line in output.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    return env


def test_unsafe_mode_proxy_credentials_stripped(monkeypatch):
    """Phase 9, L3: in unsandboxed (unsafe) mode the scanner env
    still gets working proxy URLs — but with userinfo stripped — and
    the API token stays absent."""
    monkeypatch.setenv("VULNORA_UNSAFE_NO_SANDBOX", "1")
    _proxy_env(monkeypatch)
    rc, out, _err = scanners._run(["env"], timeout=30)
    assert rc == 0, f"env run failed: {out}"
    env = _env_dict(out)
    assert env.get("HTTP_PROXY") == "http://proxy.example:8080"
    assert env.get("HTTPS_PROXY") == "http://proxy.example:3128"
    assert env.get("ALL_PROXY") == "socks5://proxy.example:1080"
    # NO_PROXY is a host list, never a URL: passed through unchanged.
    assert env.get("NO_PROXY") == "localhost,127.0.0.1"
    assert "proxy-user" not in out and "proxy-password" not in out
    assert "VULNORA_API_TOKEN" not in out
    assert "marker-api-token-value" not in out


def test_sandboxed_mode_gets_no_proxy_vars(monkeypatch, tmp_path):
    """Phase 9, L3 (unchanged behaviour): a sandboxed scanner gets
    no proxy variables at all (bwrap --clearenv + allow-list), and
    the API token stays absent."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("print('hello')\n")
    sb = Sandbox.for_root(project)
    if not sb.available:
        pytest.skip(f"sandbox unavailable on this machine: {sb.reason}")
    _proxy_env(monkeypatch)
    with scanners.sandbox_scope(sb):
        rc, out, _err = scanners._run(["env"], timeout=30)
    assert rc == 0, f"env run failed: {out}"
    env = _env_dict(out)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
              "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        assert k not in env, f"sandboxed scanner saw {k}"
    assert "proxy-user" not in out and "proxy-password" not in out
    assert "VULNORA_API_TOKEN" not in out
    assert "marker-api-token-value" not in out
