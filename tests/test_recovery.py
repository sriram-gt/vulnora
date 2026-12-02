"""Phase 4 tests: corrupt-history recovery (C2 / §5.2 / §14c).

Covers the per-disposition x recoverability matrix, unrecovered
findings counting, acknowledge-recovery refusals, and the CLI warning
+ assessment JSON surfacing. No real secrets are used.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import history as history_mod
from vulnora_cli.history import (
    acquire_history_lock, acknowledge_recovery, apply_scan,
    compute_checksum, load_history, new_history, project_id_for,
    recover_history, save_history,
)
from vulnora_cli.normalize import (
    Confidence, Finding, Provenance, Severity,
)
from vulnora_cli.scanners import STATUS_OK, ScannerResult
from vulnora_cli import __main__ as main_mod

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"
ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner"}


@contextmanager
def fixture_copy(tmp_path: Path):
    """Copy of the vulnerable fixture, removed on exit (see
    test_history.py: /tmp headroom above the 500 MB pre-flight floor
    is only ~12 MB). Excludes path-bound identity state
    (.vulnora/history.json, state.json, history.lock) — see
    test_history.py fixture_copy; assessments/ and cache/ are kept."""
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


def make_finding(rule="RULE-1", asset="app/a.ts", scanner="semgrep",
                 line=10, disposition="open"):
    from vulnora_cli.normalize import Evidence
    f = Finding.new(
        title=f"{rule} in {asset}", description="test finding",
        category="test", severity=Severity.high,
        confidence=Confidence.single_source, source_scanner=scanner,
        rule_id=rule, asset=asset,
        evidence=[Evidence(file=asset, line=line, excerpt="x",
                           scanner_rule_id=rule)],
        provenance=Provenance.deterministic)
    f.status = disposition
    f.disposition = disposition
    return f


def write_assessment(root: Path, aid: str, created_at: str,
                     findings=None, resolved=None) -> None:
    d = root / ".vulnora" / "assessments"
    d.mkdir(parents=True, exist_ok=True)
    data = {"id": aid, "created_at": created_at,
            "findings": [f.model_dump(mode="json") for f in (findings or [])],
            "resolved": [f.model_dump(mode="json") for f in (resolved or [])]}
    (d / f"{aid}.json").write_text(json.dumps(data))


def write_corrupt_history(root: Path, content: str) -> None:
    d = root / ".vulnora"
    d.mkdir(parents=True, exist_ok=True)
    (d / "history.json").write_text(content)


def corrupt_history_with_finding(root: Path, fid: str) -> None:
    """A checksum-invalid history.json whose findings object contains fid."""
    history = new_history(project_id_for(root))
    history["findings"][fid] = {
        "first_seen": "2026-01-01T00:00:00+00:00",
        "last_seen": "2026-01-01T00:00:00+00:00", "lifecycle": "existing",
        "disposition": "acknowledged", "disposition_unrecoverable": False,
        "disposition_updated_at": None, "last_assessment_id": "111111111111",
        "resolved_at": None, "reappeared_count": 0, "coverage_gap": False,
        "possible_previous_id": None, "scanner": "semgrep",
        "sources": ["semgrep"], "rule_id": "RULE-1", "asset": "app/a.ts",
        "severity": "high", "title": "lost finding"}
    history["checksum"] = "0" * 64  # deliberately wrong
    (root / ".vulnora" / "history.json").parent.mkdir(parents=True, exist_ok=True)
    (root / ".vulnora" / "history.json").write_text(json.dumps(history))


def read_history(root: Path) -> dict:
    with acquire_history_lock(root):
        history, status = load_history(root)
    assert status == "ok", status
    return history


def run_scan(root: Path, findings, aid="aabbccddeeff"):
    return apply_scan(root, project_id_for(root), aid, findings,
                      {n: ScannerResult(status=STATUS_OK) for n in ALL_SCANNERS},
                      set(ALL_SCANNERS), None)


# --- Recoverable dispositions (matrix) ---------------------------------------
@pytest.mark.parametrize("disposition", ["acknowledged", "false-positive", "resolved"])
def test_recoverable_disposition_restored_verbatim(tmp_path, disposition):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding(disposition=disposition)
    write_assessment(root, "111111111111", "2026-11-01T00:00:00+00:00", [f])
    write_corrupt_history(root, "{not json")
    with acquire_history_lock(root):
        history, recovery = recover_history(
            root, project_id_for(root),
            history_mod.list_assessments(root))
    assert recovery["recovery_state"] == "recovered-partial"
    assert recovery["recovered_from"] == "111111111111"
    assert recovery["unrecoverable_dispositions"] == []
    assert recovery["unrecovered_findings"] == 0
    assert "NOT fully trustworthy" in recovery["warning"]
    assert "history.json.corrupt." in recovery["warning"]
    rec = history["findings"][f.id]
    assert rec["disposition"] == disposition  # restored verbatim
    assert rec["disposition_unrecoverable"] is False
    assert history["recovery_state"] == "recovered-partial"
    assert read_history(root)["findings"][f.id]["disposition"] == disposition
    # The corrupt file was preserved aside, never deleted.
    corrupt = list((root / ".vulnora").glob("history.json.corrupt.*"))
    assert len(corrupt) == 1
    assert not (root / ".vulnora" / "history.json").exists() is False


def test_unrecoverable_disposition_becomes_unknown(tmp_path):
    """A finding whose latest snapshot carries no usable disposition
    (appears only in a resolved array with a bare entry) becomes
    "unknown" — never silently "open"."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    bare = {"id": f.id, "rule_id": "RULE-1", "asset": "app/a.ts",
            "source_scanner": "semgrep", "severity": "high",
            "title": "RULE-1 in app/a.ts"}  # no status/disposition keys
    # The finding appears only in a resolved array, with a bare entry.
    d = root / ".vulnora" / "assessments"
    d.mkdir(parents=True, exist_ok=True)
    (d / "111111111111.json").write_text(json.dumps(
        {"id": "111111111111", "created_at": "2026-11-01T00:00:00+00:00",
         "findings": [], "resolved": [bare]}))
    write_corrupt_history(root, "{not json")
    with acquire_history_lock(root):
        history, recovery = recover_history(
            root, project_id_for(root),
            history_mod.list_assessments(root))
    assert recovery["unrecoverable_dispositions"] == [f.id]
    rec = history["findings"][f.id]
    assert rec["disposition"] == "unknown"
    assert rec["disposition_unrecoverable"] is True
    assert "unknown" in recovery["warning"]


def test_unrecovered_findings_counted(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    write_assessment(root, "111111111111", "2026-11-01T00:00:00+00:00", [f])
    # The corrupt file holds one extra finding id no snapshot contains.
    corrupt_history_with_finding(root, "deadbeefdeadbeef")
    with acquire_history_lock(root):
        _, recovery = recover_history(
            root, project_id_for(root),
            history_mod.list_assessments(root))
    assert recovery["unrecovered_findings"] == 1
    assert "deadbeefdeadbeef" not in read_history(root)["findings"]


def test_unparseable_corrupt_file_counts_zero_and_says_so(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    write_assessment(root, "111111111111", "2026-11-01T00:00:00+00:00", [f])
    write_corrupt_history(root, "\x00\x01\x02 not json at all {{{")
    with acquire_history_lock(root):
        _, recovery = recover_history(
            root, project_id_for(root),
            history_mod.list_assessments(root))
    assert recovery["unrecovered_findings"] == 0
    assert "could not be parsed" in recovery["warning"]


# --- apply_scan recovery path --------------------------------------------------
def test_checksum_invalid_history_triggers_recovery(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding(disposition="acknowledged")
    write_assessment(root, "111111111111", "2026-11-01T00:00:00+00:00", [f])
    history = new_history(project_id_for(root))
    history["checksum"] = "f" * 64  # valid JSON, wrong checksum
    (root / ".vulnora").mkdir(parents=True, exist_ok=True)
    (root / ".vulnora" / "history.json").write_text(json.dumps(history))
    out = run_scan(root, [make_finding(disposition="open")])
    assert out["recovery_happened"] is True
    assert out["history_recovery"]["recovery_state"] == "recovered-partial"
    assert out["history_recovery"]["recovered_from"] == "111111111111"
    assert out["findings"][0].disposition == "acknowledged"
    assert out["findings"][0].lifecycle == "existing"
    # Recovery is a first scan: nothing resolves.
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["warnings"]  # visible warning


def test_missing_history_is_normal_backfill_not_recovery(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    write_assessment(root, "111111111111", "2026-11-01T00:00:00+00:00", [f])
    out = run_scan(root, [make_finding()])
    assert out["recovery_happened"] is False
    assert out["history_recovery"] is None
    assert out["findings"][0].lifecycle == "existing"


def test_recovery_with_no_snapshots(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    write_corrupt_history(root, "{corrupt")
    with acquire_history_lock(root):
        history, recovery = recover_history(root, project_id_for(root), [])
    assert recovery["recovered_from"] == "none"
    assert history["findings"] == {}
    assert history["recovery_state"] == "recovered-partial"


# --- acknowledge-recovery ------------------------------------------------------
def _setup_unknown(tmp_path):
    """Project with one unrecoverable 'unknown' finding; returns (root, fid)."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    bare = {"id": f.id, "rule_id": "RULE-1", "asset": "app/a.ts",
            "source_scanner": "semgrep", "severity": "high",
            "title": "RULE-1 in app/a.ts"}
    d = root / ".vulnora" / "assessments"
    d.mkdir(parents=True, exist_ok=True)
    (d / "111111111111.json").write_text(json.dumps(
        {"id": "111111111111", "created_at": "2026-11-01T00:00:00+00:00",
         "findings": [], "resolved": [bare]}))
    write_corrupt_history(root, "{not json")
    out = run_scan(root, [make_finding()])
    assert out["findings"][0].disposition == "unknown"
    return root, f.id


def test_subsequent_scan_leaves_unknown_then_acknowledge_re_sets_it(tmp_path):
    root, fid = _setup_unknown(tmp_path)
    # A later scan leaves "unknown" untouched (never silently overwritten).
    out = run_scan(root, [make_finding()], aid="222222222222")
    assert out["findings"][0].disposition == "unknown"
    assert out["findings"][0].disposition_unrecoverable is True
    # Acknowledge: re-set it explicitly.
    record = acknowledge_recovery(root, fid, "false-positive")
    assert record["disposition"] == "false-positive"
    assert record["disposition_unrecoverable"] is False
    history = read_history(root)
    assert fid not in history["unrecoverable_dispositions"]
    assert len(history["recovery_acknowledgements"]) == 1
    ack = history["recovery_acknowledgements"][0]
    assert ack["finding_id"] == fid
    assert "false-positive" in ack["action"]
    assert ack["corrupt_file"] is not None
    assert ack["corrupt_file"].startswith("history.json.corrupt.")
    # The preserved corrupt file still exists — never deleted.
    assert list((root / ".vulnora").glob("history.json.corrupt.*"))
    # A later scan now mirrors the re-set disposition.
    out = run_scan(root, [make_finding()], aid="333333333333")
    assert out["findings"][0].disposition == "false-positive"


def test_acknowledge_recovery_refuses_non_unknown(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding()
    run_scan(root, [f])
    with pytest.raises(ValueError, match="not 'unknown'"):
        acknowledge_recovery(root, f.id, "acknowledged")


def test_acknowledge_recovery_refuses_unknown_ids_and_bad_input(tmp_path):
    root, fid = _setup_unknown(tmp_path)
    with pytest.raises(ValueError, match="not present"):
        acknowledge_recovery(root, "0123456789abcdef", "acknowledged")
    with pytest.raises(ValueError, match="16 hex"):
        acknowledge_recovery(root, "xyz", "acknowledged")
    with pytest.raises(ValueError, match="invalid status"):
        acknowledge_recovery(root, fid, "unknown")
    with pytest.raises(ValueError, match="no usable history"):
        acknowledge_recovery(tmp_path / "empty", fid, "acknowledged")


def test_acknowledge_recovery_cli(tmp_path, monkeypatch, capsys):
    root, fid = _setup_unknown(tmp_path)
    rc = main_mod.main(["history", "acknowledge-recovery",
                        "--project", str(root), "--finding", fid,
                        "--status", "acknowledged"])
    assert rc == 0
    assert "acknowledged" in capsys.readouterr().out
    assert read_history(root)["findings"][fid]["disposition"] == "acknowledged"
    # Error path: non-unknown finding -> exit 2 with a clear message.
    rc = main_mod.main(["history", "acknowledge-recovery",
                        "--project", str(root), "--finding", fid,
                        "--status", "open"])
    assert rc == 2
    assert "not 'unknown'" in capsys.readouterr().err


def test_history_help_states_patch_is_ordinary_path(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        main_mod.main(["history", "acknowledge-recovery", "--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "PATCH is the ordinary disposition write path" in out
    assert "not a general status-management command" in out


# --- End-to-end: recovery warning in CLI output + assessment JSON -------------
def test_recovery_warning_in_cli_output_and_assessment(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path) as copy:
        _assert_real_scan_exit(main_mod.main(["scan", str(copy)]), copy)  # establish history
        (copy / ".vulnora" / "history.json").write_text("{corrupt")
        capsys.readouterr()
        _assert_real_scan_exit(main_mod.main(["scan", str(copy)]), copy)
        out = capsys.readouterr().out
        assert "history recovery" in out.lower()
        assert "NOT fully trustworthy" in out
        assessments = sorted((copy / ".vulnora" / "assessments").glob("*.json"),
                             key=lambda p: p.stat().st_mtime)
        data = json.loads(assessments[-1].read_text())
        assert data["history_recovery"] is not None
        assert data["history_recovery"]["recovery_state"] == "recovered-partial"
        assert data["scan_mode"] == "full"
        corrupt = list((copy / ".vulnora").glob("history.json.corrupt.*"))
        assert len(corrupt) == 1

# --- Failed recovery leaves history unchanged (review §3-D1) ------------------
def test_failed_recovery_preserves_corrupt_history(tmp_path, monkeypatch):
    """If the recovery save fails, history.json must still contain the
    original corrupt bytes (never silently absent), and the next scan
    must still recover the finding as `unknown` — never reset to `open`."""
    root = tmp_path / "proj"
    root.mkdir()
    f = make_finding(rule="RULE-1", asset="app/a.ts", scanner="semgrep", line=10)
    fid = f.id
    # Bare snapshot entry: no usable disposition -> unrecoverable.
    entry = f.model_dump(mode="json")
    entry.pop("status", None)
    entry.pop("disposition", None)
    assessment = {"id": "aabbccddeeff", "created_at": "2026-01-01T00:00:00+00:00",
                  "scanner_status": {"semgrep": "ok"},
                  "findings": [entry], "resolved": []}
    adir = root / ".vulnora" / "assessments"
    adir.mkdir(parents=True)
    (adir / "aabbccddeeff.json").write_text(json.dumps(assessment))
    write_corrupt_history(root, "{corrupt-json")
    corrupt_bytes = (root / ".vulnora" / "history.json").read_bytes()

    real_save = history_mod.save_history
    calls = []

    def _boom_once(r, history):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("simulated disk failure during recovery")
        return real_save(r, history)

    monkeypatch.setattr(history_mod, "save_history", _boom_once)
    with acquire_history_lock(root):
        with pytest.raises(OSError):
            recover_history(root, project_id_for(root), [assessment])
    # The corrupt bytes are still in history.json (not absent, not
    # overwritten); the preserved copy exists alongside.
    assert (root / ".vulnora" / "history.json").read_bytes() == corrupt_bytes
    assert list((root / ".vulnora").glob("history.json.corrupt.*"))

    # A later scan with a working save still recovers as `unknown`.
    monkeypatch.setattr(history_mod, "save_history", real_save)
    out = run_scan(root, [], aid="112233445566")
    assert out["recovery_happened"] is True
    history = read_history(root)
    assert history["findings"][fid]["disposition"] == "unknown"
    assert history["findings"][fid]["disposition_unrecoverable"] is True
