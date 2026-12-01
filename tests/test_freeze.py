"""Regression tests for the freeze corrections (2026-11-29).

Maps to the freeze pass in VALIDATION.md:
- CVE-2026-75604 verdict consistency (§1 table vs §2 deep-dive)
- Reachability labelling (dependency findings are not confirmed exploitable)
- Scanner-isolation warning presence (CLI, HTML report, dashboard)
- Loopback-only binding (no 0.0.0.0 anywhere; serve has no --host option)
No test uses a real secret.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

REPO = Path(__file__).resolve().parents[1]
VALIDATION = (REPO / "VALIDATION.md").read_text()
MAIN_SRC = (REPO / "cli" / "vulnora_cli" / "__main__.py").read_text()

WARNING = ("Scanner isolation is NOT implemented in this prototype. "
           "Do not scan arbitrary untrusted repositories.")


def _section(text: str, heading: str, next_heading: str = "### ") -> str:
    start = text.index(heading)
    rest = text[start + len(heading):]
    end = rest.find("\n" + next_heading)
    return rest if end == -1 else rest[:end]


# --- 1. CVE-2026-75604: one consistent verdict ---------------------------
def test_cve_75604_table_says_not_applicable():
    row = [ln for ln in VALIDATION.splitlines() if "CVE-2026-75604" in ln and ln.startswith("| 1 |")]
    assert len(row) == 1
    assert "Not applicable in this scanned configuration" in row[0]
    assert "Reachability: **unproven**" in row[0]


def test_cve_75604_deep_dive_matches_table():
    sec = _section(VALIDATION, "### CVE-2026-75604")
    assert "Not applicable in this scanned configuration" in sec
    assert "Reachability: **unproven**" in sec
    assert "Verdict: Likely applicable" not in sec
    assert "not confirmed" in sec.lower()


def test_all_three_criticals_say_reachability_unproven_and_not_confirmed():
    for heading in ("### CVE-2026-75604", "### GHSA-2464-fhr4-w9xw", "### GHSA-2xp9-vwfh-vxw4"):
        sec = _section(VALIDATION, heading)
        assert "Reachability: **unproven**" in sec, heading
        assert "not confirmed" in sec.lower(), heading
        assert "Verdict: Likely applicable" not in sec, heading


# --- 2/3. Reachability labelling in UI and reports ------------------------
def test_finding_detail_labels_reachability():
    src = (REPO / "web" / "src" / "pages" / "FindingDetail.tsx").read_text()
    assert "Reachability:" in src
    assert "not a confirmed exploitable vulnerability" in src
    assert "Dependency vulnerability" in src


def test_assessment_detail_has_reachability_column_and_explainer():
    src = (REPO / "web" / "src" / "pages" / "AssessmentDetail.tsx").read_text()
    assert "Reachability" in src
    assert "not a confirmed exploitable vulnerability" in src


def test_dashboard_explains_severity_is_not_exploitability():
    src = (REPO / "web" / "src" / "pages" / "Dashboard.tsx").read_text()
    assert "not proof it is exploitable" in src
    assert "reachability in this application is unproven" in src


def test_html_report_has_dependency_explainer_and_isolation_warning():
    from vulnora_cli.report import render_html

    data = {"id": "x" * 12, "project_name": "p", "created_at": "2026-01-01",
            "target": "/tmp/p", "summary": {"total": 1, "by_severity": {}},
            "scanner_status": {}, "findings": []}
    out = render_html(data)
    assert WARNING in out
    assert "not a confirmed exploitable vulnerability" in out
    assert "reachability in this application is unproven" in out


# --- 4. Isolation warning --------------------------------------------------
def test_cli_scan_prints_isolation_warning(monkeypatch, tmp_path, capsys):
    import vulnora_cli.__main__ as cli_main

    # Phase 1: scanners run behind run_all_scanners, not as four separate
    # imports in __main__ — patch that seam instead (same behaviour pinned).
    # Phase 2: run_all_scanners returns {name: ScannerResult}; no scanners
    # means no failures, so the scan still exits 0.
    monkeypatch.setattr(cli_main, "run_all_scanners",
                        lambda root, rules, wanted=None, max_workers=None,
                        extra_tasks=None, tmpdir=None, total_timeout=None,
                        cache=None, cache_keys=None, identity_key=None,
                        progress_cb=None: {})
    rc = cli_main.main(["scan", str(tmp_path)])
    assert rc == 0
    assert WARNING in capsys.readouterr().out


def test_dashboard_contains_isolation_warning():
    # Phase 8 Milestone 2: the scan trigger moved from the Dashboard to
    # the Scans page, so the warning must appear in both places — the
    # Overview top banner and the scan-trigger area on Scans.
    dashboard = (REPO / "web" / "src" / "pages" / "Dashboard.tsx").read_text()
    scans = (REPO / "web" / "src" / "pages" / "Scans.tsx").read_text()
    assert dashboard.count(WARNING) >= 1  # top banner
    assert scans.count(WARNING) >= 1  # scan-trigger area


# --- 5. Loopback only ------------------------------------------------------
def test_serve_has_no_host_option_and_binds_loopback_only():
    assert '"--host"' not in MAIN_SRC
    assert 'host="127.0.0.1"' in MAIN_SRC


def test_serve_rejects_host_flag():
    import pytest

    import vulnora_cli.__main__ as cli_main

    with pytest.raises(SystemExit):
        cli_main.main(["serve", "--host", "0.0.0.0"])


def test_no_0000_anywhere_in_prototype_code():
    # Code only: docs may name the forbidden address in a "must not bind"
    # sentence, but no code file may contain it as a bind address.
    hits = []
    for p in list(REPO.glob("cli/**/*.py")) + list(REPO.glob("server/*.py")) + \
            list(REPO.glob("web/src/**/*.tsx")) + list(REPO.glob("web/src/**/*.ts")) + \
            [REPO / "web" / "vite.config.ts"]:
        if p.is_file() and "0.0.0.0" in p.read_text(errors="ignore"):
            hits.append(str(p))
    assert hits == []


def test_vite_binds_loopback_only():
    src = (REPO / "web" / "vite.config.ts").read_text()
    assert 'host: "127.0.0.1"' in src
    assert "0.0.0.0" not in src

