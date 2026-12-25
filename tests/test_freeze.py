"""Regression tests for the freeze corrections (2026-11-29).

Maps to the freeze pass in VALIDATION.md:
- CVE-2026-75604 verdict consistency (§1 table vs §2 deep-dive)
- Reachability labelling (dependency findings are not confirmed exploitable)
- Scanner-isolation warning presence (CLI, HTML report, dashboard)
- Loopback-only binding (no 0.0.0.0 anywhere; serve has no --host option)
No test uses a real secret.
"""
import json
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
    # Phase 10 UI correction moved the risk-factor rendering out of
    # FindingDetail.tsx into RiskAssessmentPanel.tsx: the label is now
    # the panel's <dt>Reachability</dt> and the "Reachability: <status>"
    # prefix returned by reachabilityFor() in api.ts (rendered by the
    # page in the pre-Phase-7 fallback and by the panel). The label was
    # NOT removed from the rendered page — only relocated by the
    # refactor — so this test now asserts it where the page renders it,
    # instead of grepping a file that no longer contains the literal.
    # The explainer sentences are still asserted in FindingDetail.tsx.
    # ("Dependency vulnerability" was the capital-D label of the removed
    # "How to read" list; the page still states it in sentence form —
    # "This is a dependency vulnerability with unproven reachability" —
    # so the assertion follows the surviving wording, same substance.)
    panel = (REPO / "web" / "src" / "components" / "RiskAssessmentPanel.tsx").read_text()
    assert "Reachability" in panel
    api = (REPO / "web" / "src" / "api.ts").read_text()
    assert "Reachability:" in api
    assert "not a confirmed exploitable vulnerability" in src
    assert "dependency vulnerability" in src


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
def test_cli_scan_prints_sandbox_status(monkeypatch, tmp_path, capsys):
    import vulnora_cli.__main__ as cli_main

    # Phase 9: the unconditional isolation warning is replaced by the
    # live sandbox probe result (sandbox_summary()), printed first by
    # every scan. The status line is present in all three states
    # (active / unavailable / unsafe mode), so the assertion is the
    # "Scanner isolation" prefix, not one environment's wording.
    # VULNORA_MIN_TMP_MB=10: the pre-flight floor (500 MB) is
    # incidental here — /tmp free space during a full suite can dip
    # below it and fail the scan with exit 2 for reasons unrelated
    # to what this test pins.
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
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
    assert "Scanner isolation" in capsys.readouterr().out


def test_dashboard_shows_live_security_status():
    # Phase 9: the static isolation warning is replaced by the live
    # SecurityStatusBanner (GET /api/security-status), which must
    # appear in both places — the Overview top banner and the
    # scan-trigger area on Scans. The stale sentence must not appear
    # in either page (it survives only in code comments explaining
    # the replacement).
    dashboard = (REPO / "web" / "src" / "pages" / "Dashboard.tsx").read_text()
    scans = (REPO / "web" / "src" / "pages" / "Scans.tsx").read_text()
    assert "<SecurityStatusBanner />" in dashboard  # top banner
    assert "<SecurityStatusBanner />" in scans  # scan-trigger area
    assert "Scanner isolation is NOT implemented" not in dashboard
    assert "Scanner isolation is NOT implemented" not in scans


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



# --- 6. Fixture hermeticity (PR #10, round 3) ------------------------------
# The backend suite must pass on a fresh checkout. Until round 3 it
# silently depended on untracked files under the vulnerable fixture
# (.env.local with the fake secrets, .vulnora/identity.key) that
# existed only on the developer machine, so the runner's checkout
# produced a different finding set. tests/conftest.py now seeds both
# from exact constants, and the stored assessment the remediation
# tests read is a committed golden file. These pins catch any drift
# in that mechanism with a clear message instead of 19 downstream
# failures.
def test_fixture_env_local_seeded_with_pinned_secrets():
    from conftest import FIXTURE_ENV_LOCAL

    env = REPO / "fixtures" / "vulnerable-nextjs-supabase" / ".env.local"
    assert env.is_file(), "conftest did not seed the fixture .env.local"
    assert env.read_bytes() == FIXTURE_ENV_LOCAL.encode(), (
        "fixture .env.local drifted from the pinned fake secrets; "
        "the pinned canonical IDs depend on these exact values")


def test_fixture_identity_key_seeded_with_pinned_key():
    from conftest import FIXTURE_IDENTITY_KEY

    key = (REPO / "fixtures" / "vulnerable-nextjs-supabase"
           / ".vulnora" / "identity.key")
    assert key.is_file(), "conftest did not seed the fixture identity key"
    assert key.read_bytes() == FIXTURE_IDENTITY_KEY.encode()
    assert (key.stat().st_mode & 0o777) == 0o600


def test_stored_assessment_golden_file_is_pinned():
    data = json.loads(
        (REPO / "tests" / "fixtures"
         / "stored-vulnerable-assessment.json").read_text())
    assert len(data["findings"]) == 51
    ids = {f["id"] for f in data["findings"]}
    assert "814ff0f2385d19cd" in ids  # service-role canonical
    assert "4cb89a29aea32ec6" in ids  # anon-key canonical
