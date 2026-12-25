"""Phase 6 Stage 8: HTML report integration for structured remediation.

Covers: what the report shows per finding (versions, constraint,
provenance links, patch + untested note, limitations, remediation
state) and per report (the honesty note); verified-vs-unverified
distinction in TEXT, not styling; escaping of all remediation
content; backward compatibility with old-format findings that carry
only the legacy free-text `remediation` field; and one live check via
a tmp-copy scan of the vulnerable fixture. No test uses a real secret.
"""
import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli.report import render_html

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"
NOW = "2026-12-01T00:00:00+00:00"
PAYLOAD = "<script>alert(1)</script>"
HONESTY_NOTE = ("Vulnora recommends fixes; it does not apply patches, "
                "modify code, or upgrade dependencies.")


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


def _rem_detail(**overrides):
    d = {
        "id": "rem-abc", "type": "dependency-upgrade", "title": "T",
        "explanation": "E", "applicability": "A",
        "verification": "verified",
        "affected_package": None, "affected_file": None,
        "affected_line": None, "installed_version": None,
        "recommended_fixed_version": None,
        "alternative_fixed_versions": [], "version_constraints": None,
        "constraint_status": None, "suggested_patch": None,
        "suggested_patch_note": None, "provenance": [],
        "verified_at": NOW, "limitations": [], "sources": ["trivy"],
    }
    d.update(overrides)
    return d


def _finding(*, remediation_detail=None, legacy="", **overrides):
    f = {
        "id": "f1", "severity": "high", "title": "Finding title",
        "category": "dependency", "source_scanner": "trivy",
        "rule_id": "CVE-2025-29927", "cwe": None, "cve": "CVE-2025-29927",
        "confidence": "single_source", "provenance": "deterministic",
        "evidence": [], "remediation": legacy, "disposition": "open",
        "lifecycle": "existing",
    }
    if remediation_detail is not None:
        f["remediation_detail"] = remediation_detail
    f.update(overrides)
    return f


def _assessment(findings):
    return {
        "id": "a1", "project_name": "p", "created_at": NOW, "target": "t",
        "summary": {"total": len(findings), "by_severity": {
            "critical": 0, "high": len(findings), "medium": 0,
            "low": 0, "info": 0}},
        "scanner_status": {},
        "findings": findings,
    }


def _verified_dep_finding(tmp_path):
    """A real engine-built verified dependency remediation (next
    14.0.0 -> 14.2.25, exact pin, lockfile-confirmed)."""
    from vulnora_cli.normalize import (
        Confidence, Finding, Provenance, Severity)
    from vulnora_cli.remediation import RemediationEngine
    root = tmp_path / "proj"
    root.mkdir()
    (root / "package.json").write_text(json.dumps(
        {"name": "p", "dependencies": {"next": "14.0.0"}}))
    (root / "package-lock.json").write_text(json.dumps(
        {"name": "p", "lockfileVersion": 3,
         "packages": {"": {}, "node_modules/next": {"version": "14.0.0"}}}))
    f = Finding.new(
        title="CVE-2025-29927: next", description="d",
        category="dependency", severity=Severity.critical,
        confidence=Confidence.single_source, source_scanner="trivy",
        rule_id="CVE-2025-29927", asset="package-lock.json",
        provenance=Provenance.deterministic, package="next",
        installed_version="14.0.0", fixed_version="14.2.25",
        cve="CVE-2025-29927")
    f.sources = ["trivy", "osv-scanner"]
    f.fixed_versions = ["14.2.25", "15.2.3"]
    f.merged_from = [
        {"source_scanner": "trivy", "fixed_version": "14.2.25"},
        {"source_scanner": "osv-scanner", "fixed_version": "14.2.25"},
    ]
    RemediationEngine(root, registry_enabled=False, now=NOW).attach(f)
    return f.model_dump(mode="json")


# --- Per-finding content -----------------------------------------------------

def test_verified_dependency_renders_versions_constraint_provenance(tmp_path):
    out = render_html(_assessment([_verified_dep_finding(tmp_path)]))
    assert "Structured remediation" in out
    assert "Upgrade next to 14.2.25" in out
    assert "Verification: verified" in out
    assert "Verified recommendation" in out
    assert "Installed version:" in out and "14.0.0" in out
    assert "Recommended fixed version:" in out and "14.2.25" in out
    assert "Alternative fixed versions:" in out and "15.2.3" in out
    assert "Declared constraint:" in out
    assert "package.json dependencies: next: 14.0.0" in out
    assert "constraint status: same-major" in out
    # Provenance: advisory URL rendered as a real link, with timestamp.
    assert ('<a href="https://osv.dev/vulnerability/CVE-2025-29927">'
            'https://osv.dev/vulnerability/CVE-2025-29927</a>') in out
    assert "trivy advisory CVE-2025-29927" in out
    assert f"verified at {NOW}" in out
    # Stage 8 fix: a real Finding now carries remediation_state
    # ("not_started" by default), so the report renders the stored
    # value literally; the "not started" fallback fires only for
    # finding dicts that lack the key entirely (old assessment JSONs).
    assert "Remediation state: not_started" in out
    assert "Remediation verified at:" in out


def test_partially_verified_config_renders_file_line_patch_limitations():
    rem = _rem_detail(
        type="config-change",
        title="Enable Row Level Security on table notes",
        explanation="With RLS disabled, any authenticated client can read "
                    "and write every row of the table.",
        applicability="Table public.notes is created in "
                      "supabase/migrations/001_init.sql:12 with no ENABLE "
                      "ROW LEVEL SECURITY.",
        verification="partially_verified",
        affected_file="supabase/migrations/001_init.sql", affected_line=12,
        suggested_patch="ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;",
        suggested_patch_note=None,  # renderer must fall back to the note
        limitations=["Enabling RLS changes what every query can see: "
                     "existing application code that relied on unrestricted "
                     "access will start receiving empty results."],
        provenance=[{
            "source": "vulnora-check", "advisory_id": "VULNORA-SUPABASE-001",
            "url": None,
            "reference": "vulnora-check rule VULNORA-SUPABASE-001",
            "verified_at": NOW,
            "version_info": "rule VULNORA-SUPABASE-001 matched in "
                            "supabase/migrations/001_init.sql"}],
        sources=["vulnora-check"])
    out = render_html(_assessment([_finding(
        remediation_detail=rem, category="config",
        rule_id="VULNORA-SUPABASE-001", cve=None)]))
    assert "Verification: partially verified" in out
    assert "Partially verified recommendation" in out
    assert "Enable Row Level Security on table notes" in out
    assert "supabase/migrations/001_init.sql:12" in out
    assert "<pre>ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;</pre>" in out
    assert "Untested suggestion" in out
    assert "human review" in out
    assert "Limitation: Enabling RLS changes what every query can see" in out
    assert "vulnora-check rule VULNORA-SUPABASE-001" in out


def test_no_known_fix_renders_explicit_statement():
    rem = _rem_detail(
        title="No fixed version available for lodash (CVE-2025-99999)",
        explanation="No fixed version for CVE-2025-99999 is recorded in any "
                    "authoritative source present in this scan.",
        applicability="lodash 4.17.20 is installed and is affected by "
                      "CVE-2025-99999.",
        verification="no_known_fix",
        affected_package="lodash", installed_version="4.17.20",
        recommended_fixed_version=None, alternative_fixed_versions=[],
        limitations=["No fixed version is recorded for CVE-2025-99999."])
    out = render_html(_assessment([_finding(
        remediation_detail=rem, rule_id="CVE-2025-99999",
        cve="CVE-2025-99999")]))
    assert "Verification: no known fix" in out
    assert "No known fixed version." in out
    assert "Recommended fixed version:" not in out
    assert "No fixed version is recorded for CVE-2025-99999." in out


def test_service_role_renders_rotation_guidance():
    rem = _rem_detail(
        type="secret-rotation",
        title="Remove the service-role key from browser-exposed code and "
              "rotate it",
        explanation="A Supabase service-role key bypasses Row Level "
                    "Security entirely: anyone who obtains it has full "
                    "database access. Rotate it and keep the new key "
                    "server-only.",
        applicability="Service-role key exposed to the browser "
                      "(NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY) — evidence: "
                      ".env.local:3.",
        verification="partially_verified",
        affected_file=".env.local", affected_line=3,
        suggested_patch="# 1. Rotate the key in the Supabase dashboard\n"
                        "SUPABASE_SERVICE_ROLE_KEY=<paste the rotated key here>",
        limitations=["Rotation cannot be verified from scan evidence — "
                     "confirm in the Supabase dashboard that the old key "
                     "is revoked."],
        sources=["vulnora-check"])
    out = render_html(_assessment([_finding(
        remediation_detail=rem, category="secret",
        rule_id="vulnora-supabase-service-role-in-code", cve=None)]))
    assert "Remove the service-role key from browser-exposed code and rotate it" in out
    assert "rotate it" in out
    assert "SUPABASE_SERVICE_ROLE_KEY=&lt;paste the rotated key here&gt;" in out
    assert "Rotation cannot be verified from scan evidence" in out
    assert "Untested suggestion" in out


def test_verified_vs_unverified_distinguished_in_text():
    verified = _rem_detail(
        title="Upgrade next to 14.2.25",
        explanation="14.2.25 is recorded as a fixed version.",
        applicability="next 14.0.0 is installed and affected.",
        verification="verified",
        affected_package="next", installed_version="14.0.0",
        recommended_fixed_version="14.2.25")
    unverified = _rem_detail(
        title="No rule-specific remediation available for X-001",
        explanation="No remediation template exists for this rule.",
        applicability="Finding X-001 in app.ts:7.",
        verification="unverified",
        affected_file="app.ts", affected_line=7,
        limitations=["No remediation template exists for rule X-001."])
    out = render_html(_assessment([
        _finding(id="f-verified", remediation_detail=verified),
        _finding(id="f-unverified", remediation_detail=unverified,
                 rule_id="X-001", cve=None, category="sast"),
    ]))
    # The distinction is in words, not CSS classes or colour alone.
    assert "Verification: verified" in out
    assert "Verified recommendation" in out
    assert "Verification: unverified" in out
    assert "Unverified suggestion" in out
    assert "applicability to this project is unconfirmed" in out


def test_remediation_state_rendered_when_present_and_default():
    rem = _rem_detail(title="Upgrade next to 14.2.25",
                      verification="verified",
                      recommended_fixed_version="14.2.25")
    started = _finding(id="f1", remediation_detail=rem,
                       remediation_state="in progress")
    absent = _finding(id="f2", remediation_detail=rem)
    out = render_html(_assessment([started, absent]))
    assert "Remediation state: in progress" in out
    assert "Remediation state: not started" in out


# --- Escaping ----------------------------------------------------------------

def test_remediation_content_is_escaped_never_live_markup_or_link():
    rem = _rem_detail(
        title=PAYLOAD,
        explanation=f"Why: {PAYLOAD}",
        applicability=f"Applies here: {PAYLOAD}",
        verification="partially_verified",
        suggested_patch=PAYLOAD,
        limitations=[PAYLOAD],
        provenance=[{
            "source": "trivy", "advisory_id": "CVE-2025-29927",
            "url": "javascript:alert(1)",
            "reference": PAYLOAD, "verified_at": NOW,
            "version_info": PAYLOAD}])
    out = render_html(_assessment([_finding(remediation_detail=rem)]))
    assert PAYLOAD not in out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert "<img" not in out
    # The malicious URL is never a link, whatever redaction did to it.
    assert '<a href="javascript:' not in out
    assert 'href="javascript:' not in out


# --- Backward compatibility --------------------------------------------------

def test_old_format_finding_renders_legacy_remediation():
    f = _finding(legacy="Upgrade next manually and re-run the tests.")
    assert "remediation_detail" not in f
    out = render_html(_assessment([f]))
    assert "Upgrade next manually and re-run the tests." in out
    assert "Structured remediation" not in out


def test_remediation_detail_none_behaves_like_legacy():
    f = _finding(legacy="Do the thing by hand.")
    f["remediation_detail"] = None
    out = render_html(_assessment([f]))
    assert "Do the thing by hand." in out
    assert "Structured remediation" not in out


# --- Per-report honesty note ---------------------------------------------------

def test_honesty_note_appears_once_per_report():
    rem = _rem_detail(title="Upgrade next to 14.2.25",
                      verification="verified",
                      recommended_fixed_version="14.2.25")
    out = render_html(_assessment([
        _finding(id="f1", remediation_detail=rem),
        _finding(id="f2"),
    ]))
    assert out.count(HONESTY_NOTE) == 1


# --- Live check ----------------------------------------------------------------

@contextmanager
def _fixture_copy(tmp_path: Path, src: Path, name: str):
    """Copy of the vulnerable fixture without path-bound identity state
    (same shape as tests/test_remediation.py); removed on exit."""
    def _skip_identity_state(directory, names):
        if Path(directory).name == ".vulnora":
            return {"history.json", "state.json", "history.lock"} & set(names)
        return set()

    copy = tmp_path / name
    shutil.copytree(src, copy, ignore=_skip_identity_state)
    try:
        yield copy
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def test_live_tmp_copy_scan_html(tmp_path, monkeypatch):
    """One live check: a real scan of a tmp copy of the vulnerable
    fixture, rendered through `vulnora report`. The HTML must contain
    the remediation block for the service-role canonical finding and
    for the verified CVE-2025-29927 dependency finding, plus the
    honesty note. Never scans the in-place fixture."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    from vulnora_cli.__main__ import main
    with _fixture_copy(tmp_path, VULN, "vuln-live") as copy:
        _assert_real_scan_exit(main(["scan", str(copy)]), copy)
        assessments = sorted(
            (copy / ".vulnora" / "assessments").glob("*.json"),
            key=lambda p: p.stat().st_mtime)
        data = json.loads(assessments[-1].read_text())
        assert data["summary"]["total"] == 51
        assert (data["summary"]["by_severity"]["critical"],
                data["summary"]["by_severity"]["high"],
                data["summary"]["by_severity"]["medium"],
                data["summary"]["by_severity"]["low"]) == (5, 21, 21, 4)
        assert main(["report", data["id"], "--project", str(copy)]) == 0
        html = (copy / ".vulnora" / "reports" / f"{data['id']}.html"
                ).read_text()
    # Service-role canonical finding (partially verified, rotation).
    assert ("Remove the service-role key from browser-exposed code and "
            "rotate it") in html
    assert "Verification: partially verified" in html
    # Verified dependency finding.
    assert "Upgrade next to 14.2.25" in html
    assert "Verification: verified" in html
    assert "Installed version:" in html
    assert "Recommended fixed version:" in html
    assert "14.2.25" in html
    # Stage 8 fix: real scans now carry remediation_state on every
    # finding, so the report renders the stored default literally
    # ("not_started"); the "not started" fallback fires only for
    # finding dicts that lack the key entirely (old JSONs).
    assert "Remediation state: not_started" in html
    # Honesty note, once.
    assert html.count(HONESTY_NOTE) == 1
