"""Phase 7 unit tests: risk engine, applicability, reachability,
confidence, CVSS provenance, exposure, determinism, invalid inputs,
band boundaries, and the CVE-2026-75604 migration.

No live scanners here; all findings are synthetic. Live-scan
equivalence lives in tests/test_risk_integration.py.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli.discovery import Discovery
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity, dedupe,
)
from vulnora_cli.privacy import redact_finding_dict
from vulnora_cli.risk import (
    RISK_MODEL_VERSION, RiskEngine, band_for_score, cvss_detail_entry,
    cvss_disagreement_for, parse_cvss_vector,
)
from vulnora_cli.scanners import (
    STATUS_FAILED, STATUS_OK, ScannerResult, _cvss, _parse_osv, _parse_trivy,
)


def _f(*, rule="CVE-2020-1", category="dependency", severity=Severity.high,
       confidence=Confidence.corroborated, scanner="trivy", asset="package-lock.json",
       package="next", installed="14.2.32", cve=None, sources=None, **kw):
    f = Finding.new(
        title=f"{rule}: test", description="test finding", category=category,
        severity=severity, confidence=confidence, source_scanner=scanner,
        rule_id=rule, asset=asset, package=package, installed_version=installed,
        cve=cve or (rule if rule.startswith("CVE-") else None),
        provenance=Provenance.deterministic, **kw)
    if sources:
        f.sources = list(sources)
    return f


def _disc_no_pages() -> Discovery:
    d = Discovery(root="/tmp/x", is_nextjs=True)
    d.has_pages_dir = False
    d.routes = ["app/page.tsx"]
    d.app_router_only = True
    return d


def _disc_with_pages() -> Discovery:
    d = Discovery(root="/tmp/x", is_nextjs=True)
    d.has_pages_dir = True
    d.pages_files = ["pages/index.tsx"]
    d.routes = ["app/page.tsx"]
    d.app_router_only = False
    return d


# --- bands ---------------------------------------------------------------

@pytest.mark.parametrize("score,band", [
    (100, "critical"), (75, "critical"), (74.9, "high"), (50, "high"),
    (49.9, "medium"), (25, "medium"), (24.9, "low"), (10, "low"),
    (9.9, "minimal"), (0, "minimal"),
])
def test_band_boundaries(score, band):
    assert band_for_score(score) == band


@pytest.mark.parametrize("bad", [-1, 101, "high", None, True])
def test_band_invalid_inputs_raise(bad):
    with pytest.raises(ValueError):
        band_for_score(bad)


# --- determinism + factor sensitivity ------------------------------------

def test_determinism_identical_inputs_identical_scores():
    eng = RiskEngine()
    a = eng.assess(_f()).score
    b = eng.assess(_f()).score
    assert a == b
    # Only the timestamp differs between two assessments.
    r1 = eng.assess(_f())
    r2 = eng.assess(_f())
    d1 = r1.model_dump(mode="json")
    d2 = r2.model_dump(mode="json")
    d1.pop("computed_at"); d2.pop("computed_at")
    d1["applicability"].pop("assessed_at"); d2["applicability"].pop("assessed_at")
    d1["reachability"].pop("assessed_at"); d2["reachability"].pop("assessed_at")
    assert d1 == d2


def test_every_factor_changes_output():
    eng = RiskEngine()
    base = _f()  # high dep, corroborated, applicable, unproven, unknown exposure
    base_score = eng.assess(base).score
    # severity
    assert eng.assess(_f(severity=Severity.critical)).score != base_score
    assert eng.assess(_f(severity=Severity.medium)).score != base_score
    # applicability: unknown (no installed version) vs applicable
    assert eng.assess(_f(installed=None)).score != base_score
    # reachability: proven (service-role canonical) vs unproven
    sr = _f(rule="VULNORA-NEXTJS-003", category="secret", severity=Severity.critical,
            scanner="vulnora-check", asset="lib/supabase-client.ts")
    sr.canonical_key = "service-role:0123456789abcdef:browser-exposed"
    assert eng.assess(sr).reachability.status == "proven"
    assert eng.assess(_f(severity=Severity.critical)).reachability.status == "unproven"
    assert eng.assess(sr).score != eng.assess(_f(severity=Severity.critical)).score
    # confidence: single-source vs corroborated
    assert eng.assess(_f(confidence=Confidence.single_source)).score != base_score
    # exposure: high (service-role) vs unknown (dependency)
    assert eng.assess(sr).exposure.level == "high"
    assert eng.assess(base).exposure.level == "unknown"
    assert eng.assess(sr).score != eng.assess(_f(severity=Severity.critical)).score


def test_contributions_reproduce_score():
    r = RiskEngine().assess(_f())
    assert sum(r.contributions.values()) == pytest.approx(r.score)
    assert set(r.contributions) == {"severity", "applicability", "reachability",
                                    "confidence", "exposure"}
    assert r.model_version == RISK_MODEL_VERSION


# --- unknown / incomplete evidence never artificially lowers risk --------

def test_unknowns_never_make_critical_minimal():
    # A critical finding with every factor unknown still scores high:
    # 100 - 5 (applicability unknown) - 10 (reachability unproven)
    # - 5 (single-source) + 0 (exposure unknown) = 80 -> critical.
    f = _f(severity=Severity.critical, confidence=Confidence.single_source,
           installed=None)
    r = RiskEngine().assess(f)
    assert r.applicability.status == "unknown"
    assert r.reachability.status == "unproven"
    assert r.exposure.level == "unknown"
    assert r.score == 80.0
    assert r.band == "critical"


def test_partial_scan_narrowed_guarantee_single_source():
    # D6 (decided 2026-12-01): the narrowed coverage guarantee. A
    # single-source finding scores identically full vs partial; the
    # partial limitation is honest about the confidence caveat and
    # never claims risk was not lowered.
    full = RiskEngine()
    partial = RiskEngine(scanner_results={
        "trivy": ScannerResult(status=STATUS_OK),
        "osv-scanner": ScannerResult(status=STATUS_FAILED, detail="simulated"),
    })
    f = _f()
    assert full.assess(f).score == partial.assess(f).score
    r = partial.assess(f)
    assert r.coverage_limited is True
    assert any("osv-scanner" in lim for lim in r.limitations)
    assert any("not evidence of safety" in lim for lim in r.limitations)
    assert not any("risk was not lowered" in lim for lim in r.limitations)
    assert any("up to 5 points lower" in lim for lim in r.limitations)


def test_partial_engine_never_downgrades_a_finding_it_sees():
    # D6 boundary: the engine itself never moves a score for coverage.
    # A finding that arrives corroborated stays corroborated under a
    # partial engine, with identical contributions. The D6 drop happens
    # upstream, at merge time, when the failed scanner's corroboration
    # is never observed (see the CLI-level test in
    # test_risk_integration.py).
    f = _f(confidence=Confidence.corroborated,
           sources=["osv-scanner", "trivy"])
    full = RiskEngine().assess(f)
    partial = RiskEngine(scanner_results={
        "trivy": ScannerResult(status=STATUS_FAILED)}).assess(f)
    assert partial.score == full.score
    assert partial.confidence.level == "corroborated"
    assert partial.contributions == full.contributions
    assert partial.coverage_limited is True


@pytest.mark.parametrize("status", ["failed", "timeout", "unavailable", "invalid_output"])
def test_each_incomplete_status_flags_coverage(status):
    eng = RiskEngine(scanner_results={"trivy": ScannerResult(status=status)})
    assert eng.assess(_f()).coverage_limited is True


def test_not_applicable_scanner_is_not_a_coverage_gap():
    eng = RiskEngine(scanner_results={
        "osv-scanner": ScannerResult(status="not_applicable",
                                     detail="no lockfile found")})
    assert eng.assess(_f()).coverage_limited is False


def test_failed_analysis_never_produces_unreachable():
    eng = RiskEngine(scanner_results={
        "trivy": ScannerResult(status=STATUS_FAILED)})
    r = eng.assess(_f())
    assert r.reachability.status == "unproven"
    assert r.reachability.status != "unreachable"


# --- applicability --------------------------------------------------------

def test_applicability_dependency_applicable_when_installed_in_range():
    r = RiskEngine().assess(_f())
    assert r.applicability.status == "applicable"
    assert "installed-version-in-affected-range" in r.applicability.evidence


def test_applicability_dependency_unknown_without_installed_version():
    r = RiskEngine().assess(_f(installed=None))
    assert r.applicability.status == "unknown"


def test_applicability_vulnora_check_applicable():
    f = _f(rule="VULNORA-NEXTJS-001", category="authorization",
           scanner="vulnora-check", asset="app/actions/notes.ts",
           package=None, installed=None)
    assert RiskEngine().assess(f).applicability.status == "applicable"


def test_applicability_secret_applicable():
    f = _f(rule="jwt-token", category="secret", scanner="trivy",
           asset=".env.local", package=None, installed=None)
    assert RiskEngine().assess(f).applicability.status == "applicable"


def test_applicability_unknown_for_evidence_less_rebuilt_finding():
    d = {"id": "aabbccddeeff0011", "title": "t", "description": "t",
         "category": "", "severity": "medium", "confidence": "single-source",
         "asset": "", "source_scanner": "", "rule_id": "RULE",
         "provenance": "deterministic",
         "first_seen": "2026-01-01T00:00:00+00:00",
         "last_seen": "2026-01-01T00:00:00+00:00"}
    assert RiskEngine().assess(d).applicability.status == "unknown"


# --- CVE-2026-75604 migration ---------------------------------------------

def test_cve_75604_not_applicable_with_live_no_pages_evidence():
    f = _f(rule="CVE-2026-75604", severity=Severity.critical,
           cve="CVE-2026-75604", package="next", installed="14.2.32")
    r = RiskEngine(discovery=_disc_no_pages()).assess(f)
    assert r.applicability.status == "not_applicable_in_config"
    assert "no-pages-dir" in r.applicability.evidence
    assert "app-router-only" in r.applicability.evidence
    assert "VALIDATION.md" in r.applicability.explanation
    # Severity is kept critical; risk drops to high (100-40-10=50).
    assert r.severity == "critical"
    assert f.severity.value == "critical"
    assert r.score == 50.0
    assert r.band == "high"
    assert r.reachability.status == "unproven"


def test_cve_75604_unknown_when_pages_dir_exists():
    f = _f(rule="CVE-2026-75604", severity=Severity.critical,
           cve="CVE-2026-75604", package="next", installed="14.2.32")
    r = RiskEngine(discovery=_disc_with_pages()).assess(f)
    assert r.applicability.status == "unknown"
    assert "pages-dir-present" in r.applicability.evidence
    assert r.score == 85.0  # unknown only costs -5, never safe


def test_cve_75604_unknown_without_discovery_verdict_not_applied_from_prose():
    f = _f(rule="CVE-2026-75604", severity=Severity.critical,
           cve="CVE-2026-75604", package="next", installed="14.2.32")
    r = RiskEngine().assess(f)
    assert r.applicability.status == "unknown"
    assert "NOT applied from prose" in r.applicability.explanation
    assert r.applicability.source == "human-verified-external"


def test_cve_75604_migrated_verdict_preserved_in_explanation():
    f = _f(rule="CVE-2026-75604", severity=Severity.critical,
           cve="CVE-2026-75604", package="next", installed="14.2.32")
    r = RiskEngine(discovery=_disc_no_pages()).assess(f)
    assert "Windows-hosted" in r.applicability.explanation
    assert "Pages Router" in r.applicability.explanation
    assert "this scanned configuration only" in r.applicability.explanation


# --- reachability ----------------------------------------------------------

def test_reachability_dependency_always_unproven():
    assert RiskEngine().assess(_f()).reachability.status == "unproven"
    # Installation is never proof of use, even for a corroborated dep.
    f = _f(sources=["trivy", "osv-scanner"])
    assert RiskEngine().assess(f).reachability.status == "unproven"


def test_reachability_service_role_proven():
    f = _f(rule="VULNORA-NEXTJS-003", category="secret", severity=Severity.critical,
           scanner="vulnora-check", asset="lib/supabase-client.ts")
    f.canonical_key = "service-role:0123456789abcdef:browser-exposed"
    r = RiskEngine().assess(f)
    assert r.reachability.status == "proven"
    assert r.reachability.method == "client-code-reference"


def test_reachability_unauthenticated_endpoint_proven():
    for rule in ("VULNORA-NEXTJS-001", "VULNORA-NEXTJS-002"):
        f = _f(rule=rule, category="authorization", scanner="vulnora-check",
               asset="app/api/notes/route.ts", package=None, installed=None)
        r = RiskEngine().assess(f)
        assert r.reachability.status == "proven"
        assert r.reachability.method == "static-auth-check"


def test_reachability_rls_disabled_proven_but_policies_inert():
    f1 = _f(rule="VULNORA-SUPABASE-001", category="authorization",
            scanner="vulnora-check", asset="supabase/migrations/001_init.sql",
            package=None, installed=None)
    assert RiskEngine().assess(f1).reachability.status == "proven"
    for rule in ("VULNORA-SUPABASE-002", "VULNORA-SUPABASE-003"):
        f = _f(rule=rule, category="authorization", scanner="vulnora-check",
               asset="supabase/migrations/001_init.sql",
               package=None, installed=None)
        r = RiskEngine().assess(f)
        assert r.reachability.status == "unproven"
        assert "inert" in r.reachability.explanation


def test_reachability_never_unreachable_without_call_graph():
    findings = [
        _f(), _f(category="sast", scanner="semgrep", package=None, installed=None),
        _f(rule="VULNORA-NEXTJS-001", category="authorization",
           scanner="vulnora-check", package=None, installed=None),
    ]
    for f in findings:
        assert RiskEngine().assess(f).reachability.status != "unreachable"


def test_reachability_sast_unproven():
    f = _f(category="sast", scanner="semgrep", asset="app/page.tsx",
           package=None, installed=None)
    assert RiskEngine().assess(f).reachability.status == "unproven"


# --- confidence ------------------------------------------------------------

def test_confidence_structured_with_evidence_not_numeric():
    f = _f(sources=["trivy", "osv-scanner"])
    r = RiskEngine().assess(f)
    assert r.confidence.level == "corroborated"
    assert r.confidence.evidence == ["osv-scanner", "trivy"]
    assert "%" not in r.confidence.note
    # The finding's own confidence is never overwritten.
    assert f.confidence.value == "corroborated"
    assert r.confidence.level == f.confidence.value


def test_confidence_single_source():
    f = _f(confidence=Confidence.single_source)
    r = RiskEngine().assess(f)
    assert r.confidence.level == "single-source"
    assert r.contributions["confidence"] == -5.0


def test_confidence_invalid_input_raises():
    bad = {"id": "aabbccddeeff0011", "title": "t", "description": "t",
           "category": "dependency", "severity": "high",
           "confidence": "bogus-level", "asset": "", "source_scanner": "trivy",
           "rule_id": "CVE-2020-1", "provenance": "deterministic",
           "first_seen": "2026-01-01T00:00:00+00:00",
           "last_seen": "2026-01-01T00:00:00+00:00"}
    with pytest.raises(ValueError):
        RiskEngine().assess(bad)


def test_confidence_missing_field_raises_not_defaults():
    incomplete = {"id": "aabbccddeeff0011", "title": "t"}
    with pytest.raises(ValueError):
        RiskEngine().assess(incomplete)


def test_assess_rejects_non_finding_inputs():
    for bad in (42, "CVE-2020-1", None, ["x"]):
        with pytest.raises(ValueError):
            RiskEngine().assess(bad)


def test_assess_rejects_unknown_severity():
    bad = {"id": "aabbccddeeff0011", "title": "t", "description": "t",
           "category": "dependency", "severity": "apocalyptic",
           "confidence": "single-source", "asset": "", "source_scanner": "trivy",
           "rule_id": "CVE-2020-1", "provenance": "deterministic",
           "first_seen": "2026-01-01T00:00:00+00:00",
           "last_seen": "2026-01-01T00:00:00+00:00"}
    with pytest.raises(ValueError):
        RiskEngine().assess(bad)


# --- CVSS provenance --------------------------------------------------------

def test_parse_cvss_vector_v3_and_v4():
    assert parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == (
        "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert parse_cvss_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == (
        "4.0", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")


def test_parse_cvss_vector_malformed_or_missing():
    assert parse_cvss_vector(None) == (None, None)
    assert parse_cvss_vector("") == (None, None)
    assert parse_cvss_vector("not-a-vector") == (None, None)
    assert parse_cvss_vector("CVSS:9.9/AV:N") == ("9.9", "CVSS:9.9/AV:N")


def test_cvss_detail_entry_never_invents_version():
    e = cvss_detail_entry(9.1, None, "ghsa")
    assert e == {"score": 9.1, "version": None, "vector": None, "authority": "ghsa"}
    e = cvss_detail_entry(None, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "osv")
    assert e["score"] is None
    assert e["version"] == "3.1"


@pytest.mark.parametrize("scores,expected", [
    ([9.1, 7.5], (True, 1.6)),
    ([9.1, 8.1], (True, 1.0)),   # exactly the threshold counts
    ([9.1, 8.2], (False, 0.9)),
    ([9.1], (False, None)),
    ([None, None], (False, None)),
    ([9.1, None], (False, None)),
    ([], (False, None)),
])
def test_cvss_disagreement_threshold(scores, expected):
    assert cvss_disagreement_for(scores) == expected


def test_trivy_cvss_v3_and_v4_vectors_preserved():
    root = Path("/tmp")
    data = {"Results": [{"Target": "package-lock.json", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2026-75604", "PkgName": "next",
        "InstalledVersion": "14.2.32", "FixedVersion": "15.5.24",
        "Severity": "CRITICAL", "Title": "t",
        "CVSS": {"ghsa": {"V3Score": 9.1, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
                 "nvd": {"V40Score": 7.5, "V40Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}},
        "CweIDs": ["CWE-22", "CWE-400"]}]}]}
    findings = _parse_trivy(root, data)
    assert len(findings) == 1
    f = findings[0]
    assert f.cvss_score == 9.1 and f.cvss_source == "ghsa"
    assert f.nvd_score == 7.5
    assert f.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert f.cvss_version == "3.1"  # V3 preferred; V4 not conflated with it
    assert f.cvss_by_authority["ghsa"]["version"] == "3.1"
    assert f.cvss_by_authority["nvd"]["version"] == "4.0"
    assert f.cvss_by_authority["nvd"]["score"] == 7.5
    assert f.cvss_disagreement is True
    assert f.cvss_disagreement_amount == 1.6
    assert f.cwes == ["CWE-22", "CWE-400"]


def test_trivy_cvss_v4_only_records_v4():
    root = Path("/tmp")
    data = {"Results": [{"Target": "package-lock.json", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2020-9", "PkgName": "x",
        "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1",
        "Severity": "HIGH", "Title": "t",
        "CVSS": {"ghsa": {"V40Score": 8.2, "V40Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}},
        "CweIDs": []}]}]}
    f = _parse_trivy(root, data)[0]
    assert f.cvss_score == 8.2 and f.cvss_version == "4.0"


def _osv_data(vuln: dict) -> dict:
    return {"results": [{"source": {"path": "package-lock.json"}, "packages": [{
        "package": {"name": "next", "version": "14.2.32"},
        "vulnerabilities": [vuln]}]}]}


def test_osv_severity_vector_preserved_without_invented_score():
    root = Path("/tmp")
    data = _osv_data({
        "id": "GHSA-p293-qw3h-jr36",
        "aliases": ["CVE-2026-75604", "CVE-2026-75605"],
        "summary": "s",
        "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-22"]},
        "severity": [{"type": "CVSS_V3",
                      "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
        "affected": [{"ranges": [{"type": "SEMVER", "events": [
            {"introduced": "0"}, {"fixed": "15.5.24"}]}]}]})
    f = _parse_osv(root, data)[0]
    assert f.cvss_score is None  # OSV reports no numeric score; none invented
    assert f.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert f.cvss_version == "3.1"
    assert f.cvss_by_authority["osv"]["score"] is None
    assert f.cvss_by_authority["osv"]["cvss_type"] == "CVSS_V3"
    assert f.cve_aliases == ["CVE-2026-75604", "CVE-2026-75605"]
    assert f.cve == "CVE-2026-75604"


def test_osv_malformed_severity_entries_ignored():
    root = Path("/tmp")
    data = _osv_data({
        "id": "GHSA-xxxx-yyyy-zzzz", "aliases": [],
        "summary": "s",
        "database_specific": {"severity": "HIGH"},
        "severity": [{"type": "CVSS_V3", "score": "garbage"},
                     {"type": "unknown", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": []})
    f = _parse_osv(root, data)[0]
    # The first entry is malformed (not a CVSS vector); the second is a
    # well-formed vector, so it is kept — nothing is invented, nothing
    # crashes.
    assert f.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert f.cvss_version == "3.1"


def test_cvss_disagreement_survives_merge():
    trivy = _f(rule="CVE-2020-1", scanner="trivy", cvss_score=9.1,
               cvss_source="ghsa", nvd_score=7.5,
               cvss_by_authority={"ghsa": {"score": 9.1, "version": "3.1",
                                           "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                           "authority": "ghsa"},
                                  "nvd": {"score": 7.5, "version": "3.1",
                                          "vector": None, "authority": "nvd"}})
    osv = _f(rule="CVE-2020-1", scanner="osv-scanner",
             cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
             cvss_version="3.1",
             cvss_by_authority={"osv": {"score": None, "version": "3.1",
                                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                        "authority": "osv"}})
    merged = dedupe([trivy, osv])
    assert len(merged) == 1
    m = merged[0]
    assert m.cvss_disagreement is True
    assert m.cvss_disagreement_amount == 1.6
    assert m.cvss_by_authority["ghsa"]["score"] == 9.1
    assert m.cvss_by_authority["osv"]["score"] is None
    assert m.cvss_by_authority["osv"]["vector"].startswith("CVSS:3.1")
    assert m.risk is None  # merge never carries a member's risk


def test_cvss_missing_score_is_unavailable_not_zero():
    f = _f(cvss_score=None, nvd_score=None)
    assert f.cvss_score is None
    assert f.cvss_disagreement is False
    assert f.cvss_disagreement_amount is None


# --- exposure --------------------------------------------------------------

def test_exposure_service_role_high():
    f = _f(rule="VULNORA-NEXTJS-003", category="secret", severity=Severity.critical,
           scanner="vulnora-check", asset="lib/supabase-client.ts")
    f.canonical_key = "service-role:0123456789abcdef:browser-exposed"
    r = RiskEngine().assess(f)
    assert r.exposure.level == "high"
    assert r.exposure.categories == ["browser-exposed-credential"]


def test_exposure_unauthenticated_endpoint_high():
    f = _f(rule="VULNORA-NEXTJS-001", category="authorization",
           scanner="vulnora-check", asset="app/actions/notes.ts",
           package=None, installed=None)
    assert RiskEngine().assess(f).exposure.level == "high"


def test_exposure_rls_inert_policies_not_double_counted():
    for rule in ("VULNORA-SUPABASE-002", "VULNORA-SUPABASE-003"):
        f = _f(rule=rule, category="authorization", scanner="vulnora-check",
               asset="supabase/migrations/001_init.sql",
               package=None, installed=None)
        r = RiskEngine().assess(f)
        assert r.exposure.level == "low"
        assert r.exposure.categories == ["permissive-policy-inert-while-rls-off"]
    f1 = _f(rule="VULNORA-SUPABASE-001", category="authorization",
            scanner="vulnora-check", asset="supabase/migrations/001_init.sql",
            package=None, installed=None)
    assert RiskEngine().assess(f1).exposure.level == "high"


def test_exposure_dependency_unknown_not_low():
    r = RiskEngine().assess(_f())
    assert r.exposure.level == "unknown"
    assert r.contributions["exposure"] == 0.0


def test_exposure_secret_medium_when_shipping_unknown():
    f = _f(rule="jwt-token", category="secret", scanner="trivy",
           asset=".env.local", package=None, installed=None)
    r = RiskEngine().assess(f)
    assert r.exposure.level == "medium"


# --- redaction round-trip (Phase 5 F-R1 precedent) --------------------------

def test_risk_survives_redaction_round_trip():
    f = _f(rule="CVE-2026-75604", severity=Severity.critical,
           cve="CVE-2026-75604", cvss_score=9.1, nvd_score=7.5,
           cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
           cvss_version="3.1")
    r = RiskEngine(discovery=_disc_no_pages()).assess(f)
    f.risk = r
    dumped = redact_finding_dict(f.model_dump(mode="json"))
    assert dumped["risk"]["score"] == 50.0
    assert dumped["risk"]["applicability"]["status"] == "not_applicable_in_config"
    assert dumped["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert dumped["risk"]["explanation"]
    restored = Finding.model_validate(dumped)
    assert restored.risk is not None
    assert restored.risk.score == 50.0
    assert restored.cvss_disagreement is True


def test_old_assessment_without_risk_validates():
    old = {"id": "aabbccddeeff0011", "title": "t", "description": "t",
           "category": "dependency", "severity": "critical",
           "confidence": "corroborated", "asset": "package-lock.json",
           "source_scanner": "trivy", "rule_id": "CVE-2020-1",
           "provenance": "deterministic",
           "first_seen": "2026-01-01T00:00:00+00:00",
           "last_seen": "2026-01-01T00:00:00+00:00"}
    f = Finding.model_validate(old)
    assert f.risk is None
    assert f.cvss_score is None
    assert f.cvss_disagreement is False
    r = RiskEngine().assess(f)
    assert r.score > 0


# --- Phase 7 review fixes (independent review, 2026-12-01) ---------------
# D1: a secret merely present in source was reachability "proven"
# (its own explanation admitted reachability "is not established"),
# inflating a high single-source secret to 75.0 / critical.
# D2: any VULNORA-NEXTJS-003 finding was treated as a browser-exposed
# service-role credential, although the check fires for any
# NEXT_PUBLIC_ secret and for service-role references alike.
# D3: the CVE-2026-75604 verdict recorded "app-router-only" evidence
# even when discovery said the project was not App-Router-only.
# D4/D5: Trivy _cvss paired a score with the other version's vector,
# and always emitted empty ghsa/nvd authority entries.

def test_review_secret_in_source_reachability_is_unproven():
    # D1: high, single-source, secret in source:
    # 75 + 0 (applicable) - 10 (unproven) - 5 (single-source)
    # + 5 (medium exposure) = 65.0 high — NOT 75.0 critical.
    f = _f(rule="jwt-token", category="secret", scanner="trivy",
           asset=".env.local", package=None, installed=None,
           severity=Severity.high, confidence=Confidence.single_source)
    r = RiskEngine().assess(f)
    assert r.reachability.status == "unproven"
    assert r.reachability.method == "no-call-graph"
    assert "not establish" in r.reachability.explanation
    assert r.exposure.level == "medium"
    assert r.score == 65.0
    assert r.band == "high"


def test_review_nextjs_003_non_service_role_key_not_browser_exposed():
    # D2: NEXTJS-003 fires for ANY NEXT_PUBLIC_ secret in .env, not
    # only the service-role key. A NEXT_PUBLIC_API_KEY finding is a
    # secret in source (medium, unproven) — not a browser-exposed
    # privileged credential (proven + high).
    f = _f(rule="VULNORA-NEXTJS-003", category="secret",
           severity=Severity.critical, scanner="vulnora-check",
           asset=".env.local", package=None, installed=None,
           key_name="NEXT_PUBLIC_API_KEY")
    r = RiskEngine().assess(f)
    assert r.reachability.status == "unproven"
    assert r.exposure.level == "medium"
    assert r.exposure.categories == ["secret-in-source"]


def test_review_nextjs_003_service_role_key_in_env_is_browser_exposed():
    # D2 (positive case, must keep working): the NEXT_PUBLIC_
    # service-role key in .env IS browser-exposed by the prefix.
    f = _f(rule="VULNORA-NEXTJS-003", category="secret",
           severity=Severity.critical, scanner="vulnora-check",
           asset=".env.local", package=None, installed=None,
           key_name="NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY")
    r = RiskEngine().assess(f)
    assert r.reachability.status == "proven"
    assert r.reachability.method == "client-code-reference"
    assert r.exposure.level == "high"
    assert r.exposure.categories == ["browser-exposed-credential"]
    assert r.score == 100.0


def test_review_nextjs_003_client_code_reference_unresolved_is_browser_exposed():
    # D2 (positive case): the client-code sub-check matched
    # `service_role` in client-side code even though the key name
    # could not be resolved — that IS service-role browser exposure.
    f = _f(rule="VULNORA-NEXTJS-003", category="secret",
           severity=Severity.critical, scanner="vulnora-check",
           asset="lib/supabase-client.ts", package=None, installed=None)
    r = RiskEngine().assess(f)
    assert r.reachability.status == "proven"
    assert r.exposure.level == "high"


def test_review_server_only_service_role_key_not_browser_exposed():
    # D2: a service-role key in a SERVER-only file (no NEXT_PUBLIC_
    # prefix, no client-code reference) is a secret in source, not a
    # browser-exposed credential — key_name alone is not exposure.
    f = _f(rule="jwt", category="secret", severity=Severity.critical,
           scanner="gitleaks", asset=".env", package=None, installed=None,
           key_name="SUPABASE_SERVICE_ROLE_KEY")
    r = RiskEngine().assess(f)
    assert r.reachability.status == "unproven"
    assert r.exposure.level == "medium"
    assert r.exposure.categories == ["secret-in-source"]


def test_review_semgrep_service_role_rule_is_browser_exposed():
    # D2 (positive case): the Semgrep service-role rule matches only
    # the NEXT_PUBLIC_ form of the key, so it is browser exposure.
    f = _f(rule="rules.vulnora-supabase-service-role-in-code",
           category="secret", severity=Severity.critical,
           scanner="semgrep", asset="lib/supabase-client.ts",
           package=None, installed=None)
    r = RiskEngine().assess(f)
    assert r.reachability.status == "proven"
    assert r.exposure.level == "high"


def test_review_cve_75604_evidence_never_claims_app_router_only_unless_true():
    # D3: discovery with no pages/ dir but NOT App-Router-only (here:
    # not even a Next.js project) — the verdict still holds (no
    # pages/ alone defeats the Pages+App conjunction) but the evidence
    # must not claim "app-router-only".
    f = _f(rule="CVE-2026-75604", severity=Severity.critical,
           cve="CVE-2026-75604", package="next", installed="14.2.32")
    disc = Discovery(root="/tmp/x", is_nextjs=False)
    disc.has_pages_dir = False
    disc.app_router_only = False
    r = RiskEngine(discovery=disc).assess(f)
    assert r.applicability.status == "not_applicable_in_config"
    assert r.score == 50.0
    assert "app-router-only" not in r.applicability.evidence
    assert "App-Router-only" not in r.applicability.explanation
    assert "no-pages-dir" in r.applicability.evidence
    # And the App-Router-only case still records the evidence.
    r2 = RiskEngine(discovery=_disc_no_pages()).assess(f)
    assert "app-router-only" in r2.applicability.evidence


def _trivy_cvss_finding(cvss: dict):
    root = Path("/tmp")
    data = {"Results": [{"Target": "package-lock.json", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2020-9", "PkgName": "x",
        "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1",
        "Severity": "HIGH", "Title": "t", "CVSS": cvss, "CweIDs": []}]}]}
    return _parse_trivy(root, data)[0]


def test_review_trivy_cvss_score_never_paired_with_other_version_vector():
    # D4: a V3 score with only a V40 vector (and vice versa) must not
    # be labelled with the other version — version stays None, never
    # invented from the mismatched vector.
    f = _trivy_cvss_finding(
        {"ghsa": {"V3Score": 9.1,
                  "V40Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"}})
    assert f.cvss_score == 9.1
    assert f.cvss_version is None
    assert f.cvss_vector is None
    assert f.cvss_by_authority["ghsa"]["score"] == 9.1
    assert f.cvss_by_authority["ghsa"]["version"] is None
    f2 = _trivy_cvss_finding(
        {"ghsa": {"V40Score": 9.0,
                  "V3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"}})
    assert f2.cvss_score == 9.0
    assert f2.cvss_version is None
    assert f2.cvss_by_authority["ghsa"]["version"] is None


def test_review_trivy_cvss_display_vector_never_borrowed_from_nvd():
    # D4: a GHSA score with no GHSA vector must not display the NVD
    # vector/version — the NVD vector stays in by_authority["nvd"].
    f = _trivy_cvss_finding(
        {"ghsa": {"V3Score": 9.1},
         "nvd": {"V3Score": 7.5,
                 "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}})
    assert f.cvss_score == 9.1
    assert f.nvd_score == 7.5
    assert f.cvss_vector is None
    assert f.cvss_version is None
    assert f.cvss_by_authority["nvd"]["vector"] == \
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


def test_review_trivy_cvss_no_empty_authority_entries():
    # D5: an authority that reported nothing gets no entry — a finding
    # with no CVSS at all carries an empty by_authority, so the report
    # renders "No CVSS score recorded" instead of a provenance block
    # full of "no numeric score" lines.
    f = _trivy_cvss_finding({})
    assert f.cvss_by_authority == {}
    assert f.cvss_score is None
    f2 = _trivy_cvss_finding(
        {"ghsa": {"V3Score": 9.1,
                  "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}})
    assert set(f2.cvss_by_authority) == {"ghsa"}
