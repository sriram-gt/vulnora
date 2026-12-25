"""Phase 5 Stage 1 tests: Finding model (PD-5 fields), cache format v2,
and the status -> disposition rename (PD-8, §4.12).

Fixture totals must be UNCHANGED at this stage (54/0) — no merging
behaviour is added here.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli.cache import CACHE_FORMAT_VERSION, Cache, build_cache_keys
from vulnora_cli.discovery import discover
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, FindingGroup, Provenance, Severity,
    canonical_key_for, canonical_merge, canonical_rule_for, dedupe,
    dependency_alias_set, dependency_canonical_key, _highest_version,
)
from vulnora_cli.scanners import _parse_osv, _parse_trivy
from vulnora_cli.store import save_assessment

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"
CLEAN = REPO / "fixtures" / "clean-nextjs-supabase"


def _f(rule="R1", asset="a.ts", scanner="semgrep", **kw):
    return Finding.new(title="t", description="d", category="sast",
                       severity=Severity.high, confidence=Confidence.single_source,
                       source_scanner=scanner, rule_id=rule, asset=asset,
                       provenance=Provenance.deterministic, **kw)


def test_old_assessment_json_status_only_validates():
    """Old JSON (only `status`, no new fields) validates; disposition
    defaults from status."""
    raw = _f().model_dump(mode="json")
    raw.pop("disposition")
    for field in ("canonical_id", "canonical_key", "canonical_rule",
                  "credential_token", "key_name", "contributing_rule_ids",
                  "cvss_by_source", "fixed_versions", "remediations",
                  "severities_by_source", "severity_disagreement", "cwes",
                  "merged_from", "disposition_conflict", "member_coverage",
                  "group_id", "related_finding_ids"):
        raw.pop(field, None)
    raw["status"] = "acknowledged"
    f = Finding.model_validate(raw)
    assert f.status == "acknowledged"
    assert f.disposition == "acknowledged"
    assert f.canonical_id is None
    assert f.credential_token is None
    assert f.contributing_rule_ids == []
    assert f.severity_disagreement is False


def test_both_present_disagreeing_disposition_wins(caplog):
    """Both present and disagreeing -> disposition wins, status synced,
    warning logged."""
    raw = _f().model_dump(mode="json")
    raw["status"] = "open"
    raw["disposition"] = "false-positive"
    with caplog.at_level("WARNING", logger="vulnora_cli.normalize"):
        f = Finding.model_validate(raw)
    assert f.disposition == "false-positive"
    assert f.status == "false-positive"
    assert any("disposition wins" in r.message for r in caplog.records)


def test_finding_new_status_disposition_sync():
    f = _f(status="acknowledged")
    assert f.status == "acknowledged" and f.disposition == "acknowledged"
    f2 = _f(disposition="resolved")
    assert f2.status == "resolved" and f2.disposition == "resolved"
    f3 = _f()
    assert f3.status == "open" and f3.disposition == "open"


def test_direct_assignment_keeps_sync():
    f = _f()
    f.status = "acknowledged"
    assert f.disposition == "acknowledged"
    f.disposition = "false-positive"
    assert f.status == "false-positive"


def test_status_disposition_sync_through_dedupe():
    a = _f("R1", scanner="semgrep", disposition="acknowledged")
    b = _f("R1", scanner="trivy", disposition="acknowledged")
    merged = dedupe([a, b])
    assert len(merged) == 1
    assert merged[0].status == merged[0].disposition == "acknowledged"


def test_fingerprint_unchanged():
    assert Finding.fingerprint("gitleaks", "jwt", ".env.local", 3) == \
        Finding.fingerprint("gitleaks", "jwt", ".env.local", 3)
    # Known pre-Phase-5 value for the fixture's service-role jwt finding.
    assert Finding.fingerprint("gitleaks", "jwt", ".env.local", 3) == "8dd2447e12d41b24"


def test_no_evidence_truncated_field():
    assert "evidence_truncated" not in Finding.model_fields
    f = _f()
    assert not hasattr(f, "evidence_truncated")


def test_evidence_observed_this_scan_default():
    e = Evidence(file="a.ts", line=1, excerpt="x")
    assert e.observed_this_scan is True
    e2 = Evidence.model_validate({"file": "a.ts", "line": 1, "excerpt": "x"})
    assert e2.observed_this_scan is True


def test_finding_group_model():
    g = FindingGroup(id="a" * 16, kind="rls-table", key="rls:notes:001_init.sql",
                     title="RLS not enforced on table notes",
                     member_ids=["b" * 16], member_rule_ids=["VULNORA-SUPABASE-001"])
    assert g.member_ids == ["b" * 16]
    assert FindingGroup.model_validate(g.model_dump(mode="json")) == g


def test_cache_format_version_is_4():
    # Phase 7 bumped the format from 2 to 3: parse-time CVSS provenance
    # fields (cvss_vector / cvss_version / cvss_by_authority) cannot be
    # recomputed from a stale v2 entry, so v2 entries are invalidated
    # and re-parsed once. Risk itself needs no bump (post-merge, never
    # cached) — the bump is for the CVSS fields, not for risk.
    # PR #10 round 4 bumped the format from 3 to 4: Semgrep rule_ids
    # are now normalized to the `rules.<rule-id>` form at parse time, so
    # a stale v3 entry written by a scan invoked outside the repo root
    # carries cwd-dependent long-form ids that must never be served.
    assert CACHE_FORMAT_VERSION == 4


def _make_project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text(json.dumps(
        {"name": "proj", "dependencies": {"next": "14.0.0"}}))
    (root / "package-lock.json").write_text(json.dumps(
        {"name": "proj", "lockfileVersion": 3, "packages": {}}))
    (root / "app" / "page.ts").write_text("export default function Page() { return 1; }\n")
    return root


def _make_result():
    from vulnora_cli.scanners import STATUS_OK, ScannerResult
    return ScannerResult(findings=[_f("CVE-2020-1", asset="package-lock.json",
                                      scanner="trivy")], status=STATUS_OK)


def test_v1_cache_entry_is_invalidated(tmp_path):
    """T-15 (cache part): a format-v1 entry is a miss/invalid under v2."""
    root = _make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], _make_result()) is True
    assert c.lookup(keys["trivy"]).status == "hit"
    path = c.dir / f"trivy-{keys['trivy'].key[:24]}.json"
    entry = json.loads(path.read_text())
    entry["format_version"] = 1  # simulate a pre-Phase-5 entry
    path.write_text(json.dumps(entry))
    lookup = c.lookup(keys["trivy"])
    assert lookup.status == "invalidated"
    assert lookup.result is None
    assert "format version 1" in lookup.reason


def test_new_fields_survive_cache_round_trip(tmp_path):
    root = _make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    finding = _f("CVE-2020-1", asset="package-lock.json", scanner="trivy")
    finding.canonical_id = "c" * 16
    finding.canonical_key = "service-role:0123456789abcdef:browser-exposed"
    finding.credential_token = "0123456789abcdef"
    finding.key_name = "SUPABASE_SERVICE_ROLE_KEY"
    finding.contributing_rule_ids = ["jwt", "VULNORA-NEXTJS-003"]
    finding.cvss_by_source = {"trivy": 9.8}
    finding.severities_by_source = {"trivy": "critical"}
    finding.severity_disagreement = True
    finding.evidence = [Evidence(file="x", line=1, excerpt="e",
                                 scanner_rule_id="jwt", observed_this_scan=False)]
    from vulnora_cli.scanners import STATUS_OK, ScannerResult
    assert c.store(keys["trivy"], ScannerResult(findings=[finding], status=STATUS_OK)) is True
    lookup = c.lookup(keys["trivy"])
    assert lookup.status == "hit"
    got = lookup.result.findings[0]
    assert got.canonical_id == "c" * 16
    assert got.canonical_key == "service-role:0123456789abcdef:browser-exposed"
    assert got.credential_token == "0123456789abcdef"
    assert got.key_name == "SUPABASE_SERVICE_ROLE_KEY"
    assert got.contributing_rule_ids == ["jwt", "VULNORA-NEXTJS-003"]
    assert got.cvss_by_source == {"trivy": 9.8}
    assert got.severities_by_source == {"trivy": "critical"}
    assert got.severity_disagreement is True
    assert got.evidence[0].observed_this_scan is False
    assert got.status == got.disposition == "open"


# --- Phase 5 Stage 3 (PD-9, §4.5): rule-id aliasing -----------------------

def test_canonical_rule_alias_table():
    # Aliased secret class: Trivy's native `jwt-token` and Gitleaks'
    # `jwt` are the same class.
    assert canonical_rule_for("trivy", "jwt-token") == "secret-jwt"
    assert canonical_rule_for("gitleaks", "jwt") == "secret-jwt"
    # Any other secret rule maps to itself — its own canonical rule,
    # never a silent `jwt` fallback.
    assert canonical_rule_for("trivy", "aws-access-key") == "aws-access-key"
    assert canonical_rule_for("gitleaks", "generic-api-key") == "generic-api-key"
    # Semgrep: the `rules.` namespace prefix is stripped; the stored
    # rule_id is unchanged (only canonical_rule is stripped).
    assert canonical_rule_for(
        "semgrep", "rules.vulnora-supabase-service-role-in-code") == \
        "vulnora-supabase-service-role-in-code"
    assert canonical_rule_for("semgrep", "vulnora-nextjs-001") == "vulnora-nextjs-001"
    # Unknown scanner / empty id: no canonical rule known.
    assert canonical_rule_for("osv-scanner", "CVE-2020-8203") is None
    assert canonical_rule_for("trivy", "") is None


def test_trivy_secret_uses_native_rule_id_stage5(tmp_path):
    """Stage 5 (Option A, §4.5): the Stage 3 bridge is removed — the
    stored rule_id is Trivy's native `jwt-token`, not "jwt". The L1
    dedupe no longer merges the Trivy secret with its Gitleaks
    counterpart (new fingerprint ee15ed89…, not 8dd2447e…); the L2
    canonical merge reunites them (see T-5/T-8). `canonical_rule`
    still carries the aliased class from the native id."""
    root = tmp_path / "proj"
    root.mkdir()
    data = {"Results": [{"Target": ".env.local", "Secrets": [
        {"RuleID": "jwt-token",
         "Match": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=***",
         "StartLine": 3}]}]}
    findings = _parse_trivy(root, data)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "jwt-token"
    assert f.title.startswith("Secret detected: jwt-token")
    assert f.canonical_rule == "secret-jwt"
    # Native id survives in the evidence scanner_rule_id.
    assert f.evidence[0].scanner_rule_id == "jwt-token"
    # New fingerprint: the Trivy secret no longer shares the Gitleaks
    # jwt id (8dd2447e12d41b24) — the L2 pass reunites them instead.
    assert f.id == "ee15ed893d31e0f5"
    assert f.id != "8dd2447e12d41b24"


def _osv_vuln(vid, aliases, severity="HIGH"):
    return {"id": vid, "aliases": aliases, "summary": "s",
            "database_specific": {"severity": severity, "cwe_ids": ["CWE-79"]},
            "affected": []}


def _osv_report(path, vulns):
    return {"results": [{"source": {"path": path}, "packages": [
        {"package": {"name": "lodash", "version": "4.17.20"},
         "vulnerabilities": vulns}]}]}


def test_t6_dependency_alias_sets(tmp_path):
    """T-6 (key/alias level): an OSV GHSA with no CVE alias and a Trivy
    CVE for the same vuln do NOT merge (different alias sets); the same
    GHSA on both sides merges. Positive control: an OSV GHSA *with* a
    CVE alias prefers the CVE as rule_id, so it keys exactly like the
    Trivy CVE finding (the existing L1 merge path)."""
    root = tmp_path / "proj"
    root.mkdir()
    # GHSA with no CVE alias: rule_id stays the GHSA id, cve is None.
    ghsa_only = _parse_osv(root, _osv_report(
        "package-lock.json", [_osv_vuln("GHSA-2026-0001", [])]))[0]
    assert ghsa_only.rule_id == "GHSA-2026-0001"
    assert ghsa_only.cve is None
    ghsa_key = dependency_canonical_key(
        dependency_alias_set(ghsa_only.rule_id, ghsa_only.cve), ghsa_only.asset)
    # Trivy CVE for the "same" vuln: a different alias set, a different key.
    trivy_key = dependency_canonical_key(
        dependency_alias_set("CVE-2026-0001"), "package-lock.json")
    assert ghsa_key != trivy_key
    assert dependency_alias_set("GHSA-2026-0001") != dependency_alias_set("CVE-2026-0001")
    # Same GHSA on both sides merges.
    same_ghsa_key = dependency_canonical_key(
        dependency_alias_set("GHSA-2026-0001"), "package-lock.json")
    assert ghsa_key == same_ghsa_key
    # OSV GHSA *with* a CVE alias prefers the CVE: same key as Trivy.
    ghsa_with_cve = _parse_osv(root, _osv_report(
        "package-lock.json",
        [_osv_vuln("GHSA-2026-0002", ["CVE-2026-0002"])]))[0]
    assert ghsa_with_cve.rule_id == "CVE-2026-0002"
    assert ghsa_with_cve.cve == "CVE-2026-0002"
    assert dependency_canonical_key(
        dependency_alias_set(ghsa_with_cve.rule_id, ghsa_with_cve.cve),
        ghsa_with_cve.asset) == dependency_canonical_key(
            dependency_alias_set("CVE-2026-0002"), "package-lock.json")
    # The alias set itself carries both ids when both are given.
    assert dependency_alias_set("GHSA-2026-0002", ["CVE-2026-0002"]) == (
        "CVE-2026-0002", "GHSA-2026-0002")


def test_t7_osv_asset_normalization_subdirectory(tmp_path):
    """T-7 (normalized-asset level): a lockfile in a subdirectory —
    Trivy reports the repo-relative path, OSV used to report only the
    basename. Both sides must now produce the same canonical key."""
    root = tmp_path / "proj"
    (root / "apps" / "web").mkdir(parents=True)
    vuln = _osv_vuln("GHSA-2026-0001", ["CVE-2026-0001"])
    # Absolute source path under the project root.
    abs_found = _parse_osv(
        root, _osv_report(str(root / "apps" / "web" / "package-lock.json"), [vuln]))[0]
    assert abs_found.asset == "apps/web/package-lock.json"
    # Already-relative source path: unchanged.
    rel_found = _parse_osv(
        root, _osv_report("apps/web/package-lock.json", [vuln]))[0]
    assert rel_found.asset == "apps/web/package-lock.json"
    # Root-level lockfile: unchanged from the old behaviour.
    root_found = _parse_osv(
        root, _osv_report(str(root / "package-lock.json"), [vuln]))[0]
    assert root_found.asset == "package-lock.json"
    # Same canonical key as the Trivy side's repo-relative asset.
    key_osv = dependency_canonical_key(
        dependency_alias_set(abs_found.rule_id, abs_found.cve), abs_found.asset)
    key_trivy = dependency_canonical_key(
        dependency_alias_set("CVE-2026-0001"), "apps/web/package-lock.json")
    assert key_osv == key_trivy


# --- Phase 5 Stage 4 (PD-4/PD-12, §4.4): L1 union merge ------------------

def _mk(*, rule, scanner, severity, asset="package-lock.json",
        title="t", description="d", **kw):
    return Finding.new(title=title, description=description,
                       category=kw.pop("category", "dependency"),
                       severity=severity, confidence=Confidence.single_source,
                       source_scanner=scanner, rule_id=rule, asset=asset,
                       provenance=Provenance.deterministic, **kw)


def test_t2_union_merge_field_by_field(caplog):
    """T-2: merged finding carries every member's rule id, sources,
    evidence, severities, CVSS, fixed versions and remediations —
    nothing lost (field-by-field assertion vs members). Members are
    given one forced shared id: in production L1 members share an id
    only when they share (rule_id, asset, line), so forcing the id is
    what exercises the union rules over distinct rule ids here — the
    same rules the Stage 5 canonical merge reuses. The forced shared
    id also trips the collision guard (distinct triples, one id),
    which is the guard working as designed."""
    members = [
        _mk(rule="R1", scanner="gitleaks", severity=Severity.critical,
            asset="a.ts", title="short", description="d1",
            category="secret", cwe="CWE-798", cve="CVE-2026-1",
            package="pkg", installed_version="1.0.0", fixed_version="1.0.0",
            cvss_score=9.8, cvss_source="ghsa", remediation="r1",
            evidence=[Evidence(file="a.ts", line=1, excerpt="e1", scanner_rule_id="R1"),
                      Evidence(file="a.ts", line=2, excerpt="e2", scanner_rule_id="R1")]),
        _mk(rule="R2", scanner="semgrep", severity=Severity.high,
            asset="b.ts", title="a much longer title here",
            description="a longer description here",
            category="sast", cwe="CWE-79", cve="CVE-2026-2",
            package="pkg2", installed_version="2.0.0", fixed_version="1.2.0",
            cvss_score=7.5, cvss_source="nvd",
            remediation="a much longer remediation text",
            disposition="acknowledged",
            evidence=[Evidence(file="b.ts", line=5, excerpt="e3", scanner_rule_id="R2")]),
        _mk(rule="R3", scanner="trivy", severity=Severity.medium,
            asset="a.ts", title="mid", description="d3",
            category="dependency", cwe=None, cve=None,
            package=None, installed_version=None, fixed_version="1.10.0",
            cvss_score=None, remediation="r3",
            evidence=[Evidence(file="a.ts", line=1, excerpt="e4",
                               scanner_rule_id="R3")]),
        _mk(rule="R4", scanner="osv-scanner", severity=Severity.low,
            asset="c.ts", title="t4", description="d4",
            category="dependency", cwe="CWE-89", cve=None,
            package=None, installed_version=None, fixed_version="latest",
            cvss_score=5.0, cvss_source="osv", remediation="r4",
            evidence=[Evidence(file="c.ts", line=1, excerpt="e5", scanner_rule_id="R4")]),
    ]
    for m in members:
        m.id = "a1b2c3d4e5f60718"
    members[0].first_seen = "2026-01-01T00:00:00+00:00"
    members[0].last_seen = "2026-01-02T00:00:00+00:00"
    members[1].first_seen = "2026-01-03T00:00:00+00:00"
    members[1].last_seen = "2026-01-04T00:00:00+00:00"
    # Pin the other two members inside the same window, or their
    # now() timestamps would dominate the min/max.
    members[2].first_seen = "2026-01-01T12:00:00+00:00"
    members[2].last_seen = "2026-01-02T12:00:00+00:00"
    members[3].first_seen = "2026-01-01T12:00:00+00:00"
    members[3].last_seen = "2026-01-02T12:00:00+00:00"
    with caplog.at_level("WARNING", logger="vulnora_cli.normalize"):
        merged_list = dedupe(members)
    assert len(merged_list) == 1
    merged = merged_list[0]
    # Union invariant (§4.4): every member rule id in the union, every
    # member represented in merged_from.
    assert merged.contributing_rule_ids == ["R1", "R2", "R3", "R4"]
    assert len(merged.contributing_rule_ids) == len({m.rule_id for m in members})
    assert len(merged.merged_from) == 4
    assert {e["id"] for e in merged.merged_from} == {"a1b2c3d4e5f60718"}
    assert {e["rule_id"] for e in merged.merged_from} == {"R1", "R2", "R3", "R4"}
    # The guard fired for the forced shared id (distinct triples).
    assert any("distinct" in r.message and "share finding id" in r.message
               for r in caplog.records)
    # Sources: sorted union.
    assert merged.sources == ["gitleaks", "osv-scanner", "semgrep", "trivy"]
    # Title/description/remediation: longest wins; losers in merged_from.
    assert merged.title == "a much longer title here"
    assert merged.description == "a longer description here"
    assert merged.remediation == "a much longer remediation text"
    assert merged.remediations == sorted(
        {"r1", "a much longer remediation text", "r3", "r4"})
    # Severity: max wins, never lowered; disagreement recorded.
    assert merged.severity == Severity.critical
    assert merged.severities_by_source == {
        "gitleaks": "critical", "semgrep": "high",
        "trivy": "medium", "osv-scanner": "low"}
    assert merged.severity_disagreement is True
    # CVSS: per-source scores kept; display follows nvd > ghsa > osv.
    assert merged.cvss_by_source == {
        "gitleaks": 9.8, "semgrep": 7.5, "osv-scanner": 5.0}
    assert merged.cvss_score == 7.5
    assert merged.cvss_source == "nvd"
    # Fixed versions: union sorted (lexicographic sort); a non-semver
    # value ("latest") means the display is the first sorted value,
    # not a semver max.
    assert merged.fixed_versions == ["1.0.0", "1.10.0", "1.2.0", "latest"]
    assert merged.fixed_version == "1.0.0"
    # CWE: union kept; single-valued fields keep the max-severity
    # member's (gitleaks/critical) values.
    assert merged.cwes == ["CWE-79", "CWE-798", "CWE-89"]
    assert merged.cwe == "CWE-798"
    assert merged.cve == "CVE-2026-1"
    assert merged.package == "pkg"
    assert merged.installed_version == "1.0.0"
    # Evidence: complete union — 5 distinct (file, line, rule) triples,
    # including the same-line different-rule pair (a.ts:1 R1 vs R3).
    assert len(merged.evidence) == 5
    assert {(e.file, e.line, e.scanner_rule_id) for e in merged.evidence} == {
        ("a.ts", 1, "R1"), ("a.ts", 2, "R1"), ("b.ts", 5, "R2"),
        ("a.ts", 1, "R3"), ("c.ts", 1, "R4")}
    assert not hasattr(merged, "evidence_truncated")
    # Confidence: ≥2 distinct scanners → corroborated.
    assert merged.confidence == Confidence.corroborated
    # first_seen min / last_seen max.
    assert merged.first_seen == "2026-01-01T00:00:00+00:00"
    assert merged.last_seen == "2026-01-04T00:00:00+00:00"
    # Winner's category/owasp/impact/provenance/disposition; the loser's
    # acknowledged disposition is preserved in merged_from, not lost.
    assert merged.category == "secret"
    assert merged.owasp == "A07:2025" or merged.owasp is None
    assert merged.disposition == "open"
    assert merged.status == merged.disposition == "open"
    assert any(e["rule_id"] == "R2" and e["disposition"] == "acknowledged"
               for e in merged.merged_from)


def test_highest_version_semver_vs_sorted():
    # Numeric semver compare, not lexicographic: 14 > 4, 1.10 > 1.2.
    assert _highest_version(["4.17.20", "4.17.21", "14.0.0"]) == "14.0.0"
    assert _highest_version(["1.10.0", "1.2.0", "1.0.0"]) == "1.10.0"
    # Any non-semver value → display is the first sorted value.
    assert _highest_version(["1.0.0", "latest"]) == "1.0.0"
    assert _highest_version([]) is None


def test_t3_severity_disagreement_trivy_osv():
    """T-3: synthetic Trivy(high)/OSV(critical) merge → display critical,
    disagreement recorded, both severities in severities_by_source."""
    trivy = _mk(rule="CVE-2020-8203", scanner="trivy", severity=Severity.high,
                cvss_score=7.5, cvss_source="ghsa", fixed_version="4.17.21",
                cwe="CWE-400", evidence=[Evidence(
                    file="package-lock.json", excerpt="lodash — CVE-2020-8203",
                    scanner_rule_id="CVE-2020-8203")])
    osv = _mk(rule="CVE-2020-8203", scanner="osv-scanner",
              severity=Severity.critical,
              cvss_score=None, fixed_version="4.17.21",
              cwe="CWE-400", evidence=[Evidence(
                  file="package-lock.json", excerpt="lodash — CVE-2020-8203",
                  scanner_rule_id="CVE-2020-8203")])
    # Natural L1 merge: same rule_id, asset, line (None).
    assert trivy.id == osv.id
    merged = dedupe([trivy, osv])
    assert len(merged) == 1
    assert merged[0].severity == Severity.critical
    assert merged[0].severity_disagreement is True
    assert merged[0].severities_by_source == {
        "trivy": "high", "osv-scanner": "critical"}
    assert merged[0].sources == ["osv-scanner", "trivy"]
    assert merged[0].contributing_rule_ids == ["CVE-2020-8203"]
    assert merged[0].confidence == Confidence.corroborated


def test_t4_evidence_preservation_12_excerpts(tmp_path):
    """T-4 (stored-completeness part only; the HTML render part is
    Stage 8): 12 excerpts in → all 12 present in the stored finding
    and in the assessment JSON; no evidence_truncated field; the dedupe
    key (file, line, scanner_rule_id) keeps same-line different-rule
    excerpts, while an exact-duplicate triple collapses to one."""
    ev1 = [Evidence(file=f"f{i}.ts", line=i, excerpt=f"excerpt-{i}",
                    scanner_rule_id="R1") for i in range(5)]
    ev1.append(Evidence(file="same.ts", line=7, excerpt="shared-line-R1",
                        scanner_rule_id="R1"))
    ev2 = [Evidence(file=f"g{i}.ts", line=i, excerpt=f"excerpt-g{i}",
                    scanner_rule_id="R2") for i in range(5)]
    ev2.append(Evidence(file="same.ts", line=7, excerpt="shared-line-R2",
                        scanner_rule_id="R2"))
    # One exact duplicate of an ev1 triple: must NOT grow the union.
    ev2.append(Evidence(file="f0.ts", line=0, excerpt="excerpt-0",
                        scanner_rule_id="R1"))
    a = _mk(rule="R1", scanner="trivy", severity=Severity.high, asset="x.ts",
            evidence=ev1)
    b = _mk(rule="R1", scanner="semgrep", severity=Severity.high, asset="x.ts",
            evidence=ev2)
    assert a.id == b.id
    merged = dedupe([a, b])
    assert len(merged) == 1
    assert len(merged[0].evidence) == 12
    excerpts = {e.excerpt for e in merged[0].evidence}
    assert {f"excerpt-{i}" for i in range(5)} <= excerpts
    assert {f"excerpt-g{i}" for i in range(5)} <= excerpts
    assert {"shared-line-R1", "shared-line-R2"} <= excerpts
    assert not hasattr(merged[0], "evidence_truncated")
    # ... and all 12 survive into the stored assessment JSON.
    root = _make_project(tmp_path)
    data = save_assessment(root, discover(root), merged,
                           {"trivy": "ok", "semgrep": "ok"}, target=str(root))
    assert len(data["findings"]) == 1
    assert len(data["findings"][0]["evidence"]) == 12
    assert "evidence_truncated" not in json.dumps(data)


def test_t4_html_report_renders_10_plus_details(tmp_path):
    """T-4 (HTML render half, Stage 8 / PD-12): the report shows the
    first 10 excerpts inline and the rest behind a plain <details>
    expand naming the total count — while the stored finding keeps
    all 12. Also: a severity disagreement, a merged finding's
    contributing rules, a group, and an unresolved-credential note
    are all rendered; a dependency finding (no token, not a secret)
    gets no unresolved-credential note."""
    from vulnora_cli.report import render_html

    ev = [Evidence(file=f"f{i}.ts", line=i, excerpt=f"excerpt-{i}",
                   scanner_rule_id="R1") for i in range(12)]
    ev[11].observed_this_scan = False
    merged = _mk(rule="R1", scanner="trivy", severity=Severity.high,
                 asset="x.ts", evidence=ev)
    merged.severity_disagreement = True
    merged.severities_by_source = {"trivy": "high", "osv-scanner": "critical"}
    merged.contributing_rule_ids = ["R1", "R2"]
    merged.merged_from = [{"id": "a" * 16, "rule_id": "R1",
                           "source_scanner": "trivy", "asset": "x.ts",
                           "title": "t", "description": "d",
                           "severity": "high"}]
    unresolved = _mk(rule="jwt", scanner="gitleaks", severity=Severity.high,
                     asset=".env.local", category="secret",
                     credential_token=None, key_name="SOME_KEY")
    dep = _mk(rule="CVE-2020-8203", scanner="trivy", severity=Severity.high,
              asset="package-lock.json", category="dependency",
              credential_token=None)
    group = FindingGroup(id="g" * 16, kind="rls-table",
                         key="rls:notes:001_init.sql",
                         title="Row Level Security not enforced on table notes",
                         member_ids=[dep.id],
                         member_rule_ids=["VULNORA-SUPABASE-001"])
    dep.group_id = group.id
    root = _make_project(tmp_path)
    data = save_assessment(root, discover(root), [merged, unresolved, dep],
                           {"trivy": "ok", "gitleaks": "ok"},
                           target=str(root), finding_groups=[group])
    assert len(data["findings"][0]["evidence"]) == 12  # stored: complete
    out = render_html(data)
    # First 10 excerpts inline (before the <details>), rest inside it.
    assert "<details><summary>Show all 12 excerpts</summary>" in out
    head, _, tail = out.partition("<details>")
    assert all(f"excerpt-{i}" in head for i in range(10))
    assert all(f"excerpt-{i}" in tail for i in (10, 11))
    assert "carried forward — not observed this scan" in tail
    # Per-source label + disagreement + merged rules.
    assert "[R1]" in out
    assert "Severity disagreement (osv-scanner=critical, trivy=high)" in out
    assert "display severity is the highest reported" in out
    assert "Merged from 1 finding(s) — contributing rules: R1, R2." in out
    # Unresolved credential: only the secret finding gets the note.
    assert out.count("Credential identity unresolved — not merged") == 1
    # Group rendered with its member listed, not merged.
    assert "Finding groups" in out
    assert "Row Level Security not enforced on table notes" in out
    assert "rls:notes:001_init.sql" in out
    assert "Grouped: Row Level Security not enforced" in out


def test_t19_by_scanner_counts_by_sources(tmp_path):
    """T-19: summary.by_scanner counts by `sources` — a corroborated
    finding counts under both scanners. `total` is unchanged."""
    merged = dedupe([
        _mk(rule="CVE-2020-8203", scanner="trivy", severity=Severity.high,
            evidence=[Evidence(file="package-lock.json",
                               excerpt="lodash", scanner_rule_id="CVE-2020-8203")]),
        _mk(rule="CVE-2020-8203", scanner="osv-scanner", severity=Severity.high,
            evidence=[Evidence(file="package-lock.json",
                               excerpt="lodash", scanner_rule_id="CVE-2020-8203")]),
    ])
    single = _mk(rule="VULNORA-NEXTJS-001", scanner="semgrep",
                 severity=Severity.medium, asset="app/page.tsx",
                 category="sast")
    root = _make_project(tmp_path)
    data = save_assessment(root, discover(root), merged + [single],
                           {"trivy": "ok", "osv-scanner": "ok", "semgrep": "ok"},
                           target=str(root))
    assert data["summary"]["total"] == 2
    # The corroborated CVE finding counts under BOTH trivy and
    # osv-scanner; the singleton semgrep finding under semgrep only.
    assert data["summary"]["by_scanner"] == {
        "osv-scanner": 1, "semgrep": 1, "trivy": 1}
    assert data["summary"]["by_scanner"]["trivy"] == 1
    assert data["summary"]["by_scanner"]["osv-scanner"] == 1
    assert data["summary"]["by_scanner"]["semgrep"] == 1


def test_dedupe_collision_guard_logs(caplog):
    """Collision guard: two distinct (rule_id, asset, line) triples
    forced to share one id log a warning; the merge still proceeds."""
    a = _mk(rule="R1", scanner="trivy", severity=Severity.high, asset="a.ts")
    b = _mk(rule="R2", scanner="trivy", severity=Severity.high, asset="b.ts")
    a.id = b.id = "b" * 16
    with caplog.at_level("WARNING", logger="vulnora_cli.normalize"):
        merged = dedupe([a, b])
    assert len(merged) == 1
    assert any("distinct" in r.message and "share finding id" in r.message
               for r in caplog.records)


def test_dedupe_is_order_independent():
    """The union merge must not depend on input order (the old
    first-wins merge did)."""
    kwargs = dict(rule="CVE-2020-8203", asset="package-lock.json")
    t = _mk(scanner="trivy", severity=Severity.high, cvss_score=7.5,
            cvss_source="ghsa", fixed_version="4.17.21",
            title="trivy title is longer than the osv one",
            description="trivy description", **kwargs)
    o = _mk(scanner="osv-scanner", severity=Severity.critical,
            cvss_score=None, fixed_version="4.17.21",
            title="osv", description="osv description", **kwargs)
    # Pin timestamps: Finding.new stamps now(), so two independently
    # built pairs would differ in last_seen even with identical merges.
    for m in (t, o):
        m.first_seen = "2026-01-01T00:00:00+00:00"
        m.last_seen = "2026-01-02T00:00:00+00:00"
    fwd = dedupe([t, o])[0].model_dump(mode="json")
    t2 = _mk(scanner="trivy", severity=Severity.high, cvss_score=7.5,
             cvss_source="ghsa", fixed_version="4.17.21",
             title="trivy title is longer than the osv one",
             description="trivy description", **kwargs)
    o2 = _mk(scanner="osv-scanner", severity=Severity.critical,
             cvss_score=None, fixed_version="4.17.21",
             title="osv", description="osv description", **kwargs)
    for m in (t2, o2):
        m.first_seen = "2026-01-01T00:00:00+00:00"
        m.last_seen = "2026-01-02T00:00:00+00:00"
    rev = dedupe([o2, t2])[0].model_dump(mode="json")
    assert fwd == rev


# --- Phase 5 Stage 5 (PD-1/PD-2/PD-3, §4.1/§4.2): L2 canonical pass ------

# Tokens below are synthetic test values (16 hex), not real credentials.
_TOKEN_SERVICE = "cd888de6e05acc80"
_TOKEN_ANON = "67644776d7d60a4b"
_TOKEN_OTHER = "0123456789abcdef"


def _secret(rule="jwt", scanner="gitleaks", asset=".env.local", line=3,
            token=_TOKEN_SERVICE, key_name="NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
            severity=Severity.critical, category="secret"):
    return Finding.new(
        title=f"Secret detected: {rule}" + (f" ({key_name})" if key_name else ""),
        description="d", category=category, severity=severity,
        confidence=Confidence.single_source, source_scanner=scanner,
        rule_id=rule, asset=asset,
        evidence=[Evidence(file=asset, line=line, excerpt="e",
                           scanner_rule_id=rule)],
        provenance=Provenance.deterministic,
        credential_token=token, key_name=key_name)


def test_t1_canonical_keys():
    """T-1: service-role 4 findings -> same key; anon-key jwt -> a
    different key; two SUPABASE-003 -> different keys; GET vs POST 002
    -> different keys. Unresolved (token None) -> no key at all."""
    service = [
        _secret("jwt", "gitleaks", ".env.local", 3),
        _secret("jwt-token", "trivy", ".env.local", 3,
                key_name="LIC_SUPABASE_SERVICE_ROLE_KEY"),
        _secret("VULNORA-NEXTJS-003", "vulnora-check", ".env.local", 3),
        _secret("VULNORA-NEXTJS-003", "vulnora-check",
                "lib/supabase-client.ts", 5),
        _secret("rules.vulnora-supabase-service-role-in-code", "semgrep",
                "lib/supabase-client.ts", 5),
    ]
    keys = {canonical_key_for(f) for f in service}
    assert keys == {f"service-role:{_TOKEN_SERVICE}:browser-exposed"}
    anon = _secret("jwt", "gitleaks", ".env.local", 2, token=_TOKEN_ANON,
                   key_name="NEXT_PUBLIC_SUPABASE_ANON_KEY",
                   severity=Severity.high)
    assert canonical_key_for(anon) == \
        f"secret:secret-jwt:{_TOKEN_ANON}:.env.local"
    assert canonical_key_for(anon) not in keys
    # Two SUPABASE-003 findings (same rule/asset, different lines) and
    # GET vs POST 002 (same rule/asset, different lines) stay distinct
    # by construction: their keys are their fingerprints.
    rls_003 = [
        Finding.new(title="t", description="d", category="authorization",
                    severity=Severity.medium, confidence=Confidence.single_source,
                    source_scanner="vulnora-check",
                    rule_id="VULNORA-SUPABASE-003",
                    asset="supabase/migrations/001_init.sql",
                    evidence=[Evidence(file="supabase/migrations/001_init.sql",
                                       line=ln, excerpt="create policy",
                                       scanner_rule_id="VULNORA-SUPABASE-003")],
                    provenance=Provenance.vulnora_check)
        for ln in (4, 6)]
    assert canonical_key_for(rls_003[0]) != canonical_key_for(rls_003[1])
    assert canonical_key_for(rls_003[0]) == rls_003[0].id
    get_post = [
        Finding.new(title="t", description="d", category="authorization",
                    severity=Severity.high, confidence=Confidence.single_source,
                    source_scanner="vulnora-check",
                    rule_id="VULNORA-NEXTJS-002",
                    asset="app/api/notes/route.ts",
                    evidence=[Evidence(file="app/api/notes/route.ts",
                                       line=ln, excerpt="handler",
                                       scanner_rule_id="VULNORA-NEXTJS-002")],
                    provenance=Provenance.vulnora_check)
        for ln in (4, 9)]
    assert canonical_key_for(get_post[0]) != canonical_key_for(get_post[1])
    assert canonical_key_for(get_post[0]) == get_post[0].id
    # Unresolved: no key, never merges.
    unresolved = _secret("jwt", "gitleaks", ".env.local", 3, token=None)
    assert canonical_key_for(unresolved) is None


def test_t5_line_drift_tolerance():
    """T-5: Gitleaks jwt at line 3 + Trivy jwt-token at line 5 (same
    file, same credential) -> same canonical key, one merged secret
    finding. The L1 fingerprint splits on the line; the L2 key does
    not contain a line, so drift cannot silently un-merge them."""
    gitleaks = _secret("jwt", "gitleaks", ".env.local", 3,
                       token=_TOKEN_ANON,
                       key_name="NEXT_PUBLIC_SUPABASE_ANON_KEY",
                       severity=Severity.high)
    trivy = _secret("jwt-token", "trivy", ".env.local", 5,
                    token=_TOKEN_ANON,
                    key_name="NEXT_PUBLIC_SUPABASE_ANON_KEY",
                    severity=Severity.high)
    assert gitleaks.id != trivy.id  # L1 splits on the line drift
    assert canonical_key_for(gitleaks) == canonical_key_for(trivy)
    # Capture member ids BEFORE the merge: the survivor object is
    # mutated in place (its id becomes the canonical id).
    gitleaks_id, trivy_id = gitleaks.id, trivy.id
    out, groups = canonical_merge(dedupe([gitleaks, trivy]))
    assert len(out) == 1
    assert groups == []
    merged = out[0]
    assert merged.canonical_id == hashlib.sha256(
        f"secret:secret-jwt:{_TOKEN_ANON}:.env.local".encode()).hexdigest()[:16]
    assert merged.id == merged.canonical_id
    assert merged.canonical_key == \
        f"secret:secret-jwt:{_TOKEN_ANON}:.env.local"
    assert merged.sources == ["gitleaks", "trivy"]
    assert merged.contributing_rule_ids == ["jwt", "jwt-token"]
    assert {e["id"] for e in merged.merged_from} == {gitleaks_id, trivy_id}
    assert len(merged.evidence) == 2  # both lines' evidence survives


def test_t46_stale_v2_cache_entry_recomputes_canonical_rule():
    """T-46 (coordinator decision, §4.5/§5.2): a stale v2-style cached
    finding (canonical_rule=None, stored before Stage 3 populated it)
    derives its canonical_rule in the L2 pass — deterministically from
    (source_scanner, rule_id) — and merges correctly. No cache format
    bump to v3: the recomputation is exact because canonical_rule is a
    pure function of (scanner, rule_id)."""
    # Stale Trivy entry: bridge-era stored rule_id "jwt", no
    # canonical_rule. The alias table maps ("trivy", "jwt") to
    # "secret-jwt", exactly as the native "jwt-token" maps.
    stale_trivy = _secret("jwt", "trivy", ".env.local", 3,
                          token=_TOKEN_ANON,
                          key_name="NEXT_PUBLIC_SUPABASE_ANON_KEY",
                          severity=Severity.high)
    stale_trivy.canonical_rule = None
    # Stale Gitleaks entry: rule_id "jwt", no canonical_rule.
    stale_gitleaks = _secret("jwt", "gitleaks", ".env.local", 2,
                             token=_TOKEN_ANON,
                             key_name="NEXT_PUBLIC_SUPABASE_ANON_KEY",
                             severity=Severity.high)
    stale_gitleaks.canonical_rule = None
    assert canonical_key_for(stale_trivy) == \
        f"secret:secret-jwt:{_TOKEN_ANON}:.env.local"
    assert stale_trivy.canonical_rule == "secret-jwt"
    assert canonical_key_for(stale_gitleaks) == \
        f"secret:secret-jwt:{_TOKEN_ANON}:.env.local"
    assert stale_gitleaks.canonical_rule == "secret-jwt"
    # Line drift between the stale pair (3 vs 2) still merges: the key
    # has no line in it. (Member ids captured before the merge: the
    # survivor is mutated in place.)
    trivy_id, gitleaks_id = stale_trivy.id, stale_gitleaks.id
    out, _ = canonical_merge([stale_trivy, stale_gitleaks])
    assert len(out) == 1
    assert out[0].canonical_rule == "secret-jwt"
    assert out[0].sources == ["gitleaks", "trivy"]
    assert {e["id"] for e in out[0].merged_from} == {trivy_id, gitleaks_id}
    # A stale finding whose rule is NOT aliased still derives its own
    # canonical rule (native id), never a silent "jwt" fallback.
    stale_other = _secret("aws-access-key", "trivy", ".env.local", 9,
                          token=_TOKEN_OTHER, key_name="AWS_ACCESS_KEY_ID",
                          severity=Severity.high)
    stale_other.canonical_rule = None
    assert canonical_key_for(stale_other) == \
        f"secret:aws-access-key:{_TOKEN_OTHER}:.env.local"
    assert stale_other.canonical_rule == "aws-access-key"


@contextmanager
def _fixture_copy(tmp_path: Path, src: Path, name: str):
    """Copy of a fixture, removed on exit: /tmp is a 512 MB tmpfs and
    the 500 MB pre-flight floor leaves only ~12 MB of headroom, so
    fixture copies must not accumulate across the suite. Excludes
    path-bound identity state (.vulnora/history.json, state.json,
    history.lock) — the fixture directory accumulates git-ignored
    Phase 4 artefacts from in-place verification scans, and copying
    them would make the copy inherit a foreign project_id.
    .vulnora/assessments/ (backfill source) and cache/ (path-
    independent keys) are kept, so the first scan is warm."""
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


def _scan(copy: Path, extra_args: list[str] | None = None) -> dict:
    from vulnora_cli.__main__ import main
    rc = main(["scan", str(copy)] + (extra_args or []))
    # Phase 9: sandboxed OSV is unavailable on this VM — no offline DBs
    # are cached and the DB host returns 403, so they cannot be
    # provisioned here. A cold (--no-cache) scan is therefore partial
    # (exit 3) with OSV the only incomplete scanner; a warm scan (cache
    # hit) is complete (exit 0). The assessment is written either way
    # and the finding content is the full 51-finding baseline — the
    # tests below assert that content. Any other incompleteness, or a
    # mismatch between the exit code and the incomplete list, fails here.
    assert rc in (0, 3), f"scan failed with exit {rc}"
    assessments = sorted((copy / ".vulnora" / "assessments").glob("*.json"),
                         key=lambda p: p.stat().st_mtime)
    assert assessments
    data = json.loads(assessments[-1].read_text())
    incomplete = data.get("incomplete_scanners") or []
    assert (rc == 0) == (incomplete == []), (
        f"exit {rc} but incomplete_scanners={incomplete}")
    assert incomplete in ([], ["osv-scanner"]), (
        f"unexpected incomplete scanners: {incomplete}")
    return data


def test_t8_vulnerable_fixture_collapse_51(tmp_path, monkeypatch):
    """T-8: vulnerable fixture collapses to 51 (5/21/21/4) on warm and
    --no-cache scans, with identical finding IDs; clean fixture stays 0."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with _fixture_copy(tmp_path, VULN, "vuln-warm") as copy:
        warm = _scan(copy)
        assert warm["summary"]["total"] == 51
        by_sev = warm["summary"]["by_severity"]
        assert (by_sev["critical"], by_sev["high"], by_sev["medium"],
                by_sev["low"]) == (5, 21, 21, 4)
        assert warm["finding_groups"], "RLS group must be stored"
    with _fixture_copy(tmp_path, VULN, "vuln-cold") as copy:
        cold = _scan(copy, ["--no-cache"])
        assert cold["summary"]["total"] == 51
        by_sev = cold["summary"]["by_severity"]
        assert (by_sev["critical"], by_sev["high"], by_sev["medium"],
                by_sev["low"]) == (5, 21, 21, 4)
        # Warm == --no-cache finding IDs: the L2 output must not depend
        # on whether the Trivy secret arrived from a stale v2 cache
        # entry (rule_id "jwt", L1-merged) or a fresh parse
        # (rule_id "jwt-token", split) — both canonicalize identically.
        assert {f["id"] for f in cold["findings"]} == \
            {f["id"] for f in warm["findings"]}
    with _fixture_copy(tmp_path, CLEAN, "clean") as copy:
        clean = _scan(copy)
        assert clean["summary"]["total"] == 0


def test_t9_distinctness_and_rls_group(tmp_path, monkeypatch):
    """T-9: two SUPABASE-003 stay distinct; RLS 001/002/003 grouped (1
    group, 4 members) not merged; GET/POST 002 stay distinct; the
    anon-key finding stays separate from the service-role finding.
    Also pins the Stage 5 member counts: service-role 5 members, anon
    2 members (fresh parse)."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with _fixture_copy(tmp_path, VULN, "vuln") as copy:
        data = _scan(copy, ["--no-cache"])
    findings = data["findings"]
    by_rule: dict[str, list[dict]] = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)
    # Service-role: exactly one canonical finding, 5 L1 members, all
    # four sources, all four contributing rule ids. Its merged_from
    # includes the two new Stage 5 ids (native Trivy jwt-token id and
    # the line-fixed 003 client id).
    service = [f for f in findings
               if (f.get("canonical_key") or "").startswith("service-role:")]
    assert len(service) == 1
    canon = service[0]
    assert canon["id"] == canon["canonical_id"]
    assert canon["severity"] == "critical"
    assert sorted(canon["sources"]) == [
        "gitleaks", "semgrep", "trivy", "vulnora-check"]
    assert sorted(canon["contributing_rule_ids"]) == [
        "VULNORA-NEXTJS-003", "jwt", "jwt-token",
        "rules.vulnora-supabase-service-role-in-code"]
    assert len(canon["merged_from"]) == 5
    merged_ids = {e["id"] for e in canon["merged_from"]}
    assert "ee15ed893d31e0f5" in merged_ids  # Trivy jwt-token, line 3
    assert "05059aa80e1ae932" in merged_ids  # 003 client, line 5 (PD-7)
    assert "8dd2447e12d41b24" in merged_ids  # Gitleaks jwt, line 3
    assert "6eb312f93cfd2e19" in merged_ids  # 003 env, line 3
    assert "b479de10d5e4965c" in merged_ids  # Semgrep service-role
    # Anon-key: exactly one canonical finding, 2 L1 members, high.
    anon = [f for f in findings
            if (f.get("canonical_key") or "").startswith("secret:")]
    assert len(anon) == 1
    assert anon[0]["severity"] == "high"
    assert sorted(anon[0]["sources"]) == ["gitleaks", "trivy"]
    assert len(anon[0]["merged_from"]) == 2
    assert {e["id"] for e in anon[0]["merged_from"]} == {
        "cb26ebbe185aae17", "83a2290f18fc262d"}
    # Two SUPABASE-003 stay distinct.
    assert len(by_rule["VULNORA-SUPABASE-003"]) == 2
    assert len({f["id"] for f in by_rule["VULNORA-SUPABASE-003"]}) == 2
    # RLS: 1 group, 4 members, not merged.
    groups = data["finding_groups"]
    assert len(groups) == 1
    group = groups[0]
    assert group["kind"] == "rls-table"
    assert group["key"] == "rls:notes:001_init.sql"
    assert group["member_ids"] == sorted(group["member_ids"])
    assert len(group["member_ids"]) == 4
    assert sorted(group["member_rule_ids"]) == [
        "VULNORA-SUPABASE-001", "VULNORA-SUPABASE-002",
        "VULNORA-SUPABASE-003"]
    rls_findings = [f for f in findings
                    if f["rule_id"] in ("VULNORA-SUPABASE-001",
                                        "VULNORA-SUPABASE-002",
                                        "VULNORA-SUPABASE-003")]
    assert len(rls_findings) == 4  # grouped, NOT merged
    assert {f["id"] for f in rls_findings} == set(group["member_ids"])
    for f in rls_findings:
        assert f["group_id"] == group["id"]
        assert sorted(f["related_finding_ids"]) == sorted(
            mid for mid in group["member_ids"] if mid != f["id"])
    # GET vs POST 002 stay distinct (lines 4 and 9).
    assert len(by_rule["VULNORA-NEXTJS-002"]) == 2
    assert sorted(f["evidence"][0]["line"]
                  for f in by_rule["VULNORA-NEXTJS-002"]) == [4, 9]


def test_t18_redaction_merged_service_role(tmp_path, monkeypatch):
    """T-18: the merged service-role finding contains no raw secret
    value, no HMAC preimage, and no key material in any new field —
    grep the stored assessment JSON for the fixture's seeded secret
    values, their full (untruncated) HMACs, and the identity-key
    contents."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with _fixture_copy(tmp_path, VULN, "vuln") as copy:
        data = _scan(copy, ["--no-cache"])
        # Raw values, read from the copy's own .env.local.
        raw_values = []
        for line in (copy / ".env.local").read_text().splitlines():
            if "=" in line and not line.strip().startswith("#"):
                raw_values.append(line.split("=", 1)[1].strip())
        key = bytes.fromhex(
            (copy / ".vulnora" / "identity.key").read_text().strip())
        blob = json.dumps(data)
        service = [f for f in data["findings"]
                   if (f.get("canonical_key") or "").startswith("service-role:")]
        assert len(service) == 1
        service_blob = json.dumps(service[0])
        for raw in raw_values:
            if not raw:
                continue
            assert raw not in blob, f"raw secret value leaked: {raw[:12]}…"
            assert raw not in service_blob
            full_hmac = hmac.new(key, raw.encode(),
                                 hashlib.sha256).hexdigest()
            assert full_hmac not in blob, "full HMAC leaked"
            assert full_hmac not in service_blob
        assert key.hex() not in blob, "identity key material leaked"
        assert key.hex() not in service_blob
        # The 16-hex token is the only secret-derived value present.
        token = service[0]["credential_token"]
        assert token and len(token) == 16
        assert token in blob
        assert service[0]["canonical_key"] == \
            f"service-role:{token}:browser-exposed"
        # No new field carries key material or a preimage.
        for field in ("canonical_id", "canonical_key", "canonical_rule",
                      "credential_token", "key_name", "contributing_rule_ids",
                      "merged_from"):
            assert field in service[0]


def test_stage9_redaction_preserves_secret_canonical_key():
    """Stage 9 review (F-R1): save-time re-redaction must not destroy
    a secret-class canonical key. redact_finding_dict's labelled-secret
    pattern matches `secret:<rule>:<token>:<file>` (the `secret:`
    label plus the rest as the "value"), so before this fix every
    stored secret canonical_key became `secret:***REDACTED***` while
    the in-memory key was correct. The fix passes through only
    well-formed canonical keys (grammar + clean asset part); raw
    secrets elsewhere are still redacted, and a malformed key -- or
    one whose asset part looks secret-like -- is redacted normally."""
    from vulnora_cli.privacy import redact_finding_dict
    good = {
        "canonical_key": "secret:secret-jwt:67644776d7d60a4b:.env.local",
        "credential_token": "67644776d7d60a4b",
        "title": "Secret detected: jwt",
        "evidence": [{"excerpt": "NEXT_PUBLIC_X=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                      "eyJpc3MiOiJ4In0.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
    }
    out = redact_finding_dict(good)
    assert out["canonical_key"] == "secret:secret-jwt:67644776d7d60a4b:.env.local"
    assert out["credential_token"] == "67644776d7d60a4b"
    assert "eyJhbGciOi" not in out["evidence"][0]["excerpt"]
    # The other two key classes also survive.
    assert redact_finding_dict(
        {"canonical_key": "service-role:cd888de6e05acc80:browser-exposed"}
    )["canonical_key"] == "service-role:cd888de6e05acc80:browser-exposed"
    assert redact_finding_dict(
        {"canonical_key": "cve:{CVE-2026-1234,GHSA-abcd1234}:package-lock.json"}
    )["canonical_key"] == "cve:{CVE-2026-1234,GHSA-abcd1234}:package-lock.json"
    # A malformed key, and a key whose asset part carries a JWT, are
    # redacted normally (fail safe: data loss, never a leak).
    assert redact_finding_dict(
        {"canonical_key": "secret:secret-jwt:NOTHEX:.env.local"}
    )["canonical_key"] == "secret:***REDACTED***"
    evil = ("secret:secret-jwt:67644776d7d60a4b:"
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ4In0."
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    assert redact_finding_dict(
        {"canonical_key": evil})["canonical_key"] == "secret:***REDACTED***"


def test_stage9_stored_anon_canonical_key_intact(tmp_path, monkeypatch):
    """Stage 9 review (F-R1, fixture level): the stored assessment
    JSON for the vulnerable fixture keeps the anon-key canonical
    finding's canonical_key intact --
    `secret:secret-jwt:<16-hex token>:.env.local` -- instead of
    `secret:***REDACTED***`. (T-18 asserts the same for the
    service-role key, which survived redaction by accident; the
    anon key is the one the labelled-secret pattern destroyed.)"""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with _fixture_copy(tmp_path, VULN, "vuln") as copy:
        data = _scan(copy, ["--no-cache"])
        anon = [f for f in data["findings"]
                if (f.get("key_name") or "") == "NEXT_PUBLIC_SUPABASE_ANON_KEY"]
        assert len(anon) == 1
        token = anon[0]["credential_token"]
        assert token and len(token) == 16
        assert anon[0]["canonical_key"] == \
            f"secret:secret-jwt:{token}:.env.local"


def test_t20_003_line_fix(tmp_path):
    """T-20: the vulnora-check 003 client finding now carries line 5
    (PD-7, §4.8 — the fixture line contains SERVICE_ROLE uppercase,
    which the case-sensitive _line_no missed). Its new fingerprint id
    is 05059aa80e1ae932; the old line-None id efdd380f18febe19 joins
    id_aliases in Stage 6 (alias assertion belongs there, not here)."""
    from vulnora_cli.checks_nextjs_supabase import run_checks
    with _fixture_copy(tmp_path, VULN, "vuln") as copy:
        checks = run_checks(copy, discover(copy),
                            identity_key=b"\x01" * 32)
    client = [f for f in checks
              if f.rule_id == "VULNORA-NEXTJS-003"
              and f.asset == "lib/supabase-client.ts"]
    assert len(client) == 1
    assert client[0].evidence[0].line == 5
    assert client[0].id == "05059aa80e1ae932"
    assert client[0].id != "efdd380f18febe19"
    # The env-file 003 finding is unaffected (line 3, same id as before).
    env = [f for f in checks
           if f.rule_id == "VULNORA-NEXTJS-003"
           and f.asset == ".env.local"]
    assert len(env) == 1
    assert env[0].evidence[0].line == 3
    assert env[0].id == "6eb312f93cfd2e19"
