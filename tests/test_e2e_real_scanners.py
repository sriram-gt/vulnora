"""Phase 10 SS2-SS3: real-scanner end-to-end tests + fixture baselines.

Every test in this module executes the REAL scanner binaries
(gitleaks, semgrep, trivy, osv-scanner, vulnora-check) through the real
CLI on fresh tmp copies of the fixtures. There are NO mocks here: a
test that says "real" runs the binaries, and the version test hashes
the binaries and runs their ``--version`` probes. All scans are cold
(``--no-cache``) so the scanners actually execute -- a warm scan would
serve the fixture copy's cache without executing anything.

Baselines (layered -- the three numbers are different things, and the
tests pin each layer separately so a change in any layer fails loudly):

* RAW scanner output (pre-normalization, ``scanner_details[].findings``).
  With OSV available: 97 = gitleaks 2 + semgrep 2 + trivy 43 + osv 41
  + vulnora-check 9. On this VM OSV is unavailable, so raw is 56 =
  2 + 2 + 43 + 0 + 9. Verified against the fixture's warm cache
  (2026-12-01, written while the OSV cache was still valid).
* PHASE 0 "54" (8/21/21/4): per-scanner dedup only. OSV's 41 rule_ids
  are a SUBSET of Trivy's 43 (verified: ``osv rule_ids - trivy
  rule_ids == set()``), so OSV contributes zero unique findings; and
  Trivy's 2 secret findings (jwt-token in .env.local) duplicate
  Gitleaks' 2 JWT findings. 97 - 41 - 2 = 54.
* PHASE 5 CANONICAL "51" (5/21/21/4): cross-scanner canonical merge.
  From the 54-set: the service-role canonical (id 814ff0f2385d19cd)
  merges 4 counted members (gitleaks jwt + semgrep service-role rule
  + vulnora-check VULNORA-NEXTJS-003 x2; the trivy member was already
  absorbed into gitleaks in the 54-set) into 1, i.e. -3 criticals
  (8 -> 5). The anon-key canonical (4cb89a29aea32ec6) merges gitleaks
  jwt + trivy jwt-token, but trivy's member was already absorbed, so
  it contributes 1 in the 54-set and 1 canonical: -0. 54 - 3 = 51.
  ``summary.by_scanner`` is canonical MULTI-counted (2/2/43/8 = 55):
  the service-role canonical counts once per source scanner (4x) and
  the anon-key canonical twice, so 51 + 3 + 1 = 55. With OSV
  completing, by_scanner gains ``osv-scanner: 41`` (96 multi-counted).

OSV environment nuance (do NOT "fix" the risk model):
OSV offline DBs cannot be provisioned on this VM (the DB host returns
403), so every cold scan is partial (CLI exit 3, OSV the only
incomplete scanner) and the fixture's OSV cache entries (written
2026-12-01 09:30 UTC) have aged past the 24 h TTL. The canonical
total is STILL 51 because OSV contributed zero unique findings (see
above). Risk bands differ by exactly one finding: with a valid OSV
cache CVE-2026-75604 is corroborated (trivy + osv), confidence 0,
50.0 high, bands 8/18/21/4; without OSV it is single-source,
confidence -5, 45.0 medium, bands 8/17/22/4 -- the documented Phase 7
D6 confidence mechanism. The tests assert the OSV-unavailable variant
as the primary expectation and carry the OSV-available variant as a
clearly-marked environment-aware branch that only applies when the
scan completes (rc 0). The complete branch is NOT exercisable on this
VM; it is grounded in the fixture's own stored assessments from
2026-12-01 (e.g. 63bd981f4b88: osv ok, bands 8/18/21/4, CVE-2026-75604
50.0 high, confidence 0.0, by_scanner incl. osv-scanner 41).

Clean-fixture divergence from the spec: the spec's "every requested
scanner has status ok" is UNACHIEVABLE on this VM for OSV. The honest
variant implemented here asserts OSV is recorded as unavailable
(never silently ok), 0 findings, and the partial reason is OSV-only.

Finding identity: the two canonical ids above are stable across scan
roots (canonical keys, not raw rule ids). The Semgrep
dangerouslySetInnerHTML finding's id is NOT root-stable: its rule_id
embeds the rules-config path as Semgrep renders it, which depends on
the process working directory (``rules.vulnora-nextjs-...`` when run
from the repo root vs ``home.hatch.workspace.vulnora.rules....``
otherwise). The full 51-id set is therefore asserted run-to-run on
the SAME copy (same process, same cwd), never against the in-place
fixture assessment. This cwd-dependence is a known low-severity
identity quirk (counts, severity and risk are unaffected); it is
documented here, not fixed here.

Environment: /tmp is a 512 MB tmpfs vs the 500 MB pre-flight floor,
so tests set VULNORA_MIN_TMP_MB=10 (same as the other real-scan
tests). Fixture copies live in private ``tempfile.mkdtemp`` dirs
(prefix ``vulnora-e2e-``), never under the shared
``/tmp/pytest-of-root`` -- a concurrent workstream deleted that tree
mid-scan during Phase 10 and broke a live Trivy run -- and only the
test's own dir is removed on exit. Do NOT run the full backend suite
concurrently with these tests.
"""
from __future__ import annotations

import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"
CLEAN = REPO / "fixtures" / "clean-nextjs-supabase"

ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner"}
ALL5 = set(ALL_SCANNERS) | {"vulnora-check"}

# Pinned scanner versions (tools/checksums.json, all status "verified").
PINNED_VERSIONS = {
    "gitleaks": "8.30.1",
    "trivy": "0.76.2",
    "osv-scanner": "2.7.1",
    "semgrep": "1.79.0",
}

# Canonical (Phase 5) baseline: 51 findings, 5/21/21/4.
CANONICAL_TOTAL = 51
CANONICAL_SEVERITY = {
    "critical": 5, "high": 21, "medium": 21, "low": 4, "info": 0}
# Canonical multi-counted by_scanner when OSV is unavailable (no osv key).
CANONICAL_BY_SCANNER_PARTIAL = {
    "gitleaks": 2, "semgrep": 2, "trivy": 43, "vulnora-check": 8}
# Canonical multi-counted by_scanner when OSV completes (osv's 41 all
# merge into Trivy canonicals, each counting once under osv-scanner).
CANONICAL_BY_SCANNER_COMPLETE = dict(
    CANONICAL_BY_SCANNER_PARTIAL, **{"osv-scanner": 41})

# Raw per-scanner counts (scanner_details[].findings), per OSV state.
RAW_COUNTS_PARTIAL = {
    "gitleaks": 2, "semgrep": 2, "trivy": 43,
    "osv-scanner": 0, "vulnora-check": 9}
RAW_COUNTS_COMPLETE = dict(RAW_COUNTS_PARTIAL, **{"osv-scanner": 41})

# Risk bands by OSV state (finding["risk"]["band"] / ["score"]).
BANDS_PARTIAL = {
    "critical": 8, "high": 17, "medium": 22,
    "low": 4, "minimal": 0, "unassessed": 0}
BANDS_COMPLETE = {
    "critical": 8, "high": 18, "medium": 21,
    "low": 4, "minimal": 0, "unassessed": 0}
# CVE-2026-75604 (score, band, confidence contribution) by OSV state.
CVE_75604_PARTIAL = (45.0, "medium", -5.0)
CVE_75604_COMPLETE = (50.0, "high", 0.0)

# Canonical ids that are stable across scan roots (verified: identical
# in the in-place fixture assessment and in tmp-copy scans).
SERVICE_ROLE_CANONICAL = "814ff0f2385d19cd"
ANON_KEY_CANONICAL = "4cb89a29aea32ec6"

RISK_MODEL_VERSION = "risk-model-v1"
CONTRIBUTION_KEYS = {
    "severity", "applicability", "reachability", "confidence", "exposure"}
# Phase 6 verification states (remediation_detail["verification"]).
VERIFICATION_STATES = {
    "verified", "partially_verified", "unverified",
    "no_known_fix", "not_applicable"}


@contextmanager
def fixture_copy(name: str):
    """Fresh copy of a fixture in a PRIVATE mkdtemp dir (never an
    in-place scan -- another agent shares the fixtures -- and never
    under the shared /tmp/pytest-of-root: a concurrent workstream
    deleted that tree mid-scan during Phase 10 and broke a live
    Trivy run. Only this test's own dir is removed, on exit).
    Identity state (history/state/lock) is excluded so the copy
    starts clean; assessments + cache are kept, exactly like the
    other real-scan tests. Removed on exit: /tmp is a 512 MB tmpfs
    and copies must not accumulate."""
    import tempfile

    src = REPO / "fixtures" / name
    base = Path(tempfile.mkdtemp(prefix="vulnora-e2e-"))
    copy = base / name

    def _skip_identity_state(directory, names):
        if Path(directory).name == ".vulnora":
            return {"history.json", "state.json", "history.lock"} & set(names)
        return set()

    shutil.copytree(src, copy, ignore=_skip_identity_state)
    try:
        yield copy
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _assessment_files(copy: Path) -> set[Path]:
    return set((copy / ".vulnora" / "assessments").glob("*.json"))


def _latest_assessment(copy: Path) -> tuple[dict, str]:
    """Newest assessment JSON in the copy, as (parsed, raw text)."""
    adir = copy / ".vulnora" / "assessments"
    latest = sorted(adir.glob("*.json"),
                    key=lambda p: p.stat().st_mtime)[-1]
    text = latest.read_text()
    return json.loads(text), text


def _scan_cold(copy: Path) -> tuple[int, dict, str, bool]:
    """Run a REAL cold CLI scan (``--no-cache`` forces every scanner
    to execute) and return (rc, assessment, raw_text, is_new_file).
    ``is_new_file`` proves the assessment came from THIS scan, not
    from the assessments copied in with the fixture."""
    from vulnora_cli.__main__ import main as cli_main

    before = _assessment_files(copy)
    rc = cli_main(["scan", str(copy), "--no-cache"])
    data, text = _latest_assessment(copy)
    after = _assessment_files(copy)
    assert after - before, "scan wrote no new assessment file"
    assert data["id"] not in {p.stem for p in before}, (
        "latest assessment predates this scan")
    return rc, data, text, True


def _assert_real_scan_exit(rc: int, copy: Path) -> bool:
    """A real CLI scan exits 0 when every scanner is ok, or 3 (partial)
    when OSV is the only incomplete scanner. On this VM the OSV offline
    DBs cannot be provisioned (the DB host returns 403 Forbidden), so a
    live OSV run is unavailable and any scan whose OSV cache entry has
    expired (24 h TTL) is partial -- the finding totals the tests assert
    are unaffected. Anything else is a real failure. Returns True when
    the job was partial. Same contract as _assert_real_scan_exit in
    test_remediation_state.py / _assert_real_scan_job in
    test_scan_jobs.py -- deliberately not weakened to accept arbitrary
    partials."""
    if rc == 0:
        return False
    assert rc == 3, rc
    _data, _text = _latest_assessment(copy)
    assert _data["incomplete_scanners"] == ["osv-scanner"], (
        _data.get("incomplete_scanners"))
    return True


def _assert_scanner_statuses(data: dict, partial: bool) -> None:
    """Every expected scanner is present, exactly the four non-OSV
    scanners are ok, and OSV is either ok (complete scan) or honestly
    reported unavailable -- never silently ok, never silently absent."""
    status = data["scanner_status"]
    assert sorted(status) == sorted(ALL5), status
    for name in ("gitleaks", "semgrep", "trivy", "vulnora-check"):
        assert status[name] == "ok", (name, status[name])
    if partial:
        assert status["osv-scanner"].startswith("unavailable:"), status
        assert "OSV" in status["osv-scanner"], status
        assert data["incomplete_scanners"] == ["osv-scanner"]
    else:
        assert status["osv-scanner"] == "ok", status
        assert data["incomplete_scanners"] == []
    details = data["scanner_details"]
    assert sorted(details) == sorted(ALL5), details
    for name in ("gitleaks", "semgrep", "trivy", "vulnora-check"):
        assert details[name]["status"] == "ok", (name, details[name])
    assert details["osv-scanner"]["status"] == (
        "unavailable" if partial else "ok"), details["osv-scanner"]


def _assert_finding_completeness(data: dict) -> None:
    """Every finding carries evidence, a full risk record
    (risk-model-v1, 0-100 score, band, all five contributions, an
    explanation) and remediation detail with a known verification
    state. A scan that drops any of these is a regression, even if
    the headline count is right."""
    for f in data["findings"]:
        assert f["evidence"], f["id"]
        for ev in f["evidence"]:
            assert ev.get("file") and ev.get("scanner_rule_id"), (f["id"], ev)
        risk = f["risk"]
        assert risk is not None, f["id"]
        assert risk["model_version"] == RISK_MODEL_VERSION, f["id"]
        assert isinstance(risk["score"], (int, float)), f["id"]
        assert 0 <= risk["score"] <= 100, f["id"]
        assert risk["band"] in {
            "critical", "high", "medium", "low", "minimal"}, f["id"]
        assert set(risk["contributions"]) == CONTRIBUTION_KEYS, f["id"]
        assert risk["explanation"], f["id"]
        assert f["remediation"], f["id"]
        detail = f["remediation_detail"]
        assert detail is not None, f["id"]
        for key in ("id", "type", "title", "explanation"):
            assert detail.get(key), (f["id"], key)
        assert detail["verification"] in VERIFICATION_STATES, (
            f["id"], detail["verification"])


def _fixture_secret_values() -> list[str]:
    """Secret VALUES from the vulnerable fixture's .env.local, read at
    test time (never hardcoded here): the two fake JWTs and the AWS
    docs-example key. Key NAMES are not secrets and may legitimately
    appear; values must never appear in persisted output."""
    values = []
    for line in (VULN / ".env.local").read_text().splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        if "KEY" in key and value:
            values.append(value)
    assert len(values) == 3, values  # anon JWT, service-role JWT, AWS key
    return values


# --- Scanner versions -------------------------------------------------------

def test_real_scanner_versions_are_pinned_and_verified():
    """REAL check, no scan: tools/checksums.json pins the four scanner
    versions, and the CLI's own integrity verification confirms the
    binaries on disk are those pinned releases -- hash-verified, then
    version-probed by executing the binary. An upgrade that changes a
    version without updating the manifest (and this test) fails here
    instead of silently changing scan output downstream."""
    from vulnora_cli.integrity import (
        load_manifest, verify_binary, verify_semgrep)
    from vulnora_cli.scanners import resolve_tool

    manifest = load_manifest()
    assert manifest is not None, "tools/checksums.json missing/unreadable"
    for name, version in PINNED_VERSIONS.items():
        entry = manifest["binaries"][name]
        assert entry["version"] == version, (name, entry)
        assert entry["status"] == "verified", (name, entry)

    for name in ("gitleaks", "trivy", "osv-scanner"):
        path = resolve_tool(name)
        assert path, f"no trusted binary resolves for {name}"
        result = verify_binary(name, path, manifest=manifest)
        assert result.ok, (name, result.detail)
        assert result.version == PINNED_VERSIONS[name], (name, result)
    result = verify_semgrep(manifest=manifest)
    assert result.ok, result.detail
    assert result.version == PINNED_VERSIONS["semgrep"], result


# --- Vulnerable fixture -----------------------------------------------------

def test_real_scanners_vulnerable_fixture_cold(monkeypatch):
    """REAL cold scan of fixtures/vulnerable-nextjs-supabase: every
    scanner executes, raw counts match the documented baseline,
    normalization + canonical dedup produce 51 (5/21/21/4), risk bands
    follow the OSV-state variant, and no secret leaks into the
    persisted assessment."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy("vulnerable-nextjs-supabase") as copy:
        rc, data, text, _ = _scan_cold(copy)
        partial = _assert_real_scan_exit(rc, copy)

        # Statuses: exact scanner set, non-OSV ok, OSV honestly reported.
        _assert_scanner_statuses(data, partial)

        # Raw per-scanner counts (scanner_details[].findings): the
        # pre-normalization layer. Partial (this VM): 56 raw; complete:
        # 97 raw (OSV's 41 are all Trivy duplicates, so the canonical
        # total below is the same either way).
        details = data["scanner_details"]
        raw = {name: details[name]["findings"] for name in ALL5}
        assert raw == (RAW_COUNTS_PARTIAL if partial
                       else RAW_COUNTS_COMPLETE), raw
        assert sum(raw.values()) == (56 if partial else 97), raw

        # Real execution proof: the three binary scanners produced
        # reports (bytes + wall time) from a cache miss, and the scan
        # really ran with the cache disabled. (vulnora-check is
        # in-process, so duration 0.0 is expected for it.)
        assert data["cache"]["disabled"] is True, data["cache"]
        for name in ("gitleaks", "semgrep", "trivy"):
            assert details[name]["cached"] is False, (name, details[name])
            assert details[name]["cache_status"] == "miss", (name, details[name])
            assert details[name]["duration_s"] > 0, (name, details[name])
            assert details[name]["report_bytes"] > 0, (name, details[name])
        if partial:
            assert details["osv-scanner"]["report_bytes"] == 0
            assert details["osv-scanner"]["findings"] == 0

        # Canonical layer: 51 findings, 5/21/21/4, multi-counted
        # by_scanner (55 partial / 96 complete -- see module docstring).
        summary = data["summary"]
        assert summary["total"] == CANONICAL_TOTAL, summary
        assert summary["by_severity"] == CANONICAL_SEVERITY, summary
        assert summary["by_scanner"] == (
            CANONICAL_BY_SCANNER_PARTIAL if partial
            else CANONICAL_BY_SCANNER_COMPLETE), summary
        assert "osv-scanner" not in summary["by_scanner"] if partial else True
        assert len(data["findings"]) == CANONICAL_TOTAL
        assert data["resolved"] == []
        assert all(f["status"] == "open" for f in data["findings"])

        # Canonical dedup anchors: the two multi-scanner merges.
        by_id = {f["id"]: f for f in data["findings"]}
        svc = by_id[SERVICE_ROLE_CANONICAL]
        assert sorted(svc["sources"]) == [
            "gitleaks", "semgrep", "trivy", "vulnora-check"], svc["sources"]
        assert len(svc["merged_from"]) == 5, svc["merged_from"]
        member_scanners = sorted(m["source_scanner"]
                                 for m in svc["merged_from"])
        assert member_scanners == [
            "gitleaks", "semgrep", "trivy",
            "vulnora-check", "vulnora-check"], member_scanners
        member_rules = sorted(m["rule_id"] for m in svc["merged_from"])
        assert "jwt" in member_rules and "jwt-token" in member_rules
        assert member_rules.count("VULNORA-NEXTJS-003") == 2
        assert any(r.endswith("vulnora-supabase-service-role-in-code")
                   for r in member_rules), member_rules
        anon = by_id[ANON_KEY_CANONICAL]
        assert sorted(anon["sources"]) == ["gitleaks", "trivy"]
        assert len(anon["merged_from"]) == 2, anon["merged_from"]
        assert sorted(m["rule_id"] for m in anon["merged_from"]) == [
            "jwt", "jwt-token"]
        assert anon["severity"] == "high" and svc["severity"] == "critical"

        # Risk bands, environment-aware (see module docstring). The
        # spec's 8/18/21/4 applies ONLY when OSV completes; on this VM
        # the honest expectation is 8/17/22/4.
        assert summary["by_risk_band"] == (
            BANDS_PARTIAL if partial else BANDS_COMPLETE), summary
        cve = next(f for f in data["findings"]
                   if f.get("cve") == "CVE-2026-75604")
        score, band, confidence = (
            CVE_75604_PARTIAL if partial else CVE_75604_COMPLETE)
        assert cve["risk"]["score"] == score, cve["risk"]
        assert cve["risk"]["band"] == band, cve["risk"]
        assert cve["risk"]["contributions"] == {
            "severity": 100.0, "applicability": -40.0,
            "reachability": -10.0, "confidence": confidence,
            "exposure": 0.0}, cve["risk"]
        if partial:
            # The partial state must be DISCLOSED on every finding,
            # not silently absorbed: coverage_limited + the OSV-only
            # limitation text.
            for f in data["findings"]:
                assert f["risk"]["coverage_limited"] is True, f["id"]
                assert any(l.startswith(
                    "Partial scan: osv-scanner did not complete")
                    for l in f["risk"]["limitations"]), f["id"]

        # Evidence, remediation and risk are preserved on every finding.
        _assert_finding_completeness(data)

        # No secrets leak into the persisted assessment JSON: no raw
        # JWT prefix anywhere, none of the fixture's secret values,
        # and redaction actually ran (***REDACTED*** markers present).
        assert "eyJ" not in text
        for value in _fixture_secret_values():
            assert value not in text, value[:24]
        assert "***REDACTED***" in text


def test_real_scan_finding_ids_stable_across_two_cold_runs(monkeypatch):
    """REAL determinism check: two cold scans of the SAME tmp copy
    produce identical finding ids and identical totals/severity/bands.
    (Identity is asserted run-to-run on one copy, not against the
    in-place fixture assessment: the Semgrep dangerouslySetInnerHTML
    finding's id depends on the process working directory -- see the
    module docstring. Within one test process the cwd is constant, so
    the two runs must agree exactly.) lifecycle_summary is deliberately
    NOT asserted equal: scan 1 has no history to resolve against
    (resolved 0), while scan 2 resolves 13 stale records seeded from
    the fixture copy's old assessments (coverage_gap 41, all OSV-era)
    -- expected history behaviour, not a determinism failure. What IS
    asserted is that no live finding is ever reported resolved."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy("vulnerable-nextjs-supabase") as copy:
        rc1, data1, _t1, _ = _scan_cold(copy)
        partial1 = _assert_real_scan_exit(rc1, copy)
        rc2, data2, _t2, _ = _scan_cold(copy)
        partial2 = _assert_real_scan_exit(rc2, copy)
        assert partial1 == partial2, (rc1, rc2)

        ids1 = sorted(f["id"] for f in data1["findings"])
        ids2 = sorted(f["id"] for f in data2["findings"])
        assert ids1 == ids2
        assert len(ids1) == CANONICAL_TOTAL
        assert data1["summary"] == data2["summary"]
        assert data1["resolved"] == []
        assert not (set(ids2) & {r["id"] for r in data2["resolved"]}), (
            "live finding reported resolved", data2["resolved"])

        # The pinned canonical ids are present in both runs, and the
        # cwd-sensitive Semgrep finding agrees between the two runs.
        assert SERVICE_ROLE_CANONICAL in ids1
        assert ANON_KEY_CANONICAL in ids1
        inner1 = [f for f in data1["findings"]
                  if f["title"].startswith("dangerouslySetInnerHTML")]
        inner2 = [f for f in data2["findings"]
                  if f["title"].startswith("dangerouslySetInnerHTML")]
        assert len(inner1) == len(inner2) == 1
        assert inner1[0]["id"] == inner2[0]["id"]
        assert inner1[0]["asset"] == "app/page.tsx"


# --- Clean fixture ----------------------------------------------------------

def test_real_scanners_clean_fixture_cold(monkeypatch):
    """REAL cold scan of fixtures/clean-nextjs-supabase: 0 findings
    from a genuinely completed scan. The spec's "every scanner ok"
    is unachievable on this VM for OSV, so the honest variant is
    asserted instead: OSV is recorded unavailable (never silently
    ok), the partial reason is OSV-only, and every other scanner
    completed with 0 findings. A clean result from a failed or
    incomplete-for-another-reason scan would fail here."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy("clean-nextjs-supabase") as copy:
        rc, data, _text, _ = _scan_cold(copy)
        partial = _assert_real_scan_exit(rc, copy)

        _assert_scanner_statuses(data, partial)
        details = data["scanner_details"]
        assert all(details[name]["findings"] == 0 for name in ALL5), details
        assert all(details[name]["cached"] is False for name in ALL5), details

        summary = data["summary"]
        assert summary["total"] == 0, summary
        assert data["findings"] == []
        assert data["resolved"] == []
        assert summary["by_severity"] == {
            "critical": 0, "high": 0, "medium": 0,
            "low": 0, "info": 0}, summary
        assert summary["by_scanner"] == {}, summary
        assert summary["by_risk_band"] == {
            "critical": 0, "high": 0, "medium": 0,
            "low": 0, "minimal": 0, "unassessed": 0}, summary
        # Genuinely clean, not failed/incomplete-for-another-reason:
        # a full-mode scan whose only incompleteness (if any) is OSV.
        assert data["scan_mode"] == "full", data.get("scan_mode")
        assert data["incomplete_scanners"] == (
            ["osv-scanner"] if partial else []), data
