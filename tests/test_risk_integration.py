"""Phase 7 integration tests: canonical aggregation, Phase 4 lifecycle,
Phase 5 aliases, Phase 6 remediation preservation, partial-scanner
coverage, warm vs --no-cache equivalence on the LIVE fixtures,
historical-assessment compatibility, API serialization, HTML report,
and the CVE-2026-75604 migration end to end.

Live scans use copies of the fixtures (never the fixture dirs
themselves) and set VULNORA_MIN_TMP_MB=10: /tmp is a 512 MB tmpfs
against the 500 MB pre-flight floor.
"""
from __future__ import annotations

import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

from vulnora_cli.cache import CACHE_FORMAT_VERSION
from vulnora_cli.discovery import discover
from vulnora_cli.history import apply_scan, load_history, project_id_for
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity,
    canonical_merge, dedupe, sort_findings,
)
from vulnora_cli.remediation import RemediationEngine
from vulnora_cli.report import render_html
from vulnora_cli.risk import RISK_MODEL_VERSION, RiskEngine
from vulnora_cli.scanners import (
    STATUS_FAILED, STATUS_OK, ScannerResult,
)
from vulnora_cli.store import load_assessment, save_assessment

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"
CLEAN = REPO / "fixtures" / "clean-nextjs-supabase"
ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check"}

CVE_75604_ID = "83c4919c9fdb63c4"  # L1 id in the audit baseline; canonical id may differ


def _f(rule="CVE-2020-1", asset="package-lock.json", scanner="trivy",
       severity=Severity.high, category="dependency",
       confidence=Confidence.single_source, **kw):
    return Finding.new(
        title=f"{rule}: test", description="test finding", category=category,
        severity=severity, confidence=confidence,
        source_scanner=scanner, rule_id=rule, asset=asset,
        provenance=Provenance.deterministic, **kw)


def _ok_results(*names):
    return {n: ScannerResult(status=STATUS_OK) for n in names}


def _norm_risk(finding: dict) -> dict:
    """A finding dict with volatile timestamps removed, for warm/cold
    comparison (same normalisation Phase 6 used, plus risk timestamps)."""
    d = json.loads(json.dumps(finding))
    for key in ("first_seen", "last_seen", "verified_at"):
        d.pop(key, None)
    risk = d.get("risk") or {}
    risk.pop("computed_at", None)
    (risk.get("applicability") or {}).pop("assessed_at", None)
    (risk.get("reachability") or {}).pop("assessed_at", None)
    rem = d.get("remediation_detail") or {}
    rem.pop("verified_at", None)
    for p in rem.get("provenance") or []:
        p.pop("verified_at", None)
        p.pop("registry_checked_at", None)
    return d


def _band_for(score: float) -> str:
    """Risk band thresholds (docs/RISK-MODEL.md §5), recomputed here
    so the test pins each band to its score rather than a table."""
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "minimal"


_D6_LIMITATION_SUBSTR = \
    "risk may be up to 5 points lower than on a full-coverage scan"


def _assert_risk_compatible(warm_f: dict, cold_f: dict,
                            warm_partial: bool, cold_partial: bool) -> bool:
    """Assert two risk records for the same finding differ only by the
    D6-narrowed partial-scan mechanism (Phase 9: the cold scan lacks
    OSV, so corroboration from OSV is unavailable). Returns True if
    the cold record shows the confidence drop, False otherwise.

    Allowed differences, and nothing else:
    * confidence corroborated -> single-source, evidence minus
      'osv-scanner', score exactly 5.0 lower, contributions.confidence
      exactly 5.0 lower;
    * applicability.source dropping 'osv-scanner' from the comma list;
    * coverage_limited False -> True and one D6 limitation added,
      whenever that scan was partial.
    Severity, applicability status/evidence/explanation, reachability,
    exposure, model version and evidence_refs must be identical.
    """
    fid = warm_f["id"]
    wr, cr = warm_f["risk"], cold_f["risk"]
    assert wr["model_version"] == cr["model_version"] == RISK_MODEL_VERSION, fid
    assert wr["severity"] == cr["severity"], fid
    assert wr["applicability"]["status"] == cr["applicability"]["status"], fid
    assert wr["applicability"]["evidence"] == cr["applicability"]["evidence"], fid
    assert wr["applicability"]["explanation"] == cr["applicability"]["explanation"], fid
    assert wr["reachability"] == cr["reachability"], fid
    assert wr["exposure"] == cr["exposure"], fid
    assert wr.get("evidence_refs") == cr.get("evidence_refs"), fid
    # Applicability source may only lose 'osv-scanner' from the list.
    w_src = wr["applicability"]["source"].split(",") if wr["applicability"]["source"] else []
    c_src = cr["applicability"]["source"].split(",") if cr["applicability"]["source"] else []
    assert c_src == w_src or c_src == [s for s in w_src if s != "osv-scanner"], fid
    # Confidence: identical, or corroborated -> single-source with the
    # OSV evidence removed (and only then may the score move, by -5).
    dropped = False
    if wr["confidence"] != cr["confidence"]:
        assert wr["confidence"]["level"] == "corroborated", fid
        assert "osv-scanner" in wr["confidence"]["evidence"], fid
        assert cr["confidence"]["level"] == "single-source", fid
        assert cr["confidence"]["evidence"] == [
            e for e in wr["confidence"]["evidence"] if e != "osv-scanner"], fid
        dropped = True
    # Score: identical, or exactly 5.0 lower when confidence dropped.
    if dropped:
        assert cr["score"] == wr["score"] - 5.0, fid
        assert cr["contributions"]["confidence"] == \
            wr["contributions"]["confidence"] - 5.0, fid
    else:
        assert cr["score"] == wr["score"], fid
        assert cr["contributions"]["confidence"] == \
            wr["contributions"]["confidence"], fid
    # No other contribution may move.
    for key in ("severity", "applicability", "reachability", "exposure"):
        assert cr["contributions"][key] == wr["contributions"][key], (fid, key)
    # Bands follow the scores, and the prose tracks the finding's own
    # score and band.
    assert cr["band"] == _band_for(cr["score"]), fid
    assert wr["band"] == _band_for(wr["score"]), fid
    assert f"Risk {cr['score']} ({cr['band']})" in cr["explanation"], fid
    assert f"Risk {wr['score']} ({wr['band']})" in wr["explanation"], fid
    # Coverage disclosure: each scan's records say whether that scan
    # was partial, and the D6 limitation is present exactly then.
    assert wr["coverage_limited"] == warm_partial, fid
    assert cr["coverage_limited"] == cold_partial, fid
    w_d6 = [x for x in wr["limitations"] if _D6_LIMITATION_SUBSTR in x]
    c_d6 = [x for x in cr["limitations"] if _D6_LIMITATION_SUBSTR in x]
    assert len(w_d6) == (1 if warm_partial else 0), fid
    assert len(c_d6) == (1 if cold_partial else 0), fid
    assert [x for x in wr["limitations"] if _D6_LIMITATION_SUBSTR not in x] == \
           [x for x in cr["limitations"] if _D6_LIMITATION_SUBSTR not in x], fid
    return dropped


@contextmanager
def fixture_copy(tmp_path: Path, src: Path):
    def _skip(directory, names):
        if Path(directory).name == ".vulnora":
            return {"history.json", "state.json", "history.lock"} & set(names)
        return set()
    copy = tmp_path / src.name
    shutil.copytree(src, copy, ignore=_skip)
    try:
        yield copy
    finally:
        shutil.rmtree(copy, ignore_errors=True)


# --- canonical aggregation -------------------------------------------------

def test_risk_computed_once_per_canonical_finding():
    # Two L1 members of one service-role canonical issue: the merge
    # resets any member risk, and one risk is computed post-merge.
    token = "0123456789abcdef"
    a = _f(rule="VULNORA-NEXTJS-003", asset="lib/supabase-client.ts",
           scanner="vulnora-check", category="secret", severity=Severity.critical,
           credential_token=token, key_name="SUPABASE_SERVICE_ROLE_KEY")
    b = _f(rule="jwt-token", asset="lib/supabase-client.ts", scanner="trivy",
           category="secret", severity=Severity.critical,
           credential_token=token, key_name="SUPABASE_SERVICE_ROLE_KEY",
           canonical_rule="secret-jwt")
    a.risk = RiskEngine().assess(a)  # a member risk, pre-merge
    merged, _groups = canonical_merge(dedupe([a, b]))
    assert len(merged) == 1
    assert merged[0].risk is None  # merge never carries a member's risk
    assert merged[0].canonical_id is not None
    RiskEngine().attach_all(merged)
    r = merged[0].risk
    assert r is not None
    assert r.exposure.level == "high"
    assert r.reachability.status == "proven"
    assert r.score == 100.0 and r.band == "critical"


def test_duplicate_scanner_evidence_produces_one_risk_record():
    trivy = _f(rule="CVE-2020-1", scanner="trivy", cvss_score=9.1,
               cvss_source="ghsa", nvd_score=7.5)
    osv = _f(rule="CVE-2020-1", scanner="osv-scanner")
    merged = dedupe([trivy, osv])
    assert len(merged) == 1
    RiskEngine().attach_all(merged)
    assert merged[0].risk is not None
    assert merged[0].confidence.value == "corroborated"
    assert merged[0].risk.confidence.level == "corroborated"
    assert merged[0].cvss_disagreement is True


def test_merge_never_marks_resolved_or_changes_identity():
    a = _f(rule="CVE-2020-1", scanner="trivy")
    b = _f(rule="CVE-2020-1", scanner="osv-scanner")
    merged = dedupe([a, b])
    RiskEngine().attach_all(merged)
    assert merged[0].id == a.id  # L1 fingerprint preserved
    assert merged[0].lifecycle == "existing"
    assert merged[0].disposition == "open"


# --- Phase 4 lifecycle + history -------------------------------------------

def test_risk_stored_in_history_and_carried_to_resolved(tmp_path):
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text('{"name": "proj", "dependencies": {"next": "14.0.0"}}')
    (root / "package-lock.json").write_text('{"name": "proj", "lockfileVersion": 3, "packages": {}}')
    pid = project_id_for(root)
    f = _f(rule="CVE-2020-1", package="next", installed_version="14.0.0",
           cve="CVE-2020-1")
    RiskEngine().attach_all([f])
    assert f.risk is not None
    scan1 = apply_scan(root, pid, "aabbccddeeff", [f],
                       _ok_results(*ALL_SCANNERS), set(ALL_SCANNERS), None)
    assert scan1["findings"][0].lifecycle == "new"
    history, status = load_history(root)
    assert status == "ok"
    assert history["findings"][f.id]["risk"]["score"] == f.risk.score
    # Second scan: same finding is existing, risk refreshed, not lost.
    f2 = _f(rule="CVE-2020-1", package="next", installed_version="14.0.0",
            cve="CVE-2020-1")
    RiskEngine().attach_all([f2])
    scan2 = apply_scan(root, pid, "aabbccddeef0", [f2],
                       _ok_results(*ALL_SCANNERS), set(ALL_SCANNERS), None)
    assert scan2["findings"][0].lifecycle == "existing"
    assert scan2["findings"][0].risk is not None
    # Third scan: finding gone under complete coverage -> resolved,
    # and the resolved finding carries the stored risk.
    scan3 = apply_scan(root, pid, "aabbccddeef1", [],
                       _ok_results(*ALL_SCANNERS), set(ALL_SCANNERS), None)
    assert len(scan3["resolved"]) == 1
    assert scan3["resolved"][0].risk is not None
    assert scan3["resolved"][0].risk.score == f.risk.score
    assert scan3["resolved"][0].lifecycle == "resolved"


def test_risk_never_overwrites_disposition_or_remediation_state(tmp_path):
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text('{"name": "proj", "dependencies": {"next": "14.0.0"}}')
    (root / "package-lock.json").write_text('{"name": "proj", "lockfileVersion": 3, "packages": {}}')
    pid = project_id_for(root)
    f = _f(rule="CVE-2020-1", package="next", installed_version="14.0.0",
           cve="CVE-2020-1")
    RiskEngine().attach_all([f])
    apply_scan(root, pid, "aabbccddeeff", [f],
               _ok_results(*ALL_SCANNERS), set(ALL_SCANNERS), None)
    from vulnora_cli.history import apply_remediation_state
    apply_remediation_state(root, f.id, "in_progress")
    f2 = _f(rule="CVE-2020-1", package="next", installed_version="14.0.0",
            cve="CVE-2020-1")
    RiskEngine().attach_all([f2])
    scan2 = apply_scan(root, pid, "aabbccddeef0", [f2],
                       _ok_results(*ALL_SCANNERS), set(ALL_SCANNERS), None)
    assert scan2["findings"][0].remediation_state == "in_progress"
    assert scan2["findings"][0].risk is not None
    assert scan2["findings"][0].disposition == "open"


# --- Phase 6 remediation preservation ---------------------------------------

def test_risk_and_remediation_coexist(tmp_path):
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text(
        '{"name": "proj", "dependencies": {"next": "14.2.32"}}')
    (root / "package-lock.json").write_text(
        '{"name": "proj", "lockfileVersion": 3, "packages": {}}')
    f = _f(rule="CVE-2020-1", package="next", installed_version="14.2.32",
           cve="CVE-2020-1", severity=Severity.critical)
    RiskEngine().attach_all([f])
    RemediationEngine(root).attach_all([f])
    assert f.risk is not None
    assert f.remediation_detail is not None
    assert f.risk.score > 0
    assert f.remediation_detail.id.startswith("rem-")


# --- partial scanner failure (CLI-level) ------------------------------------

def test_cli_partial_scan_flags_coverage_limited(tmp_path, monkeypatch):
    import vulnora_cli.__main__ as cli_main
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text(
        '{"name": "proj", "dependencies": {"next": "14.2.32"}}')
    (root / "package-lock.json").write_text(
        '{"name": "proj", "lockfileVersion": 3, "packages": {}}')
    (root / "app" / "page.tsx").write_text("export default function Page() { return 1; }\n")

    def fake_run_all(root_, rules, wanted=None, max_workers=None,
                     extra_tasks=None, tmpdir=None, total_timeout=None,
                     cache=None, cache_keys=None, identity_key=None,
                     progress_cb=None):
        out = {}
        for name in sorted((wanted or set())):
            if name == "osv-scanner":
                out[name] = ScannerResult(status=STATUS_FAILED,
                                          detail="simulated network failure")
            else:
                out[name] = ScannerResult(findings=[], status=STATUS_OK)
        return out

    monkeypatch.setattr(cli_main, "run_all_scanners", fake_run_all)
    rc = cli_main.main(["scan", str(root), "--no-fail-on-error"])
    assert rc == 0
    data = load_assessment(root, sorted(
        (root / ".vulnora" / "assessments").glob("*.json"))[-1].stem)
    assert data["incomplete_scanners"] == ["osv-scanner"]
    # No findings here, but the assessment records the gap honestly.
    assert data["scanner_status"]["osv-scanner"].startswith("error")


def test_partial_scan_d6_corroboration_loss(tmp_path, monkeypatch):
    # D6 (decided 2026-12-01): end-to-end reproduction of the partial-scan
    # confidence drop. Full scan: Trivy + OSV agree on CVE-2020-1, the
    # merged finding is corroborated and scores 90.0. Partial scan
    # (Trivy failed): only OSV observes it, so it is single-source and
    # scores 85.0 — exactly 5 lower, confined to confidence, disclosed
    # via coverage_limited + the honest limitation. Severity,
    # applicability, reachability and exposure contributions are
    # identical; nothing is resolved or marked safe.
    import vulnora_cli.__main__ as cli_main
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")

    def make_root(name):
        root = tmp_path / name
        (root / "app").mkdir(parents=True)
        (root / "package.json").write_text(
            '{"name": "proj", "dependencies": {"next": "14.2.32"}}')
        (root / "package-lock.json").write_text(
            '{"name": "proj", "lockfileVersion": 3, "packages": {}}')
        (root / "app" / "page.tsx").write_text(
            "export default function Page() { return 1; }\n")
        return root

    def finding(scanner):
        return _f(rule="CVE-2020-1", scanner=scanner,
                  severity=Severity.critical, package="next",
                  installed_version="14.2.32", cve="CVE-2020-1",
                  fixed_version="14.2.33")

    def fake_run_all(trivy_failed):
        def run(root_, rules, wanted=None, max_workers=None,
                extra_tasks=None, tmpdir=None, total_timeout=None,
                cache=None, cache_keys=None, identity_key=None,
                progress_cb=None):
            out = {}
            for name in sorted((wanted or set())):
                if name == "trivy":
                    if trivy_failed:
                        out[name] = ScannerResult(
                            status=STATUS_FAILED, detail="simulated")
                    else:
                        out[name] = ScannerResult(
                            findings=[finding("trivy")], status=STATUS_OK)
                elif name == "osv-scanner":
                    out[name] = ScannerResult(
                        findings=[finding("osv-scanner")], status=STATUS_OK)
                else:
                    out[name] = ScannerResult(findings=[], status=STATUS_OK)
            return out
        return run

    def scan(name, trivy_failed):
        root = make_root(name)
        monkeypatch.setattr(cli_main, "run_all_scanners",
                            fake_run_all(trivy_failed))
        rc = cli_main.main(["scan", str(root), "--no-cache",
                            "--no-fail-on-error"])
        assert rc == 0
        data = load_assessment(root, sorted(
            (root / ".vulnora" / "assessments").glob("*.json"))[-1].stem)
        return data

    full = scan("full", trivy_failed=False)
    partial = scan("partial", trivy_failed=True)
    assert partial["incomplete_scanners"] == ["trivy"]
    assert full["incomplete_scanners"] == []
    full_f = [f for f in full["findings"] if f.get("cve") == "CVE-2020-1"]
    part_f = [f for f in partial["findings"] if f.get("cve") == "CVE-2020-1"]
    assert len(full_f) == len(part_f) == 1
    full_f, part_f = full_f[0], part_f[0]
    assert full_f["id"] == part_f["id"]
    assert full_f["risk"]["confidence"]["level"] == "corroborated"
    assert part_f["risk"]["confidence"]["level"] == "single-source"
    assert full_f["risk"]["score"] == 90.0
    assert part_f["risk"]["score"] == 85.0
    assert part_f["risk"]["score"] == full_f["risk"]["score"] - 5.0
    for factor in ("severity", "applicability", "reachability", "exposure"):
        assert (part_f["risk"]["contributions"][factor]
                == full_f["risk"]["contributions"][factor])
    assert (part_f["risk"]["contributions"]["confidence"]
            == full_f["risk"]["contributions"]["confidence"] - 5.0)
    assert part_f["risk"]["coverage_limited"] is True
    assert full_f["risk"]["coverage_limited"] is False
    assert not any("risk was not lowered" in lim
                   for lim in part_f["risk"]["limitations"])
    assert any("up to 5 points lower" in lim
               for lim in part_f["risk"]["limitations"])
    assert part_f["risk"]["severity"] == full_f["risk"]["severity"] == "critical"


# --- cache semantics ---------------------------------------------------------

def test_cache_format_is_3_and_risk_never_cached(tmp_path):
    from vulnora_cli.cache import Cache, build_cache_keys
    assert CACHE_FORMAT_VERSION == 3
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text('{"name": "proj", "dependencies": {"next": "14.0.0"}}')
    (root / "package-lock.json").write_text('{"name": "proj", "lockfileVersion": 3, "packages": {}}')
    (root / "app" / "page.ts").write_text("export default function Page() { return 1; }\n")
    c = Cache(root)
    keys = build_cache_keys(root, REPO / "rules", discover(root), c)
    f = _f(rule="CVE-2020-1")
    # Runners store L1 findings BEFORE risk is computed: a cached
    # entry carries no risk, and a lookup returns risk None.
    assert c.store(keys["trivy"], ScannerResult(findings=[f], status=STATUS_OK))
    hit = c.lookup(keys["trivy"])
    assert hit.status == "hit"
    assert hit.result.findings[0].risk is None


def test_v2_cache_entry_is_invalidated_under_v3(tmp_path):
    from vulnora_cli.cache import Cache, build_cache_keys
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text('{"name": "proj", "dependencies": {"next": "14.0.0"}}')
    (root / "package-lock.json").write_text('{"name": "proj", "lockfileVersion": 3, "packages": {}}')
    (root / "app" / "page.ts").write_text("export default function Page() { return 1; }\n")
    c = Cache(root)
    keys = build_cache_keys(root, REPO / "rules", discover(root), c)
    assert c.store(keys["trivy"], ScannerResult(findings=[_f()], status=STATUS_OK))
    path = c.dir / f"trivy-{keys['trivy'].key[:24]}.json"
    entry = json.loads(path.read_text())
    entry["format_version"] = 2  # simulate a pre-Phase-7 entry
    path.write_text(json.dumps(entry))
    lookup = c.lookup(keys["trivy"])
    assert lookup.status == "invalidated"
    assert "format version 2" in lookup.reason


# --- historical compatibility + serialization + report ----------------------

def test_old_assessment_renders_without_risk_and_can_be_assessed():
    old_finding = {"id": "aabbccddeeff0011", "title": "CVE-2020-1: x",
                   "description": "d", "category": "dependency",
                   "severity": "critical", "confidence": "corroborated",
                   "asset": "package-lock.json", "source_scanner": "trivy",
                   "rule_id": "CVE-2020-1", "provenance": "deterministic",
                   "first_seen": "2026-01-01T00:00:00+00:00",
                   "last_seen": "2026-01-01T00:00:00+00:00"}
    assessment = {"id": "0123456789ab", "project_name": "old",
                  "target": "/tmp/old", "created_at": "2026-01-01T00:00:00+00:00",
                  "summary": {"total": 1,
                              "by_severity": {"critical": 1, "high": 0, "medium": 0,
                                              "low": 0, "info": 0},
                              "by_scanner": {"trivy": 1}},
                  "scanner_status": {"trivy": "ok"},
                  "findings": [old_finding]}
    html = render_html(assessment)
    assert "Risk not assessed" in html
    assert "No CVSS score recorded" in html
    f = Finding.model_validate(old_finding)
    assert f.risk is None
    assert RiskEngine().assess(f).score > 0


def test_risk_round_trips_through_assessment_json(tmp_path):
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text('{"name": "proj", "dependencies": {"next": "14.2.32"}}')
    (root / "package-lock.json").write_text('{"name": "proj", "lockfileVersion": 3, "packages": {}}')
    f = _f(rule="CVE-2026-75604", severity=Severity.critical,
           confidence=Confidence.corroborated,
           cve="CVE-2026-75604", package="next", installed_version="14.2.32",
           cvss_score=9.1, nvd_score=7.5)
    RiskEngine(discovery=discover(root)).attach_all([f])
    data = save_assessment(root, discover(root), [f],
                           {"trivy": "ok"}, target=str(root))
    assert data["summary"]["by_risk_band"]["high"] == 1
    reloaded = load_assessment(root, data["id"])
    rf = Finding.model_validate(reloaded["findings"][0])
    assert rf.risk is not None
    assert rf.risk.score == 50.0
    assert rf.risk.band == "high"
    assert rf.risk.model_version == RISK_MODEL_VERSION
    html = render_html(reloaded)
    assert "Risk: 50.0 (high)" in html
    assert "not_applicable_in_config" in html
    assert "CVSS provenance" in html


def test_api_serialization_keeps_risk_and_cvss():
    f = _f(rule="CVE-2020-1", severity=Severity.critical,
           cvss_score=9.1, nvd_score=7.5,
           cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
           cvss_version="3.1")
    RiskEngine().attach_all([f])
    wire = json.loads(json.dumps(f.model_dump(mode="json")))
    restored = Finding.model_validate(wire)
    assert restored.risk is not None
    assert restored.risk.score == f.risk.score
    assert restored.cvss_disagreement is True
    assert restored.cvss_vector == f.cvss_vector


# --- live fixture scans: warm vs --no-cache, CVE migration ------------------

def _live_scan(root: Path, extra: list[str]) -> dict:
    import vulnora_cli.__main__ as cli_main
    rc = cli_main.main(["scan", str(root), "--no-fail-on-error"] + extra)
    assert rc == 0
    # Newest by mtime, not by id: the fixture copy carries older
    # assessments, and ids are random hex.
    newest = max((root / ".vulnora" / "assessments").glob("*.json"),
                 key=lambda p: p.stat().st_mtime)
    return load_assessment(root, newest.stem)


def test_live_vulnerable_warm_equals_no_cache_and_counts(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path, VULN) as root:
        cold = _live_scan(root, ["--no-cache"])
        # The copied fixture cache is v3 (refreshed by the Phase 8/9
        # verification scans), so the first normal scan is already a
        # cache hit; the second is belt-and-braces.
        _live_scan(root, [])
        warm = _live_scan(root, [])
        assert cold["summary"]["total"] == 51
        assert warm["summary"]["total"] == 51
        assert cold["summary"]["by_severity"] == {
            "critical": 5, "high": 21, "medium": 21, "low": 4, "info": 0}
        assert warm["summary"]["by_severity"] == cold["summary"]["by_severity"]
        # Phase 9: the cold scan is partial — sandboxed OSV is
        # unavailable on this VM (no offline DBs; the DB host returns
        # 403) — while the warm scan is full iff the copied OSV cache
        # entry is still fresh (24 h TTL). Either way the contract is
        # exact, never "approximately": risk records must agree modulo
        # the D6 mechanism only (see _assert_risk_compatible).
        assert cold["incomplete_scanners"] == ["osv-scanner"]
        assert warm["incomplete_scanners"] in ([], ["osv-scanner"])
        warm_partial = "osv-scanner" in warm["incomplete_scanners"]
        cold_by_id = {f["id"]: _norm_risk(f) for f in cold["findings"]}
        warm_by_id = {f["id"]: _norm_risk(f) for f in warm["findings"]}
        assert set(warm_by_id) == set(cold_by_id)
        dropped = [fid for fid in cold_by_id
                   if _assert_risk_compatible(warm_by_id[fid],
                                              cold_by_id[fid],
                                              warm_partial, True)]
        if not warm_partial:
            # The D6 mechanism is actually exercised: OSV-corroborated
            # findings in the warm scan lose exactly 5 points cold.
            assert len(dropped) >= 1, \
                "expected OSV-corroborated findings to drop 5 points cold"
        else:
            # Both scans lack OSV, so no finding may move at all.
            assert dropped == []
        # Every finding carries exactly one risk record.
        for f in warm["findings"]:
            assert f.get("risk") is not None, f["id"]
            assert f["risk"]["model_version"] == RISK_MODEL_VERSION
        # Cache was actually used on the warm run.
        assert warm["cache"]["hit"], warm["cache"]
        # Full-coverage baseline (Phase 7), when the warm scan is
        # full: the documented bands and the two pinned verdicts.
        if not warm_partial:
            assert warm["summary"]["by_risk_band"] == {
                "critical": 8, "high": 18, "medium": 21, "low": 4,
                "minimal": 0, "unassessed": 0}
            by_rule = {f["rule_id"]: f for f in warm["findings"]}
            assert by_rule["CVE-2026-75604"]["risk"]["score"] == 50.0
            assert by_rule["CVE-2026-75604"]["risk"]["band"] == "high"
            by_key = {f.get("key_name"): f for f in warm["findings"]}
            assert by_key["NEXT_PUBLIC_SUPABASE_ANON_KEY"]["risk"]["score"] == 70.0


def test_live_cve_75604_migrated_verdict(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path, VULN) as root:
        data = _live_scan(root, ["--no-cache"])
        by_rule = {f["rule_id"]: f for f in data["findings"]}
        assert "CVE-2026-75604" in by_rule
        f = by_rule["CVE-2026-75604"]
        # Severity kept critical (dependency severity, freeze decision).
        assert f["severity"] == "critical"
        assert f["cvss_score"] == 9.1
        assert f["cvss_source"] == "ghsa"
        # The migrated structured verdict: not applicable in this
        # configuration, reachability unproven. At full coverage the
        # risk is 50.0 high (asserted on the warm scan in
        # test_live_vulnerable_warm_equals_no_cache_and_counts);
        # this test runs a COLD scan, so sandboxed OSV is unavailable
        # (Phase 9) and the D6 mechanism applies: confidence drops
        # corroborated -> single-source, score 50.0 -> 45.0, band
        # high -> medium, with the drop disclosed. Severity stays
        # critical and applicability/reachability are untouched.
        risk = f["risk"]
        assert risk["applicability"]["status"] == "not_applicable_in_config"
        assert "no-pages-dir" in risk["applicability"]["evidence"]
        assert risk["reachability"]["status"] == "unproven"
        assert risk["confidence"]["level"] == "single-source"
        assert risk["confidence"]["evidence"] == ["trivy"]
        assert risk["score"] == 45.0
        assert risk["band"] == "medium"
        assert risk["severity"] == "critical"
        assert risk["coverage_limited"] is True
        assert any("risk may be up to 5 points lower" in x
                   for x in risk["limitations"])
        # CVSS provenance is now structured, not prose-only.
        assert f["cvss_vector"] is not None
        assert f["cvss_version"] in ("3.1", "4.0")
        assert "ghsa" in f["cvss_by_authority"]
        # Discovery re-derived the pages/ evidence live.
        assert data["discovery"]["has_pages_dir"] is False
        assert data["discovery"]["app_router_only"] is True


def test_live_cvss_disagreement_is_structured(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path, VULN) as root:
        data = _live_scan(root, ["--no-cache"])
        disagreeing = [f for f in data["findings"] if f.get("cvss_disagreement")]
        assert len(disagreeing) >= 1
        for f in disagreeing:
            assert f["cvss_disagreement_amount"] is not None
            assert f["cvss_disagreement_amount"] >= 1.0


def test_live_clean_fixture_zero_findings(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path, CLEAN) as root:
        data = _live_scan(root, ["--no-cache"])
        assert data["summary"]["total"] == 0
        assert data["findings"] == []


# --- Phase 7 review fixes, live (independent review, 2026-12-01) -----------

def test_live_anon_key_secret_is_unproven_not_critical(tmp_path, monkeypatch):
    # D1, live: the anon-key JWT canonical (NEXT_PUBLIC_SUPABASE_ANON_KEY
    # in .env.local, gitleaks + trivy) is a secret in source, not a
    # browser-exposed privileged credential. Before the fix it scored
    # 80.0 (critical) on reachability "proven"; after the fix it is
    # 70.0 (high): 75 + 0 (applicable) - 10 (unproven) + 0 (corroborated)
    # + 5 (medium exposure). The service-role canonical next to it
    # stays 100.0 critical with proven reachability / high exposure.
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path, VULN) as root:
        data = _live_scan(root, ["--no-cache"])
        by_key = {f.get("key_name"): f for f in data["findings"]}
        anon = by_key["NEXT_PUBLIC_SUPABASE_ANON_KEY"]
        assert anon["severity"] == "high"
        assert anon["risk"]["reachability"]["status"] == "unproven"
        assert anon["risk"]["exposure"]["level"] == "medium"
        assert anon["risk"]["exposure"]["categories"] == ["secret-in-source"]
        assert anon["risk"]["score"] == 70.0
        assert anon["risk"]["band"] == "high"
        service_role = by_key["NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"]
        assert service_role["risk"]["score"] == 100.0
        assert service_role["risk"]["band"] == "critical"
        assert service_role["risk"]["reachability"]["status"] == "proven"
        assert service_role["risk"]["exposure"]["level"] == "high"
        # The anon finding moving critical -> high changes the bands
        # at full coverage (8/18/21/4, asserted on the warm scan in
        # test_live_vulnerable_warm_equals_no_cache_and_counts).
        # This test runs a COLD scan, so sandboxed OSV is unavailable
        # (Phase 9): CVE-2026-75604 drops high -> medium by the D6
        # mechanism (50.0 -> 45.0), and the cold bands are 8/17/22/4.
        # The anon finding itself is unaffected — its sources are
        # gitleaks + trivy, not OSV — so it stays 70.0 high.
        assert data["summary"]["by_risk_band"] == {
            "critical": 8, "high": 17, "medium": 22, "low": 4,
            "minimal": 0, "unassessed": 0}


def test_live_no_empty_cvss_authority_entries(tmp_path, monkeypatch):
    # D5, live: no finding carries a per-authority CVSS entry with
    # neither a score nor a vector (previously 23 such entries on the
    # fixture, all empty NVD records from Trivy).
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    with fixture_copy(tmp_path, VULN) as root:
        data = _live_scan(root, ["--no-cache"])
        for f in data["findings"]:
            for auth, entry in (f.get("cvss_by_authority") or {}).items():
                assert entry.get("score") is not None or entry.get("vector"), (
                    f["id"], auth, entry)
