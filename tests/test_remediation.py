"""Phase 6 (Stages 2-5): structured remediation intelligence.

Covers: the data model + old-format cache compatibility (Stage 2),
dependency remediation incl. the comma-joined fixed-version quirk,
constraint handling and the registry check (Stage 3), rule-specific
config/app templates (Stage 4), and one-remediation-per-canonical
plus warm == --no-cache equality (Stage 5). No test uses a real secret.
"""
import copy
import json
import re
import shutil
import sys
import urllib.error
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli.normalize import Confidence, Evidence, Finding, Provenance, Severity
from vulnora_cli.remediation import (
    Remediation,
    RemediationEngine,
    RemediationProvenance,
    RemediationVerification,
    compare_versions,
    normalize_fixed_versions,
    satisfies_range,
)

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"
CLEAN = REPO / "fixtures" / "clean-nextjs-supabase"
NOW = "2026-12-01T00:00:00+00:00"

# Golden stored assessment (PR #10, round 3): the 51-finding assessment
# the remediation tests attach to. It used to live at
# fixtures/vulnerable-nextjs-supabase/.vulnora/assessments/815c6d0ee1f0.json
# — git-ignored, present only on the developer machine — so the tests
# failed with FileNotFoundError on a fresh checkout. It is now a
# committed golden file, byte-identical to that assessment (generated
# by a real scan of the vulnerable fixture on 2026-12-01; findings are
# redacted, no raw secrets). Regenerate it by scanning the fixture if
# the scanners change the finding set materially.
GOLDEN_ASSESSMENT = (
    REPO / "tests" / "fixtures" / "stored-vulnerable-assessment.json"
)


def _f(rule="R1", asset="a.ts", scanner="semgrep", **kw):
    title = kw.pop("title", "t")
    description = kw.pop("description", "d")
    kw.setdefault("category", "sast")
    kw.setdefault("severity", Severity.high)
    return Finding.new(title=title, description=description,
                       confidence=Confidence.single_source,
                       source_scanner=scanner, rule_id=rule, asset=asset,
                       provenance=Provenance.deterministic, **kw)


def _eng(root, **kw):
    kw.setdefault("registry_enabled", False)
    kw.setdefault("now", NOW)
    return RemediationEngine(root, **kw)


def _dep(*, rule="CVE-2025-29927", package="next", installed="14.0.0",
         fixed_version=None, fixed_versions=None, sources=("trivy", "osv-scanner"),
         merged_from=None, cve=None, asset="package-lock.json", severity=Severity.critical):
    f = Finding.new(title=f"{rule}: {package}", description="d",
                    category="dependency", severity=severity,
                    confidence=Confidence.single_source,
                    source_scanner=sources[0], rule_id=rule, asset=asset,
                    provenance=Provenance.deterministic, package=package,
                    installed_version=installed, fixed_version=fixed_version,
                    cve=cve or rule)
    f.sources = list(sources)
    f.fixed_versions = list(fixed_versions or [])
    f.merged_from = list(merged_from or [])
    return f


def _npm_tree(tmp_path, *, deps=None, lock=None, extra_files=None):
    """Fake npm project: package.json (+ package-lock.json when lock is
    given). lock maps package -> version (lockfileVersion 3 layout)."""
    root = tmp_path / "proj"
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(json.dumps(
        {"name": "p", "dependencies": deps if deps is not None else {"next": "14.0.0"}}))
    if lock is not None:
        packages = {"": {}}
        for pkg, ver in lock.items():
            packages[f"node_modules/{pkg}"] = {"version": ver}
        (root / "package-lock.json").write_text(json.dumps(
            {"name": "p", "lockfileVersion": 3, "packages": packages}))
    for rel, text in (extra_files or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


def _member(scanner, fixed_version, fid="m1"):
    return {"id": fid, "rule_id": "CVE-2025-29927", "source_scanner": scanner,
            "asset": "package-lock.json", "title": "t", "description": "d",
            "severity": "critical", "cwe": None, "cve": "CVE-2025-29927",
            "package": "next", "installed_version": "14.0.0",
            "fixed_version": fixed_version, "cvss_score": None,
            "cvss_source": None, "category": "dependency", "owasp": None,
            "impact": "", "remediation": "", "provenance": "deterministic",
            "status": "open", "disposition": "open", "lifecycle": "existing"}


# --- Stage 2: data model -----------------------------------------------------
def test_remediation_models_round_trip():
    rem = Remediation(
        id="rem-0123456789abcdef", type="dependency-upgrade",
        title="Upgrade next to 14.2.25",
        explanation="14.2.25 is recorded as a fixed version.",
        applicability="next 14.0.0 is installed and affected.",
        verification=RemediationVerification.verified,
        affected_package="next", installed_version="14.0.0",
        recommended_fixed_version="14.2.25",
        alternative_fixed_versions=["15.2.3"],
        version_constraints="package.json dependencies: next: 14.0.0",
        constraint_status="same-major",
        suggested_patch="npm install next@14.2.25",
        provenance=[RemediationProvenance(
            source="trivy", advisory_id="CVE-2025-29927",
            url="https://osv.dev/vulnerability/CVE-2025-29927",
            reference="trivy advisory CVE-2025-29927",
            verified_at=NOW, version_info="trivy reported fixed version(s): 14.2.25")],
        verified_at=NOW, limitations=[], sources=["trivy"])
    # The untested-snippet label is applied by the model validator.
    assert rem.suggested_patch_note is not None
    assert "Untested suggestion" in rem.suggested_patch_note
    assert "human review" in rem.suggested_patch_note
    again = Remediation.model_validate(rem.model_dump(mode="json"))
    assert again == rem


def test_finding_without_remediation_detail_validates():
    """Old JSON (no remediation_detail) validates with default None;
    new JSON with a remediation round-trips."""
    raw = _f().model_dump(mode="json")
    raw.pop("remediation_detail")
    f = Finding.model_validate(raw)
    assert f.remediation_detail is None
    raw["remediation_detail"] = Remediation(
        id="rem-0123456789abcdef", type="generic", title="t",
        explanation="e", applicability="a",
        verification=RemediationVerification.unverified,
        verified_at=NOW).model_dump(mode="json")
    f2 = Finding.model_validate(raw)
    assert f2.remediation_detail is not None
    assert f2.remediation_detail.id == "rem-0123456789abcdef"


def test_old_cache_entry_without_remediation_validates(tmp_path):
    """Stage 2 cache decision: NO format bump for remediation
    (CACHE_FORMAT_VERSION stayed 2 through Phase 6). Phase 7 bumped it
    to 3 for the parse-time CVSS provenance fields — not for risk or
    remediation, which are both computed post-merge and never cached.
    PR #10 round 4 bumped it to 4 for the normalized Semgrep rule_ids.
    A true v4 entry — findings without remediation_detail — loads and
    re-validates; the field defaults to None."""
    from vulnora_cli.cache import CACHE_FORMAT_VERSION, Cache, CacheKey
    from vulnora_cli.scanners import STATUS_OK, ScannerResult
    assert CACHE_FORMAT_VERSION == 4
    root = tmp_path / "proj"
    root.mkdir()
    cache = Cache(root)
    key = CacheKey(scanner="trivy", key="a" * 64, components={})
    cache.store(key, ScannerResult(findings=[_f()], status=STATUS_OK))
    entry_path = cache.dir / f"trivy-{'a' * 24}.json"
    entry = json.loads(entry_path.read_text())
    assert entry["format_version"] == 4
    for fd in entry["findings"]:
        fd.pop("remediation_detail", None)  # simulate a true v4 entry
    entry_path.write_text(json.dumps(entry))
    lookup = cache.lookup(key)
    assert lookup.status == "hit", lookup.reason
    assert lookup.result is not None
    assert lookup.result.findings[0].remediation_detail is None


def test_remediation_id_and_provenance_url_survive_redaction():
    """The remediation id is deliberately short (no >=32-char token run)
    and the osv.dev GHSA URL is allowlisted in privacy.py — both must
    survive the save-time redaction that destroys other long tokens."""
    from vulnora_cli.privacy import redact_finding_dict
    rem = Remediation(
        id="rem-814ff0f2385d19cd", type="dependency-upgrade", title="t",
        explanation="e", applicability="a",
        verification=RemediationVerification.verified,
        provenance=[RemediationProvenance(
            source="osv-scanner", advisory_id="GHSA-5j59-xgg2-r9c4",
            url="https://osv.dev/vulnerability/GHSA-5j59-xgg2-r9c4",
            reference="osv-scanner advisory GHSA-5j59-xgg2-r9c4",
            verified_at=NOW, version_info="fixed: 14.2.35")],
        verified_at=NOW)
    dumped = redact_finding_dict(rem.model_dump(mode="json"))
    assert dumped["id"] == "rem-814ff0f2385d19cd"
    assert dumped["provenance"][0]["url"] == \
        "https://osv.dev/vulnerability/GHSA-5j59-xgg2-r9c4"


def test_crafted_provenance_url_is_not_passed_through():
    """Fail-safe: only the allowlisted osv.dev shape passes through
    redaction; any other `url` value is redacted normally."""
    from vulnora_cli.privacy import _is_safe_provenance_url, redact_finding_dict
    assert _is_safe_provenance_url(
        "https://osv.dev/vulnerability/CVE-2025-29927") is True
    assert _is_safe_provenance_url("https://evil.example/x") is False
    assert _is_safe_provenance_url(
        "https://osv.dev/vulnerability/CVE-2025-29927?x=1") is False
    assert _is_safe_provenance_url(
        "https://osv.dev/vulnerability/UNION SELECT") is False
    dumped = redact_finding_dict(
        {"url": "https://evil.example/verylongtokenthatlookssecret1234567890"})
    assert dumped["url"] != "https://evil.example/verylongtokenthatlookssecret1234567890"


def test_merge_resets_remediation_detail():
    """A merged canonical finding never inherits one member's
    remediation — it is recomputed post-merge on the union."""
    from vulnora_cli.normalize import canonical_merge
    token = "cd888de6e05acc80"
    a = _f(rule="jwt", asset=".env.local", scanner="gitleaks",
           category="secret", credential_token=token, key_name="K",
           canonical_rule="secret-jwt")
    b = _f(rule="jwt-token", asset=".env.local", scanner="trivy",
           category="secret", credential_token=token, key_name="K",
           canonical_rule="secret-jwt")
    stale = Remediation(id="rem-stale", type="generic", title="t",
                        explanation="e", applicability="a",
                        verification=RemediationVerification.unverified,
                        verified_at=NOW)
    a.remediation_detail = stale
    b.remediation_detail = stale
    merged, _groups = canonical_merge([a, b])
    assert len(merged) == 1
    assert merged[0].remediation_detail is None


# --- Versions: semver + npm ranges -------------------------------------------
def test_compare_versions():
    assert compare_versions("14.2.25", "14.0.0") == 1
    assert compare_versions("14.0.0", "14.2.25") == -1
    assert compare_versions("14.2.25", "14.2.25") == 0
    assert compare_versions("15.6.0-canary.60", "15.6.0") == -1  # prerelease < release
    assert compare_versions("15.6.0-canary.60", "15.6.0-canary.61") == -1
    assert compare_versions("v14.2.25", "14.2.25") == 0
    assert compare_versions("not-a-version", "14.0.0") is None
    assert compare_versions("10.0.0", "9.1.0") == 1  # not lexical


def test_satisfies_range():
    assert satisfies_range("14.2.25", "^14.0.0") is True
    assert satisfies_range("15.0.0", "^14.0.0") is False
    assert satisfies_range("14.2.25", "~14.2.0") is True
    assert satisfies_range("14.3.0", "~14.2.0") is False
    assert satisfies_range("14.0.0", "14.0.0") is True
    assert satisfies_range("14.2.25", "14.0.0") is False  # exact pin
    assert satisfies_range("14.2.25", ">=14.0.0 <15.0.0") is True
    assert satisfies_range("14.2.25", "14.2.x") is True
    assert satisfies_range("14.2.25", "14.x") is True
    assert satisfies_range("14.2.25", "*") is True
    assert satisfies_range("14.2.25", "14.0.0 - 14.5.0") is True
    assert satisfies_range("15.0.0", "14.0.0 - 14.5.0") is False
    assert satisfies_range("14.2.25", "^14.0.0 || ^15.0.0") is True
    assert satisfies_range("16.0.0", "^14.0.0 || ^15.0.0") is False
    assert satisfies_range("14.2.25", "not a range") is None
    assert satisfies_range("15.6.0-canary.60", "^15.0.0") is False  # prerelease needs a prerelease range


def test_normalize_fixed_versions_comma_quirk():
    valid, rejected = normalize_fixed_versions(
        ["13.5.9", "13.5.9, 14.2.25, 15.2.3, 12.3.5"])
    assert valid == ["12.3.5", "13.5.9", "14.2.25", "15.2.3"]
    assert rejected == []
    valid, rejected = normalize_fixed_versions(["14.2.35", "garbage!!", None, ""])
    assert valid == ["14.2.35"]
    assert rejected == ["None", "garbage!!"]  # sorted, deduped


# --- Stage 3: dependency remediation -----------------------------------------
def test_dependency_verified_same_major_upgrade(tmp_path):
    """CVE-2025-29927 shape: installed 14.0.0, Trivy lists every branch,
    OSV lists 13.5.9 — the smallest appropriate upgrade is 14.2.25
    (same major), verified, with the older-branch fix as a noted
    limitation rather than a disagreement."""
    root = _npm_tree(tmp_path, lock={"next": "14.0.0", "lodash": "4.17.20"})
    f = _dep(fixed_version="13.5.9, 14.2.25, 15.2.3, 12.3.5",
             fixed_versions=["13.5.9", "13.5.9, 14.2.25, 15.2.3, 12.3.5"],
             merged_from=[_member("trivy", "13.5.9, 14.2.25, 15.2.3, 12.3.5", "m1"),
                          _member("osv-scanner", "13.5.9", "m2")])
    r = _eng(root).generate(f)
    assert r.type == "dependency-upgrade"
    assert r.verification == RemediationVerification.verified
    assert r.recommended_fixed_version == "14.2.25"
    assert r.alternative_fixed_versions == ["15.2.3"]
    assert r.constraint_status == "same-major"
    assert r.installed_version == "14.0.0"
    assert "matches package-lock.json" in r.applicability
    assert "npm install next@14.2.25" in (r.suggested_patch or "")
    assert r.suggested_patch_note is not None
    assert any("13.5.9" in lim and "not applicable" in lim
               for lim in r.limitations)
    # Provenance: both sources, with the advisory URL.
    assert {p.source for p in r.provenance} == {"trivy", "osv-scanner"}
    assert all(p.url == "https://osv.dev/vulnerability/CVE-2025-29927"
               for p in r.provenance)


def test_dependency_smallest_not_highest(tmp_path):
    """The display fixed_version is the HIGHEST (16.4.5); the smallest
    appropriate safe upgrade is 15.5.29. Never recommend the max."""
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(rule="CVE-2026-119348", fixed_version="16.4.5",
             fixed_versions=["16.4.5", "16.4.5, 15.5.29"],
             merged_from=[_member("trivy", "16.4.5, 15.5.29", "m1"),
                          _member("osv-scanner", "16.4.5", "m2")])
    # The member helper hardcodes CVE-2025-29927; rebuild with the right rule.
    for m in f.merged_from:
        m["rule_id"] = "CVE-2026-119348"
        m["cve"] = "CVE-2026-119348"
    r = _eng(root).generate(f)
    assert r.recommended_fixed_version == "15.5.29"
    assert r.alternative_fixed_versions == ["16.4.5"]
    assert r.constraint_status == "major-upgrade"
    # A major upgrade's compatibility is unproven: partially_verified.
    assert r.verification == RemediationVerification.partially_verified
    assert any("major version upgrade" in lim for lim in r.limitations)


def test_dependency_canary_versions_never_recommended(tmp_path):
    """Canary/pre-release fixed versions are never the recommendation
    and never appear in the alternatives when a stable fix exists."""
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(rule="GHSA-5j59-xgg2-r9c4",
             fixed_versions=["14.2.35",
                             "14.2.35, 15.0.7, 15.6.0-canary.60, 16.1.0-canary.19"],
             merged_from=[_member("trivy",
                                  "14.2.35, 15.0.7, 15.6.0-canary.60, 16.1.0-canary.19",
                                  "m1"),
                          _member("osv-scanner", "14.2.35", "m2")])
    for m in f.merged_from:
        m["rule_id"] = "GHSA-5j59-xgg2-r9c4"
        m["cve"] = "GHSA-5j59-xgg2-r9c4"
    r = _eng(root).generate(f)
    assert r.recommended_fixed_version == "14.2.35"
    assert "15.6.0-canary.60" not in r.alternative_fixed_versions
    assert "16.1.0-canary.19" not in r.alternative_fixed_versions
    assert r.verification == RemediationVerification.verified


def test_dependency_conflicting_sources_partially_verified(tmp_path):
    """Trivy says fixed in 14.2.25, OSV says 14.2.30: disjoint sets are a
    disagreement — partially_verified, alternatives listed, and the
    recommendation is the threshold-safe version (max of the minima)."""
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version="14.2.25",
             fixed_versions=["14.2.25", "14.2.30"],
             merged_from=[_member("trivy", "14.2.25", "m1"),
                          _member("osv-scanner", "14.2.30", "m2")])
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.partially_verified
    assert r.recommended_fixed_version == "14.2.30"
    assert r.alternative_fixed_versions == ["14.2.25"]
    assert any("disagree" in lim for lim in r.limitations)


def test_dependency_no_known_fix(tmp_path):
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version=None, fixed_versions=[],
             merged_from=[_member("trivy", "", "m1"),
                          _member("osv-scanner", "", "m2")])
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.no_known_fix
    assert r.recommended_fixed_version is None
    assert r.suggested_patch is None
    assert "No fixed version" in r.explanation


def test_dependency_missing_lockfile_downgrades(tmp_path):
    root = _npm_tree(tmp_path, lock=None)  # package.json only
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.partially_verified
    assert r.recommended_fixed_version == "14.2.25"
    assert any("No lockfile" in lim for lim in r.limitations)


def test_dependency_lockfile_mismatch_unverified(tmp_path):
    root = _npm_tree(tmp_path, lock={"next": "14.0.1"})
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.unverified
    assert any("does not match the lockfile" in lim for lim in r.limitations)


def test_dependency_stale_advisory_unverified(tmp_path):
    """All recorded fixed versions are older than the installed version:
    no applicable upgrade exists — unverified, never a downgrade."""
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version="13.5.9", fixed_versions=["13.5.9"],
             merged_from=[_member("trivy", "13.5.9", "m1"),
                          _member("osv-scanner", "13.5.9", "m2")])
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.unverified
    assert r.recommended_fixed_version is None
    assert any("no published fixed version is newer" in lim.lower()
               for lim in r.limitations)


def test_dependency_prerelease_only_partially_verified(tmp_path):
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version="15.6.0-canary.60",
             fixed_versions=["15.6.0-canary.60"],
             merged_from=[_member("trivy", "15.6.0-canary.60", "m1")])
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.partially_verified
    assert r.recommended_fixed_version is None
    assert any("pre-release" in lim for lim in r.limitations)


def test_dependency_constraint_satisfies(tmp_path):
    """A ^14.0.0 range is satisfied by 14.2.25: constraint_status
    'satisfies', verified."""
    root = _npm_tree(tmp_path, deps={"next": "^14.0.0"}, lock={"next": "14.0.0"})
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    r = _eng(root).generate(f)
    assert r.constraint_status == "satisfies"
    assert r.verification == RemediationVerification.verified
    assert "satisfies the declared constraint" in r.explanation


def test_dependency_constraint_absent_and_unparseable(tmp_path):
    # Package not declared in package.json: unresolved assumption, downgraded.
    root = _npm_tree(tmp_path, deps={"react": "18.2.0"}, lock={"next": "14.0.0"})
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    r = _eng(root).generate(f)
    assert r.constraint_status == "absent"
    assert r.verification == RemediationVerification.partially_verified
    assert any("No declared version constraint" in lim for lim in r.limitations)
    # Unparseable constraint (e.g. a git dependency): unknown, downgraded.
    root2 = _npm_tree(tmp_path, deps={"next": "git+https://example.com/next.git"},
                      lock={"next": "14.0.0"})
    r2 = _eng(root2).generate(_dep(fixed_version="14.2.25",
                                   fixed_versions=["14.2.25"],
                                   merged_from=[_member("trivy", "14.2.25", "m1")]))
    assert r2.constraint_status == "unknown"
    assert r2.verification == RemediationVerification.partially_verified


def test_dependency_installed_version_falls_back_to_lockfile(tmp_path):
    """The finding records no installed version but the lockfile does:
    the lockfile version is used, labelled as a fallback."""
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(installed=None, fixed_version="14.2.25",
             fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    r = _eng(root).generate(f)
    assert r.installed_version == "14.0.0"
    assert r.recommended_fixed_version == "14.2.25"
    assert any("not recorded on the finding" in lim for lim in r.limitations)


# --- Registry check (mocked HTTP) --------------------------------------------
class _FakeResp:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return self._body


def _registry_engine(root, fake, calls):
    """Engine with the registry enabled and urlopen replaced by `fake`."""
    import vulnora_cli.remediation as rem_mod
    engine = RemediationEngine(root, registry_enabled=True, now=NOW)
    orig = rem_mod.urllib.request.urlopen

    def patched(req, timeout=None):
        calls.append(str(req.full_url))
        return fake(req)

    rem_mod.urllib.request.urlopen = patched
    return engine, rem_mod, orig


def test_registry_exists_true_keeps_verified(tmp_path, monkeypatch):
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    calls: list = []
    engine, mod, orig = _registry_engine(
        root, lambda req: _FakeResp(200, b'{"version": "14.2.25"}'), calls)
    try:
        r = engine.generate(f)
    finally:
        mod.urllib.request.urlopen = orig
    assert r.verification == RemediationVerification.verified
    reg = [p for p in r.provenance if p.source == "npm-registry"]
    assert len(reg) == 1
    assert reg[0].registry_checked is True
    assert reg[0].registry_exists is True
    assert reg[0].url == "https://registry.npmjs.org/next/14.2.25"
    assert any("registry.npmjs.org/next/14.2.25" in c for c in calls)


def test_registry_404_adds_limitation_without_downgrade(tmp_path):
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    calls: list = []

    def fake_404(req):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

    engine, mod, orig = _registry_engine(root, fake_404, calls)
    try:
        r = engine.generate(f)
    finally:
        mod.urllib.request.urlopen = orig
    assert r.verification == RemediationVerification.verified
    reg = [p for p in r.provenance if p.source == "npm-registry"][0]
    assert reg.registry_checked is True
    assert reg.registry_exists is False
    assert any("does not exist" in lim for lim in r.limitations)


def test_registry_malformed_response_is_unknown(tmp_path):
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    calls: list = []
    # 200 with a body that is not a manifest for this version.
    engine, mod, orig = _registry_engine(
        root, lambda req: _FakeResp(200, b'{"version": "14.2.24"}'), calls)
    try:
        r = engine.generate(f)
    finally:
        mod.urllib.request.urlopen = orig
    reg = [p for p in r.provenance if p.source == "npm-registry"][0]
    assert reg.registry_checked is True
    assert reg.registry_exists is None
    assert r.verification == RemediationVerification.verified
    # And a non-JSON body is equally unknown, never trusted.
    engine2, mod2, orig2 = _registry_engine(
        root, lambda req: _FakeResp(200, b'not json at all'), calls)
    try:
        r2 = engine2.generate(_dep(fixed_version="14.2.25",
                                    fixed_versions=["14.2.25"],
                                    merged_from=[_member("trivy", "14.2.25", "m1")]))
    finally:
        mod2.urllib.request.urlopen = orig2
    reg2 = [p for p in r2.provenance if p.source == "npm-registry"][0]
    assert reg2.registry_exists is None


def test_registry_unreachable_latches_and_never_fails_scan(tmp_path):
    """A transport failure latches the scan offline: the second lookup
    (different version) makes no HTTP call, and the remediation is
    unaffected (verification unchanged, provenance records unknown)."""
    import vulnora_cli.remediation as rem_mod
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    calls: list = []

    def fake_down(req, timeout=None):
        calls.append(str(req.full_url))
        raise urllib.error.URLError("connection refused")

    engine = RemediationEngine(root, registry_enabled=True, now=NOW)
    orig = rem_mod.urllib.request.urlopen
    rem_mod.urllib.request.urlopen = fake_down
    try:
        f1 = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
                  merged_from=[_member("trivy", "14.2.25", "m1")])
        r1 = engine.generate(f1)
        f2 = _dep(rule="CVE-2024-34351", fixed_version="14.1.1",
                  fixed_versions=["14.1.1"],
                  merged_from=[_member("trivy", "14.1.1", "m1")])
        r2 = engine.generate(f2)
    finally:
        rem_mod.urllib.request.urlopen = orig
    assert len(calls) == 1  # latched after the first failure
    for r in (r1, r2):
        reg = [p for p in r.provenance if p.source == "npm-registry"][0]
        assert reg.registry_checked is False
        assert reg.registry_exists is None
    assert r1.verification == RemediationVerification.verified
    assert r2.verification == RemediationVerification.verified


def test_registry_disabled_records_limitation(tmp_path):
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    r = _eng(root, registry_enabled=False).generate(f)
    assert r.verification == RemediationVerification.verified
    assert not [p for p in r.provenance if p.source == "npm-registry"]
    assert any("registry check disabled" in lim for lim in r.limitations)


# --- Stage 4: config / application remediation -------------------------------
def _rls_finding(rule, title, excerpt, line, asset="supabase/migrations/001_init.sql"):
    return _f(rule=rule, asset=asset, scanner="vulnora-check",
              category="authorization", severity=Severity.high,
              evidence=[Evidence(file=asset, line=line, excerpt=excerpt,
                                 scanner_rule_id=rule)],
              title=title)


def test_rls_findings_get_distinct_remediations(tmp_path):
    """001 vs 002 vs 003 are different problems: enabling RLS vs
    tightening a permissive policy vs adding WITH CHECK."""
    root = tmp_path / "proj"
    root.mkdir()
    eng = _eng(root)
    f1 = _rls_finding(
        "VULNORA-SUPABASE-001",
        "Supabase table 'notes' has Row Level Security disabled",
        "create table public.notes (id uuid primary key, user_id uuid, title text);", 1)
    f2 = _rls_finding(
        "VULNORA-SUPABASE-002",
        "Supabase RLS policy allows all rows (USING (true))",
        'create policy "open notes" on public.notes for select using (true);', 3)
    f3 = _rls_finding(
        "VULNORA-SUPABASE-003",
        "Supabase policy on 'notes' has no WITH CHECK (row ownership can be reassigned)",
        'create policy "insert notes" on public.notes for insert with check (true)', 4)
    r1, r2, r3 = (eng.generate(f) for f in (f1, f2, f3))
    assert r1.title == "Enable Row Level Security on table notes"
    assert "ENABLE ROW LEVEL SECURITY" in (r1.suggested_patch or "")
    assert "public.notes" in (r1.suggested_patch or "")
    assert r2.title == "Replace the permissive USING (true) policy on notes"
    assert "USING (auth.uid() = user_id)" in (r2.suggested_patch or "")
    assert "USING (true)" not in (r2.suggested_patch or "").split("current:")[1]
    assert "WITH CHECK" not in (r2.suggested_patch or "").split("current:")[1]
    assert r3.title == 'Add WITH CHECK to the "insert notes" policy on notes'
    assert "WITH CHECK (auth.uid() = user_id)" in (r3.suggested_patch or "")
    # All three are partially_verified (rule+file+line confirmed), never verified.
    assert all(r.verification == RemediationVerification.partially_verified
               for r in (r1, r2, r3))
    # Each names its own file:line.
    assert (r1.affected_file, r1.affected_line) == (
        "supabase/migrations/001_init.sql", 1)
    assert (r2.affected_file, r2.affected_line) == (
        "supabase/migrations/001_init.sql", 3)
    assert (r3.affected_file, r3.affected_line) == (
        "supabase/migrations/001_init.sql", 4)


def test_rls_snippet_omitted_when_table_unknown(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = _rls_finding("VULNORA-SUPABASE-001",
                     "Supabase table has Row Level Security disabled",
                     "something with no table name at all", 1)
    r = _eng(root).generate(f)
    assert r.suggested_patch is None
    assert any("table name could not be determined" in lim
               for lim in r.limitations)


def test_nextjs_001_snippet_uses_real_client_binding(tmp_path):
    """The snippet uses the Supabase client binding actually imported
    in the flagged file — never a guessed variable name."""
    root = _npm_tree(tmp_path, extra_files={
        "app/actions/notes.ts":
            '"use server";\n'
            'import { supabaseServer } from "../../lib/supabase-server";\n'
            'export async function deleteNote(id: string) {\n'
            '  await supabaseServer.from("notes").delete().eq("id", id);\n}\n'})
    f = _f(rule="VULNORA-NEXTJS-001", asset="app/actions/notes.ts",
           scanner="vulnora-check", category="authorization",
           evidence=[Evidence(file="app/actions/notes.ts", line=1,
                              excerpt="export async function deleteNote(id: string) {",
                              scanner_rule_id="VULNORA-NEXTJS-001")],
           title="Server Action without an authentication check")
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.partially_verified
    assert "supabaseServer.auth.getUser()" in (r.suggested_patch or "")
    assert "Server Action" in r.title
    assert "app/actions/notes.ts:1" in r.applicability
    # No client binding in the file -> snippet omitted, reason recorded.
    root2 = _npm_tree(tmp_path, extra_files={
        "app/actions/notes.ts":
            '"use server";\nexport async function deleteNote(id: string) {}\n'})
    r2 = _eng(root2).generate(f)
    assert r2.suggested_patch is None
    assert any("client binding could not be determined" in lim
               for lim in r2.limitations)


def test_nextjs_002_method_specific_and_response_helper(tmp_path):
    root = _npm_tree(tmp_path, extra_files={
        "app/api/notes/route.ts":
            'import { NextResponse } from "next/server";\n'
            'import { supabaseServer } from "../../../lib/supabase-server";\n'
            'export async function POST(req: Request) {\n'
            '  await supabaseServer.from("notes").insert({});\n}\n'
            'export async function GET() {\n'
            '  const { data } = await supabaseServer.from("notes").select("*");\n}\n'})
    eng = _eng(root)
    for method, line in (("GET", 9), ("POST", 4)):
        f = _f(rule="VULNORA-NEXTJS-002", asset="app/api/notes/route.ts",
               scanner="vulnora-check", category="authorization",
               evidence=[Evidence(file="app/api/notes/route.ts", line=line,
                                  excerpt=f"export async function {method}() {{",
                                  scanner_rule_id="VULNORA-NEXTJS-002")],
               title=f"API route {method} handler without an authentication check")
        r = eng.generate(f)
        assert method in r.title
        assert f"the {method} handler" in (r.suggested_patch or "")
        assert "NextResponse.json" in (r.suggested_patch or "")
        assert "supabaseServer.auth.getUser()" in (r.suggested_patch or "")
    # Without a NextResponse import the snippet falls back to Response.json.
    root2 = _npm_tree(tmp_path, extra_files={
        "app/api/notes/route.ts":
            'import { supabaseServer } from "../../../lib/supabase-server";\n'
            'export async function GET() {\n'
            '  await supabaseServer.from("notes").select("*");\n}\n'})
    f = _f(rule="VULNORA-NEXTJS-002", asset="app/api/notes/route.ts",
           scanner="vulnora-check", category="authorization",
           evidence=[Evidence(file="app/api/notes/route.ts", line=2,
                              excerpt="export async function GET() {",
                              scanner_rule_id="VULNORA-NEXTJS-002")],
           title="API route GET handler without an authentication check")
    r = _eng(root2).generate(f)
    assert "Response.json" in (r.suggested_patch or "")
    assert "NextResponse" not in (r.suggested_patch or "")


def test_nextjs_002_no_privileged_claim_without_service_role_evidence(tmp_path):
    """F-R1 (review): the privileged-client sentence must come from
    evidence. A POST handler with no Supabase client at all is still a
    real 002 finding, but the engine must not claim it reads through a
    privileged (service-role) client — with the anon client (or no
    client) that sentence is false."""
    root = _npm_tree(tmp_path / "a", extra_files={
        "app/api/notes/route.ts":
            'import { NextResponse } from "next/server";\n'
            'export async function POST(req: Request) {\n'
            '  const body = await req.json();\n'
            '  await fetch("https://example.com/hook", {method: "POST", body: JSON.stringify(body)});\n'
            '  return NextResponse.json({ ok: true });\n}\n'})
    f = _f(rule="VULNORA-NEXTJS-002", asset="app/api/notes/route.ts",
           scanner="vulnora-check", category="authorization",
           evidence=[Evidence(file="app/api/notes/route.ts", line=2,
                              excerpt="export async function POST(req: Request) {",
                              scanner_rule_id="VULNORA-NEXTJS-002")],
           title="API route POST handler without an authentication check")
    r = _eng(root).generate(f)
    assert "privileged" not in r.explanation
    assert "service-role" not in r.explanation
    # Control: the fixture's GET-via-supabaseServer case keeps the sentence.
    root2 = _npm_tree(tmp_path / "b", extra_files={
        "app/api/notes/route.ts":
            'import { supabaseServer } from "../../../lib/supabase-server";\n'
            'export async function GET() {\n'
            '  const { data } = await supabaseServer.from("notes").select("*");\n}\n'})
    f2 = _f(rule="VULNORA-NEXTJS-002", asset="app/api/notes/route.ts",
            scanner="vulnora-check", category="authorization",
            evidence=[Evidence(file="app/api/notes/route.ts", line=2,
                               excerpt="export async function GET() {",
                               scanner_rule_id="VULNORA-NEXTJS-002")],
            title="API route GET handler without an authentication check")
    r2 = _eng(root2).generate(f2)
    assert "privileged (service-role) client" in r2.explanation


def test_service_role_remediation_covers_rotation_and_server_side(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = _f(rule="VULNORA-NEXTJS-003", asset=".env.local", scanner="vulnora-check",
           category="secret", severity=Severity.critical,
           credential_token="cd888de6e05acc80",
           key_name="NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
           evidence=[Evidence(file=".env.local", line=3,
                              excerpt="NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=***REDACTED***",
                              scanner_rule_id="VULNORA-NEXTJS-003"),
                     Evidence(file="lib/supabase-client.ts", line=5,
                              excerpt="service_role referenced in client code (value redacted)",
                              scanner_rule_id="VULNORA-NEXTJS-003")],
           title="Secret exposed to the browser via NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY")
    r = _eng(root).generate(f)
    assert r.type == "secret-rotation"
    assert "rotate" in r.title.lower()
    assert "rotate it" in r.explanation
    assert "server-only" in r.explanation
    assert "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY" in r.applicability
    # The snippet renames the variable server-side (NEXT_PUBLIC_ stripped)
    # and never contains a secret value.
    assert "SUPABASE_SERVICE_ROLE_KEY=<paste the rotated key here>" in (r.suggested_patch or "")
    assert "Delete NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY" in (r.suggested_patch or "")
    assert "***REDACTED***" not in (r.suggested_patch or "")
    # Rotation is not verifiable from scan evidence: never verified.
    assert r.verification == RemediationVerification.partially_verified
    assert any("Rotation cannot be verified" in lim for lim in r.limitations)


def test_anon_secret_is_public_by_design(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = _f(rule="jwt", asset=".env.local", scanner="gitleaks",
           category="secret", severity=Severity.high,
           credential_token="67644776d7d60a4b",
           key_name="NEXT_PUBLIC_SUPABASE_ANON_KEY",
           canonical_rule="secret-jwt",
           evidence=[Evidence(file=".env.local", line=2,
                              excerpt="NEXT_PUBLIC_SUPABASE_ANON_KEY=***REDACTED*** (rule jwt)",
                              scanner_rule_id="jwt")],
           title="Secret detected: jwt (NEXT_PUBLIC_SUPABASE_ANON_KEY)")
    r = _eng(root).generate(f)
    assert "public by design" in r.explanation
    assert "Row Level Security" in r.explanation
    assert r.verification == RemediationVerification.partially_verified


def test_semgrep_generic_snippet_from_evidence(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = _f(rule="rules.vulnora-nextjs-dangerously-set-inner-html",
           asset="app/page.tsx", scanner="semgrep", category="xss",
           evidence=[Evidence(file="app/page.tsx", line=4,
                              excerpt="  return <div dangerouslySetInnerHTML={{ __html: q }} />;",
                              scanner_rule_id="rules.vulnora-nextjs-dangerously-set-inner-html")],
           title="dangerouslySetInnerHTML renders raw HTML — XSS if the value is user-controlled.",
           remediation="Render text with React escaping, or sanitize with a vetted sanitizer and an allowlist.")
    r = _eng(root).generate(f)
    assert "<div>{q}</div>" in (r.suggested_patch or "")
    assert "Render text with React escaping" in r.explanation
    assert r.verification == RemediationVerification.partially_verified
    # Without an extractable variable the snippet is omitted, not guessed.
    f2 = _f(rule="rules.vulnora-nextjs-eval", asset="app/x.ts",
            scanner="semgrep", category="code-injection",
            evidence=[Evidence(file="app/x.ts", line=1, excerpt="eval(x)",
                               scanner_rule_id="rules.vulnora-nextjs-eval")],
            title="eval() executes a string as code.",
            remediation="Do not use eval(); use JSON.parse or a safe alternative.")
    r2 = _eng(root).generate(f2)
    assert r2.suggested_patch is None
    assert any("No suggested patch included" in lim for lim in r2.limitations)


def test_generic_fallback_is_explicit(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = _f(rule="SOME-UNKNOWN-RULE", asset="x.ts", scanner="trivy",
           category="misconfiguration",
           evidence=[Evidence(file="x.ts", line=1, excerpt="x",
                              scanner_rule_id="SOME-UNKNOWN-RULE")],
           title="Something misconfigured")
    r = _eng(root).generate(f)
    assert r.type == "generic"
    assert r.verification == RemediationVerification.unverified
    assert r.suggested_patch is None
    assert any("No remediation template exists" in lim for lim in r.limitations)
    # Informational findings need no fix.
    f2 = _f(rule="SOME-UNKNOWN-RULE", asset="x.ts", scanner="trivy",
            category="misconfiguration", severity=Severity.info,
            evidence=[Evidence(file="x.ts", line=1, excerpt="x",
                               scanner_rule_id="SOME-UNKNOWN-RULE")],
            title="Something informational")
    r2 = _eng(root).generate(f2)
    assert r2.verification == RemediationVerification.not_applicable


def test_config_without_line_is_unverified(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    f = _rls_finding("VULNORA-SUPABASE-001",
                     "Supabase table 'notes' has Row Level Security disabled",
                     "create table public.notes (id uuid primary key);", None)
    r = _eng(root).generate(f)
    assert r.verification == RemediationVerification.unverified


def test_config_verification_never_verified_on_fixture():
    """No config/app remediation on the real fixture may claim verified."""
    data = json.loads(GOLDEN_ASSESSMENT.read_text())
    findings = [Finding.model_validate(f) for f in data["findings"]]
    eng = _eng(VULN)
    for f in findings:
        if f.category == "dependency":
            continue
        r = eng.generate(f)
        assert r.verification != RemediationVerification.verified, f.rule_id


# --- Stage 5: canonical + integration ----------------------------------------
def _stored_assessment():
    data = json.loads(GOLDEN_ASSESSMENT.read_text())
    return [Finding.model_validate(f) for f in data["findings"]]


def test_one_remediation_per_canonical_finding():
    """Every finding in the stored vulnerable assessment gets exactly
    one structured remediation; the service-role canonical (5 members,
    4 sources) gets exactly one, with provenance from its sources."""
    findings = _stored_assessment()
    assert len(findings) == 51
    eng = _eng(VULN)
    eng.attach_all(findings)
    assert all(f.remediation_detail is not None for f in findings)
    assert len({f.remediation_detail.id for f in findings}) == 51
    service = [f for f in findings
               if (f.canonical_key or "").startswith("service-role:")]
    assert len(service) == 1
    rem = service[0].remediation_detail
    assert rem.type == "secret-rotation"
    assert sorted(rem.sources) == ["gitleaks", "semgrep", "trivy", "vulnora-check"]
    assert "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY" in rem.applicability
    # Dependency provenance preserves the contributing scanners.
    dep = [f for f in findings if f.category == "dependency"][0]
    assert sorted(dep.remediation_detail.sources) == ["osv-scanner", "trivy"]
    assert {p.source for p in dep.remediation_detail.provenance} >= {
        "osv-scanner", "trivy"}


def test_no_fabricated_snippets_on_fixture():
    """Every snippet on the real fixture is grounded: quoted 'current'
    policy lines are verbatim lines of the migration file, the auth
    snippets use the client binding actually imported in the file, and
    the service-role snippet names the key actually on the finding."""
    findings = _stored_assessment()
    eng = _eng(VULN)
    migration = (VULN / "supabase/migrations/001_init.sql").read_text()
    for f in findings:
        r = eng.generate(f)
        if not r.suggested_patch:
            continue
        if f.rule_id in ("VULNORA-SUPABASE-002", "VULNORA-SUPABASE-003"):
            quoted = re.search(r"-- current: (.+)", r.suggested_patch)
            assert quoted, f.rule_id
            assert quoted.group(1).rstrip(";") in migration, f.rule_id
        if f.rule_id in ("VULNORA-NEXTJS-001", "VULNORA-NEXTJS-002"):
            assert "supabaseServer.auth.getUser()" in r.suggested_patch
            assert "supabaseServer" in (VULN / f.asset).read_text()
        if (f.canonical_key or "").startswith("service-role:"):
            assert "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY" in r.suggested_patch
            assert "SUPABASE_SERVICE_ROLE_KEY=<paste the rotated key here>" in \
                r.suggested_patch


def test_report_renders_structured_remediation(tmp_path):
    from vulnora_cli.report import render_html
    f = _dep(fixed_version="14.2.25", fixed_versions=["14.2.25"],
             merged_from=[_member("trivy", "14.2.25", "m1")])
    root = _npm_tree(tmp_path, lock={"next": "14.0.0"})
    _eng(root).attach(f)
    data = {
        "id": "x", "project_name": "p", "created_at": NOW, "target": "t",
        "summary": {"total": 1, "by_severity": {
            "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}},
        "scanner_status": {},
        "findings": [f.model_dump(mode="json")],
    }
    out = render_html(data)
    assert "Structured remediation" in out
    assert "Upgrade next to 14.2.25" in out
    assert "verified" in out


@contextmanager
def _fixture_copy(tmp_path: Path, src: Path, name: str):
    """Same shape as test_normalization's copy helper: keeps cache +
    assessments, excludes path-bound identity state, removed on exit
    (/tmp is a 512 MB tmpfs)."""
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
    # and the finding/remediation content is the full baseline — the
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


def _strip_timestamps(obj):
    """Remediation equality ignores per-run timestamps (verified_at,
    registry_checked_at) — everything else must match exactly."""
    if isinstance(obj, dict):
        return {k: _strip_timestamps(v) for k, v in obj.items()
                if k not in ("verified_at", "registry_checked_at")}
    if isinstance(obj, list):
        return [_strip_timestamps(v) for v in obj]
    return obj


def _without_osv_attribution(rem):
    """Strip OSV-attribution from a remediation detail (deep copy).

    Phase 9: a cold scan has no OSV input (sandboxed OSV is
    unavailable on this VM), so its remediation legitimately lacks
    OSV provenance/sources/limitations and names only Trivy in the
    applicability clause. Stripping exactly those contributions from
    the warm side must reproduce the cold side — the recommended
    version, verification state and every other field must match.
    Returns (stripped, had_osv) so the caller can prove the strip
    applied exactly where OSV contributed (never vacuously).
    """
    rem = copy.deepcopy(rem)
    had_osv = "osv-scanner" in (rem.get("sources") or [])
    rem["sources"] = [s for s in rem.get("sources", []) if s != "osv-scanner"]
    rem["provenance"] = [p for p in rem.get("provenance", [])
                         if p.get("source") != "osv-scanner"]
    rem["limitations"] = [l for l in rem.get("limitations", [])
                          if not l.startswith("osv-scanner's recorded fixed version")]
    app = rem.get("applicability", "")
    if "(reported by osv-scanner, trivy)" in app:
        rem["applicability"] = app.replace(
            "(reported by osv-scanner, trivy)", "(reported by trivy)")
    return rem, had_osv


def test_warm_eq_no_cache_remediation(tmp_path, monkeypatch):
    """Stage 5 determinism: warm and --no-cache scans of both fixtures
    produce identical remediation content (timestamps normalised) —
    modulo OSV attribution (Phase 9): a cold scan has no OSV input,
    so its remediation legitimately lacks the OSV provenance, sources,
    fixed-version limitation and "(reported by osv-scanner, trivy)"
    clause. Stripping exactly those contributions from the warm side
    must reproduce the cold side exactly; the recommended version and
    verification state must match. Registry lookups are disabled here
    so the test does not depend on network; the live-registry path is
    covered by mocked unit tests plus a one-off manual integration
    check."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    with _fixture_copy(tmp_path, VULN, "vuln-warm") as copy:
        warm = _scan(copy)
        assert warm["summary"]["total"] == 51
        assert (warm["summary"]["by_severity"]["critical"],
                warm["summary"]["by_severity"]["high"],
                warm["summary"]["by_severity"]["medium"],
                warm["summary"]["by_severity"]["low"]) == (5, 21, 21, 4)
    with _fixture_copy(tmp_path, VULN, "vuln-cold") as copy:
        cold = _scan(copy, ["--no-cache"])
        assert cold["summary"]["total"] == 51
    warm_rem = {f["id"]: _strip_timestamps(f.get("remediation_detail"))
                for f in warm["findings"]}
    cold_rem = {f["id"]: _strip_timestamps(f.get("remediation_detail"))
                for f in cold["findings"]}
    assert set(warm_rem) == set(cold_rem)
    assert all(v is not None for v in warm_rem.values())
    assert all(v is not None for v in cold_rem.values())
    for fid in warm_rem:
        stripped, had_osv = _without_osv_attribution(warm_rem[fid])
        # Cold must equal warm-minus-OSV-attribution exactly: the only
        # permitted difference is the missing OSV input.
        assert stripped == cold_rem[fid], fid
        # The strip must be exact, never vacuous: a finding whose warm
        # remediation names OSV must differ from the cold one (by that
        # attribution), and a finding with no OSV contribution must be
        # identical unmodified.
        if had_osv:
            assert warm_rem[fid] != cold_rem[fid], fid
        else:
            assert warm_rem[fid] == cold_rem[fid], fid
        # Verification state must match exactly, timestamps aside.
        assert warm_rem[fid]["verification"] == cold_rem[fid]["verification"]
    with _fixture_copy(tmp_path, CLEAN, "clean") as copy:
        clean = _scan(copy)
        assert clean["summary"]["total"] == 0
