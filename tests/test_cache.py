"""Phase 3 tests: intelligent scanner caching.

Covers: basic caching, invalidation, failure handling, concurrency,
privacy, and the --no-cache / --clear-cache / --cache-info CLI flags.
Real scanner binaries are used only through the existing fixture scans
(see the Phase 3 report); these tests use tmp projects and fakes so they
stay fast and hermetic.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import cache as cache_mod
from vulnora_cli.cache import (
    CACHE_FORMAT_VERSION, Cache, CacheKey, build_cache_keys, hash_tree,
)
from vulnora_cli.discovery import discover
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity
from vulnora_cli.scanners import (
    STATUS_FAILED, STATUS_INVALID_OUTPUT, STATUS_OK, STATUS_TIMEOUT,
    STATUS_UNAVAILABLE, ScannerResult, _parse_trivy, run_all_scanners,
)
import vulnora_cli.scanners as scanners

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"


def make_finding(rule: str = "CVE-2020-1", asset: str = "package-lock.json",
                 scanner: str = "trivy") -> Finding:
    return Finding.new(
        title=f"{rule}: test", description="test finding", category="dependency",
        severity=Severity.high, confidence=Confidence.single_source,
        source_scanner=scanner, rule_id=rule, asset=asset,
        provenance=Provenance.deterministic)


def make_result(n: int = 1, status: str = STATUS_OK) -> ScannerResult:
    return ScannerResult(findings=[make_finding(f"CVE-2020-{i}") for i in range(n)],
                         status=status, detail="", duration_s=1.25,
                         report_bytes=1234, retries=0)


def make_project(tmp_path: Path, name: str = "proj") -> Path:
    root = tmp_path / name
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text(json.dumps({
        "name": name, "dependencies": {"next": "14.0.0", "react": "18.2.0"}}))
    (root / "package-lock.json").write_text(json.dumps(
        {"name": name, "lockfileVersion": 3, "packages": {}}))
    (root / "app" / "page.ts").write_text("export default function Page() { return 1; }\n")
    (root / "lib").mkdir()
    (root / "lib" / "a.ts").write_text("export const x = 1;\n")
    return root


def strip_times(findings):
    """Findings minus first_seen/last_seen (timestamps legitimately differ
    between a fresh run and a cached one)."""
    out = []
    for f in findings:
        d = f.model_dump(mode="json")
        d.pop("first_seen", None)
        d.pop("last_seen", None)
        out.append(d)
    return out


# --- Key construction ------------------------------------------------------
def test_cache_keys_stable_across_builds(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    disc = discover(root)
    k1 = build_cache_keys(root, RULES, disc, c)
    k2 = build_cache_keys(root, RULES, disc, c)
    assert {s: (v.key if v else None) for s, v in k1.items()} == \
           {s: (v.key if v else None) for s, v in k2.items()}
    assert all(v is not None for v in k1.values())


def test_tree_hash_ignores_vulnora_dir(tmp_path):
    root = make_project(tmp_path)
    before = hash_tree(root)
    (root / ".vulnora" / "cache").mkdir(parents=True)
    (root / ".vulnora" / "cache" / "gitleaks-abc.json").write_text("x" * 10000)
    (root / ".vulnora" / "assessments").mkdir(exist_ok=True)
    (root / ".vulnora" / "assessments" / "a.json").write_text("{}")
    assert hash_tree(root) == before


def test_tree_hash_changes_on_source_modification(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    k1 = build_cache_keys(root, RULES, discover(root), c)
    (root / "lib" / "a.ts").write_text("export const x = 2;\n")
    k2 = build_cache_keys(root, RULES, discover(root), c)
    assert k1["gitleaks"].key != k2["gitleaks"].key
    assert k1["semgrep"].key != k2["semgrep"].key
    # OSV only reads lockfiles: a source change must NOT invalidate it.
    assert k1["osv-scanner"].key == k2["osv-scanner"].key


def test_new_and_deleted_files_change_tree_hash(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    k1 = build_cache_keys(root, RULES, discover(root), c)
    (root / "lib" / "b.ts").write_text("export const y = 1;\n")
    k2 = build_cache_keys(root, RULES, discover(root), c)
    assert k1["gitleaks"].key != k2["gitleaks"].key
    (root / "lib" / "b.ts").unlink()
    k3 = build_cache_keys(root, RULES, discover(root), c)
    assert k3["gitleaks"].key == k1["gitleaks"].key
    (root / "lib" / "a.ts").unlink()
    k4 = build_cache_keys(root, RULES, discover(root), c)
    assert k4["gitleaks"].key != k1["gitleaks"].key


def test_lockfile_change_invalidates_trivy_and_osv_only(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    k1 = build_cache_keys(root, RULES, discover(root), c)
    (root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {"x": {}}}))
    k2 = build_cache_keys(root, RULES, discover(root), c)
    assert k1["trivy"].key != k2["trivy"].key
    assert k1["osv-scanner"].key != k2["osv-scanner"].key
    # Gitleaks/Semgrep keys include the tree hash, which covers the
    # lockfile too (it is a scanned file), so they change as well.
    assert k1["gitleaks"].key != k2["gitleaks"].key


def test_rule_change_invalidates_semgrep_only(tmp_path):
    root = make_project(tmp_path)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "vulnora-nextjs.yaml").write_text("rules:\n- id: test\n")
    c = Cache(root)
    k1 = build_cache_keys(root, rules, discover(root), c)
    (rules / "vulnora-nextjs.yaml").write_text("rules:\n- id: test-changed\n")
    k2 = build_cache_keys(root, rules, discover(root), c)
    assert k1["semgrep"].key != k2["semgrep"].key
    assert k1["gitleaks"].key == k2["gitleaks"].key
    assert k1["trivy"].key == k2["trivy"].key
    assert k1["osv-scanner"].key == k2["osv-scanner"].key
    assert k1["vulnora-check"].key == k2["vulnora-check"].key


def test_scanner_version_change_invalidates(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    c = Cache(root)
    disc = discover(root)
    k1 = build_cache_keys(root, RULES, disc, c)
    monkeypatch.setattr(c._versions, "get", lambda name: "99.99.99")
    k2 = build_cache_keys(root, RULES, disc, c)
    for name in ("gitleaks", "semgrep", "trivy", "osv-scanner"):
        assert k1[name].key != k2[name].key, name


def test_cache_version_query_does_not_execute_unverified_binary(tmp_path, monkeypatch):
    """H1: the cache version probe must never execute an unverified
    binary. A fake gitleaks at the resolved path — printing exactly
    the pinned version string — must not run: no marker file, version
    None ("unknown" in the key), and the runner still reports the
    scanner unavailable with an integrity reason."""
    faketools = tmp_path / "faketools"
    faketools.mkdir()
    marker = tmp_path / "executed.marker"
    fake = faketools / "gitleaks"
    fake.write_text("#!/bin/sh\n"
                    f"touch {marker}\n"
                    'echo "gitleaks version 8.30.1"\n')
    fake.chmod(0o755)
    monkeypatch.setenv("VULNORA_TOOLS", str(faketools))
    root = make_project(tmp_path)
    c = Cache(root)
    # Direct version query: must not execute the fake.
    assert c._versions.get("gitleaks") is None
    assert not marker.exists()
    # Full key build (the __main__ path, before any scanner runs):
    # same guarantee, and the key records the version as unknown.
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert not marker.exists()
    assert keys["gitleaks"].components["version"] == "unknown"
    # And the runner still refuses to run it, with an integrity reason.
    result = scanners.run_gitleaks(root)
    assert not marker.exists()
    assert result.status == STATUS_UNAVAILABLE
    assert "integrity check failed" in result.detail
    assert "checksum mismatch" in result.detail


def test_trivy_db_metadata_fallback_does_not_execute_unverified_binary(tmp_path, monkeypatch):
    """H1: the `trivy version` fallback in get_trivy_db_metadata must
    not execute an unverified binary either. With no DB metadata file
    anywhere and a fake trivy at the resolved path, the fallback yields
    no metadata, the fake never runs, and Trivy is therefore not cached."""
    faketools = tmp_path / "faketools"
    faketools.mkdir()
    marker = tmp_path / "executed.marker"
    fake = faketools / "trivy"
    fake.write_text("#!/bin/sh\n"
                    f"touch {marker}\n"
                    'echo "Version: 0.76.2"\n'
                    'echo "UpdatedAt: 2020-01-01T00:00:00Z"\n')
    fake.chmod(0o755)
    monkeypatch.setenv("VULNORA_TOOLS", str(faketools))
    # No metadata file anywhere: empty TRIVY_CACHE_DIR and a HOME
    # without a trivy cache.
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "empty-trivy-cache"))
    monkeypatch.setenv("HOME", str(tmp_path))
    assert cache_mod.get_trivy_db_metadata() is None
    assert not marker.exists()
    root = make_project(tmp_path)
    keys = build_cache_keys(root, RULES, discover(root), Cache(root))
    assert keys["trivy"] is None
    assert not marker.exists()


def test_trivy_db_update_invalidates_trivy(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    c = Cache(root)
    k1 = build_cache_keys(root, RULES, discover(root), c)
    monkeypatch.setattr(cache_mod, "get_trivy_db_metadata",
                        lambda: {"version": "2", "updated_at": "2026-12-01T00:00:00Z"})
    k2 = build_cache_keys(root, RULES, discover(root), c)
    assert k1["trivy"].key != k2["trivy"].key
    assert k1["gitleaks"].key == k2["gitleaks"].key


def test_trivy_not_cached_when_db_metadata_unavailable(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    c = Cache(root)
    monkeypatch.setattr(cache_mod, "get_trivy_db_metadata", lambda: None)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert keys["trivy"] is None
    assert keys["gitleaks"] is not None


def test_trivy_db_corrupt_metadata_disables_cache(tmp_path, monkeypatch):
    """§2 (review): a present-but-corrupt Trivy DB metadata file must
    refuse caching outright. The first existing metadata file is
    authoritative for the DB Trivy will use, so it must not fall
    through to another location's metadata or to a possibly-stale
    `trivy version` line — even one that reports an UpdatedAt."""
    root = make_project(tmp_path)
    dbdir = tmp_path / "trivy-cache" / "db"
    dbdir.mkdir(parents=True)
    (dbdir / "metadata.json").write_text("{corrupt json")
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy-cache"))
    monkeypatch.setattr(cache_mod, "resolve_tool", lambda name: "/bin/true")
    real_run = cache_mod.subprocess.run

    def _fake_run(cmd, *a, **k):
        # Only `trivy version` is faked (stale UpdatedAt); anything else
        # runs for real, so version probing for other scanners is unaffected.
        if cmd and "version" in cmd:
            return SimpleNamespace(
                stdout="Version: 0.1.0\nUpdatedAt: 2020-01-01T00:00:00Z\n",
                stderr="")
        return real_run(cmd, *a, **k)

    monkeypatch.setattr(cache_mod.subprocess, "run", _fake_run)
    assert cache_mod.get_trivy_db_metadata() is None
    keys = build_cache_keys(root, RULES, discover(root), Cache(root))
    assert keys["trivy"] is None
    assert keys["gitleaks"] is not None


def test_vulnora_check_key_changes_with_checked_files(tmp_path):
    root = make_project(tmp_path)
    (root / "app" / "api" / "notes").mkdir(parents=True)
    (root / "app" / "api" / "notes" / "route.ts").write_text(
        "export async function POST(req: Request) { return Response.json({}); }\n")
    c = Cache(root)
    k1 = build_cache_keys(root, RULES, discover(root), c)
    # app/api/notes/route.ts is a discovered route, so the checks read it:
    # changing it must invalidate the vulnora-check key.
    (root / "app" / "api" / "notes" / "route.ts").write_text(
        "export async function POST(req: Request) { return Response.json({ok: 1}); }\n")
    k2 = build_cache_keys(root, RULES, discover(root), c)
    assert k1["vulnora-check"].key != k2["vulnora-check"].key
    # ...but not the OSV key (OSV only reads lockfiles).
    assert k1["osv-scanner"].key == k2["osv-scanner"].key


# --- Basic lookup / store ----------------------------------------------------
def test_store_then_hit_returns_identical_findings(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    result = make_result(2)
    assert c.store(keys["trivy"], result) is True
    lookup = c.lookup(keys["trivy"])
    assert lookup.status == "hit"
    assert lookup.result is not None
    assert lookup.result.cached is True
    assert lookup.result.cache_status == "hit"
    assert strip_times(lookup.result.findings) == strip_times(result.findings)


def test_miss_when_no_entry(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    lookup = c.lookup(keys["trivy"])
    assert lookup.status == "miss"
    assert lookup.result is None


def test_invalidation_reason_names_the_change(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(1)) is True
    (root / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {"y": {}}}')
    keys2 = build_cache_keys(root, RULES, discover(root), c)
    lookup = c.lookup(keys2["trivy"])
    assert lookup.status == "invalidated"
    assert "lockfile" in lookup.reason
    assert lookup.result is None


def test_disabled_cache_never_hits(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(1)) is True
    disabled = Cache(root, enabled=False)
    assert disabled.lookup(keys["trivy"]).status == "disabled"
    assert disabled.store(keys["trivy"], make_result(1)) is False


# --- Failure handling ---------------------------------------------------------
@pytest.mark.parametrize("status", [STATUS_FAILED, STATUS_TIMEOUT,
                                   STATUS_UNAVAILABLE, STATUS_INVALID_OUTPUT])
def test_non_ok_results_are_never_cached(tmp_path, status):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(2, status=status)) is False
    assert c.lookup(keys["trivy"]).status == "miss"


def test_corrupted_entry_is_discarded(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(1)) is True
    path = c.dir / f"trivy-{keys['trivy'].key[:24]}.json"
    path.write_text("{not valid json")
    lookup = c.lookup(keys["trivy"])
    assert lookup.status == "invalidated"
    assert "corrupt" in lookup.reason
    assert lookup.result is None


def test_wrong_format_version_is_discarded(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(1)) is True
    path = c.dir / f"trivy-{keys['trivy'].key[:24]}.json"
    entry = json.loads(path.read_text())
    entry["format_version"] = 999
    path.write_text(json.dumps(entry))
    assert c.lookup(keys["trivy"]).status == "invalidated"


def test_entry_with_unparseable_findings_is_discarded(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(1)) is True
    path = c.dir / f"trivy-{keys['trivy'].key[:24]}.json"
    entry = json.loads(path.read_text())
    entry["findings"] = [{"not": "a finding"}]
    path.write_text(json.dumps(entry))
    assert c.lookup(keys["trivy"]).status == "invalidated"


def test_entry_for_another_key_is_not_used(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(1)) is True
    (root / "lib" / "a.ts").write_text("export const x = 9;\n")
    keys2 = build_cache_keys(root, RULES, discover(root), c)
    assert c.lookup(keys2["trivy"]).status in ("miss", "invalidated")


def test_interrupted_write_leaves_no_partial_entry(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    # A leftover temp file from a killed scan must not be mistaken for an entry.
    c.dir.mkdir(parents=True, exist_ok=True)
    (c.dir / ".tmp-trivy-999-abc").write_text('{"format_version": 1, "findings": [')
    assert c.lookup(keys["trivy"]).status == "miss"
    # And a subsequent store still works.
    assert c.store(keys["trivy"], make_result(1)) is True
    assert c.lookup(keys["trivy"]).status == "hit"


def test_cache_failure_falls_back_to_normal_execution(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    calls = []

    def boom(_key):
        raise RuntimeError("cache exploded")

    monkeypatch.setattr(c, "lookup", boom)
    monkeypatch.setattr(c, "store", boom)
    monkeypatch.setattr(scanners, "run_trivy",
                        lambda *a, **k: calls.append("trivy") or make_result(3))
    results = run_all_scanners(root, RULES, wanted={"trivy"},
                               cache=c, cache_keys={"trivy": keys["trivy"]})
    assert calls == ["trivy"]
    assert len(results["trivy"].findings) == 3
    assert results["trivy"].status == STATUS_OK


# --- OSV TTL ------------------------------------------------------------------
def test_osv_entry_expires_after_ttl(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root, osv_ttl_hours=24)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["osv-scanner"], make_result(1)) is True
    path = c.dir / f"osv-scanner-{keys['osv-scanner'].key[:24]}.json"
    entry = json.loads(path.read_text())
    entry["_cache_created_epoch"] = time.time() - (25 * 3600)
    path.write_text(json.dumps(entry))
    lookup = c.lookup(keys["osv-scanner"])
    assert lookup.status == "invalidated"
    assert "expired" in lookup.reason


def test_osv_entry_within_ttl_hits(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root, osv_ttl_hours=24)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["osv-scanner"], make_result(1)) is True
    assert c.lookup(keys["osv-scanner"]).status == "hit"


def test_osv_ttl_is_configurable(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    monkeypatch.setenv("VULNORA_OSV_CACHE_TTL_HOURS", "1")
    c = Cache(root)
    assert c.osv_ttl_hours == 1.0
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["osv-scanner"], make_result(1)) is True
    path = c.dir / f"osv-scanner-{keys['osv-scanner'].key[:24]}.json"
    entry = json.loads(path.read_text())
    entry["_cache_created_epoch"] = time.time() - (2 * 3600)
    path.write_text(json.dumps(entry))
    assert c.lookup(keys["osv-scanner"]).status == "invalidated"


# --- Concurrency ---------------------------------------------------------------
def test_concurrent_writes_leave_valid_entries(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    errors: list[Exception] = []

    def work(i):
        try:
            key = keys["trivy"] if i % 2 == 0 else keys["gitleaks"]
            assert c.store(key, make_result(1)) is True
            assert c.lookup(key).status == "hit"
        except Exception as e:  # noqa: BLE001 - collected and re-raised below
            errors.append(e)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert c.lookup(keys["trivy"]).status == "hit"
    assert c.lookup(keys["gitleaks"]).status == "hit"


def test_two_cache_objects_same_project_share_entries(tmp_path):
    root = make_project(tmp_path)
    c1 = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c1)
    assert c1.store(keys["semgrep"], make_result(2)) is True
    c2 = Cache(root)
    assert c2.lookup(keys["semgrep"]).status == "hit"


def test_no_cross_project_cache_reuse(tmp_path):
    a = make_project(tmp_path, "a")
    b = make_project(tmp_path, "b")
    ca, cb = Cache(a), Cache(b)
    ka = build_cache_keys(a, RULES, discover(a), ca)
    assert ca.store(ka["trivy"], make_result(2)) is True
    kb = build_cache_keys(b, RULES, discover(b), cb)
    # Same content, different project: keys coincide (content-addressed),
    # but the entry lives under project A's cache dir only.
    assert cb.lookup(kb["trivy"]).status == "miss"
    assert ca.dir != cb.dir


# --- Privacy ---------------------------------------------------------------------
def test_cached_entry_contains_no_unredacted_secrets(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    secret = "AKIAIOSFODNN7EXAMPLE"
    jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
           "dGVzdHNpZ25hdHVyZXZhbHVlZm9ydGVzdGluZw")
    from vulnora_cli.normalize import Evidence
    f = make_finding()
    f.evidence = [Evidence(file="x.ts", line=1,
                           excerpt=f"key={secret} token={jwt}")]
    result = ScannerResult(findings=[f], status=STATUS_OK)
    assert c.store(keys["gitleaks"], result) is True
    raw = (c.dir / f"gitleaks-{keys['gitleaks'].key[:24]}.json").read_text()
    assert secret not in raw
    assert jwt not in raw
    assert "***REDACTED***" in raw


def test_scanner_result_cache_fields_default():
    r = ScannerResult(findings=[], status=STATUS_OK)
    assert r.cached is False
    assert r.cache_status == "miss"
    assert r.cache_key == ""
    assert r.to_dict()["cached"] is False
    assert r.to_dict()["cache_status"] == "miss"


# --- .vulnora scoping ------------------------------------------------------------
def test_gitleaks_ignores_vulnora_managed_files(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    (root / ".vulnora" / "cache").mkdir(parents=True)
    fake_report = [
        {"File": str(root / ".env.local"), "StartLine": 1, "RuleID": "jwt",
         "Secret": "***REDACTED***"},
        {"File": str(root / ".vulnora" / "cache" / "x.json"), "StartLine": 1,
         "RuleID": "generic-api-key", "Secret": "a" * 40},
    ]
    (root / ".env.local").write_text("SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln\n")

    def fake_run(cmd, timeout=180, deadline=None, tmpdir=None):
        out = Path([a for a in cmd if a.endswith(".json")][0])
        out.write_text(json.dumps(fake_report))
        return 0, "", ""

    monkeypatch.setattr(scanners, "_run", fake_run)
    monkeypatch.setattr(scanners, "resolve_tool", lambda name: "/usr/bin/gitleaks")
    # Phase 9 integrity gate: this test is about report filtering, not
    # verification — the stubbed path is not a real binary, so the gate
    # is stubbed to pass (gating itself is covered by
    # tests/test_integrity.py). Without this the gate fails closed
    # (L5: a missing path is not ok) and the runner never reaches _run.
    monkeypatch.setattr(scanners, "verify_scanner_tool",
                        lambda name, tool, **k: SimpleNamespace(
                            ok=True, status="ok", detail="stubbed for test"))
    result = scanners.run_gitleaks(root)
    assert result.status == STATUS_OK
    assert len(result.findings) == 1
    assert result.findings[0].asset == ".env.local"


def test_trivy_ignores_vulnora_managed_targets():
    data = {"Results": [
        {"Target": ".vulnora/cache/x.json", "Secrets": [
            {"RuleID": "generic", "Match": "key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
             "StartLine": 1}]},
        {"Target": "package-lock.json", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-1", "PkgName": "lodash",
             "InstalledVersion": "4.17.20", "Severity": "high",
             "Title": "t", "FixedVersion": "4.17.21", "CVSS": {}}]},
    ]}
    findings = _parse_trivy(Path("/tmp/x"), data)
    assert len(findings) == 1
    assert findings[0].rule_id == "CVE-2020-1"


# --- run_all_scanners integration ---------------------------------------------------
def test_second_run_uses_cache_and_does_not_call_runner(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    calls: list[str] = []

    def fake_trivy(*a, **k):
        calls.append("trivy")
        return make_result(2)

    monkeypatch.setattr(scanners, "run_trivy", fake_trivy)
    r1 = run_all_scanners(root, RULES, wanted={"trivy"}, cache=c, cache_keys=keys)
    r2 = run_all_scanners(root, RULES, wanted={"trivy"}, cache=c, cache_keys=keys)
    assert calls == ["trivy"]
    assert r1["trivy"].cached is False
    assert r2["trivy"].cached is True
    assert r2["trivy"].cache_status == "hit"
    assert strip_times(r1["trivy"].findings) == strip_times(r2["trivy"].findings)


def test_failed_runner_result_is_not_cached(tmp_path, monkeypatch):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    calls: list[str] = []

    def fake_trivy(*a, **k):
        calls.append("trivy")
        return ScannerResult(findings=[], status=STATUS_FAILED, detail="boom")

    monkeypatch.setattr(scanners, "run_trivy", fake_trivy)
    run_all_scanners(root, RULES, wanted={"trivy"}, cache=c, cache_keys=keys)
    run_all_scanners(root, RULES, wanted={"trivy"}, cache=c, cache_keys=keys)
    assert calls == ["trivy", "trivy"]
    assert c.lookup(keys["trivy"]).status == "miss"


# --- Cache info / clear / cleanup ----------------------------------------------------
def test_cache_info_and_clear(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.info()["entry_count"] == 0
    assert c.store(keys["trivy"], make_result(1)) is True
    assert c.store(keys["gitleaks"], make_result(2)) is True
    info = c.info()
    assert info["entry_count"] == 2
    assert info["by_scanner"] == {"trivy": 1, "gitleaks": 1}
    assert info["total_bytes"] > 0
    assert info["format_version"] == CACHE_FORMAT_VERSION
    assert info["last_activity"] is not None
    assert c.clear() == 2
    assert c.info()["entry_count"] == 0
    assert c.lookup(keys["trivy"]).status == "miss"


def test_cleanup_removes_corrupt_and_expired_entries(tmp_path):
    root = make_project(tmp_path)
    c = Cache(root, osv_ttl_hours=1)
    keys = build_cache_keys(root, RULES, discover(root), c)
    assert c.store(keys["trivy"], make_result(1)) is True
    assert c.store(keys["osv-scanner"], make_result(1)) is True
    # Corrupt the trivy entry; expire the osv entry.
    (c.dir / f"trivy-{keys['trivy'].key[:24]}.json").write_text("garbage{")
    path = c.dir / f"osv-scanner-{keys['osv-scanner'].key[:24]}.json"
    entry = json.loads(path.read_text())
    entry["_cache_created_epoch"] = time.time() - 7200
    path.write_text(json.dumps(entry))
    assert c.cleanup() == 2
    assert c.info()["entry_count"] == 0


# --- CLI flags -------------------------------------------------------------------
def _cli_scan(monkeypatch, root, argv):
    """Run the real cmd_scan with run_all_scanners patched to a canned
    result that honors the cache exactly like the real orchestration
    (lookup first, store on ok), and return (rc, calls). build_cache_keys
    still runs for real, so cache behaviour is exercised end to end."""
    import vulnora_cli.__main__ as cli_main
    from vulnora_cli.cache import CACHE_HIT

    calls: list[str] = []

    def fake_run_all(root_, rules, wanted=None, max_workers=None,
                     extra_tasks=None, tmpdir=None, total_timeout=None,
                     cache=None, cache_keys=None, identity_key=None,
                     progress_cb=None):
        out = {}
        for name in sorted((wanted or set()) | set(extra_tasks or {})):
            key = (cache_keys or {}).get(name) if cache is not None else None
            if key is not None and cache is not None:
                lookup = cache.lookup(key)
                if lookup.status == CACHE_HIT and lookup.result is not None:
                    out[name] = lookup.result
                    continue
            calls.append(name)
            res = make_result(1)
            res.cache_status = "miss"
            res.cache_key = key.key if key else ""
            if key is not None and cache is not None:
                cache.store(key, res)
            out[name] = res
        return out

    monkeypatch.setattr(cli_main, "run_all_scanners", fake_run_all)
    rc = cli_main.main(argv)
    return rc, calls


def test_cli_no_cache_disables_reads_and_writes(tmp_path, monkeypatch, capsys):
    # VULNORA_MIN_TMP_MB=10: the 500 MB pre-flight floor is incidental
    # here — /tmp free space during a full suite can dip below it and
    # fail the scan with exit 2 for reasons unrelated to cache
    # behaviour (which is what this test pins). The floor itself is
    # pinned by test_preflight_min_tmp_mb_resolution and
    # test_preflight_both_dirs_full_fails_closed.
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    root = make_project(tmp_path)
    rc, calls = _cli_scan(monkeypatch, root, ["scan", str(root)])
    assert rc == 0
    assert (root / ".vulnora" / "cache").is_dir()
    assert Cache(root).info()["entry_count"] > 0
    capsys.readouterr()  # drain: the first scan printed a Cache summary
    # Second scan with --no-cache: runner runs again, no entries are read.
    rc, calls2 = _cli_scan(monkeypatch, root, ["scan", str(root), "--no-cache"])
    assert rc == 0
    assert calls2, "--no-cache must execute the scanners, not reuse entries"
    assert "Cache: " not in capsys.readouterr().out  # no cache summary when disabled
    # Entries from the first scan are untouched, not refreshed.
    assert Cache(root).info()["entry_count"] > 0


def test_cli_clear_cache(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")  # see test_cli_no_cache_disables_reads_and_writes
    root = make_project(tmp_path)
    _cli_scan(monkeypatch, root, ["scan", str(root)])
    assert Cache(root).info()["entry_count"] > 0
    rc, _ = _cli_scan(monkeypatch, root, ["scan", str(root), "--clear-cache"])
    assert rc == 0
    assert Cache(root).info()["entry_count"] == 0
    assert "Cache cleared" in capsys.readouterr().out


def test_cli_cache_info(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")  # see test_cli_no_cache_disables_reads_and_writes
    root = make_project(tmp_path)
    _cli_scan(monkeypatch, root, ["scan", str(root)])
    rc, _ = _cli_scan(monkeypatch, root, ["scan", str(root), "--cache-info"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Cache directory" in out
    assert "Format version: 4" in out  # PR #10 round 4: format bump 3 -> 4 (normalized Semgrep rule ids)
    assert "Entries:" in out
    assert "OSV TTL" in out


def test_cli_second_scan_hits_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")  # see test_cli_no_cache_disables_reads_and_writes
    root = make_project(tmp_path)
    rc, calls = _cli_scan(monkeypatch, root, ["scan", str(root)])
    assert rc == 0
    assert calls, "first scan must execute the scanners"
    rc, calls = _cli_scan(monkeypatch, root, ["scan", str(root)])
    assert rc == 0
    assert calls == [], "second identical scan must not execute any scanner"
