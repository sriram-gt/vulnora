"""Phase 5 Stage 6 tests: history migration (PD-6/PD-14), sources fix
(PD-7), partial-scan safety (PD-13), identity consistency (PD-1a).

Covers audit §10: T-10–T-14, T-17, T-21–T-29, T-43, T-45 (CLI part;
the server half of T-12/T-45 is Stage 7). Synthetic histories are
hand-built Phase 4 records (no canonical fields); the fixture test at
the end runs the migration against the real repo-fixture state, where
backfill from the Stage 5 verification assessments already contains
canonical records created by Stage 5 scans and their members marked
resolved. Tests use fresh fixture copies, never the repo fixtures'
live history.
"""
from __future__ import annotations

import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import history as history_mod
from vulnora_cli.history import (
    acquire_history_lock, acknowledge_recovery, apply_scan, load_history,
    lookup_history, new_history, project_id_for, resolve_canonical_id,
    save_history,
)
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity,
)
from vulnora_cli.scanners import (
    STATUS_FAILED, STATUS_OK, ScannerResult,
)

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

ALL_SCANNERS = {"gitleaks", "semgrep", "trivy", "osv-scanner"}
ALL5 = ALL_SCANNERS | {"vulnora-check"}

# Readable 16-hex ids (all hex chars, so they pass the _FID16_RE gate).
M1 = "a001000000000001"  # gitleaks jwt, .env.local:3
M2 = "a002000000000002"  # vulnora-check 003 env, .env.local:3
M3 = "a003000000000003"  # semgrep service-role, lib/client.ts:5
M4 = "a004000000000004"  # trivy jwt-token, .env.local:3 (no record)
D1 = "b001000000000001"  # CVE member 1 (trivy+osv)
D2 = "b002000000000002"  # CVE member 2 (trivy+osv)
CANON = "c001000000000001"  # service-role canonical
CANON_CVE = "c002000000000002"  # dependency canonical
CANON_NEW = "c003000000000003"  # re-keyed service-role canonical


@contextmanager
def fixture_copy(tmp_path: Path):
    """Copy of the vulnerable fixture, removed on exit. Excludes
    path-bound identity state (.vulnora/history.json, state.json,
    history.lock) while keeping assessments/ for backfill — exactly
    the prior phases' helper."""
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


def ok_results(*names: str) -> dict[str, ScannerResult]:
    return {n: ScannerResult(status=STATUS_OK) for n in names}


# --- Stage 5 legacy state, constructed (no inherited residue) ------------
#
# The Stage 5 migration test used to rely on the git-ignored
# .vulnora/assessments/ residue the source fixture accumulates on a dev
# VM (149 snapshots, absent on a fresh checkout). The helpers below
# construct the same state in the copy's own assessments/ from the
# COMMITTED golden assessment (tests/fixtures/stored-vulnerable-
# assessment.json) — a real scan's output whose 51 findings are exactly
# the 51 a fresh scan produces on this fixture (verified by the test's
# cold --no-cache run). Nothing is read from the residue.

_GOLDEN_ASSESSMENT = REPO / "tests" / "fixtures" / "stored-vulnerable-assessment.json"

# Finding key set of the Nov 29 legacy snapshots (4247e9ecf390.json,
# ddef8612d703.json): pre-Stage-5 entries carry no canonical_id,
# merged_from, lifecycle or disposition fields.
_LEGACY_FINDING_KEYS = frozenset({
    "asset", "category", "confidence", "cve", "cvss_score",
    "cvss_source", "cwe", "description", "evidence", "first_seen",
    "fixed_version", "id", "impact", "installed_version", "last_seen",
    "nvd_score", "owasp", "package", "provenance", "remediation",
    "rule_id", "severity", "source_scanner", "status", "title",
})

# Pinned ids (see the test): the service/anon canonicals, their
# members, and the two line-drift predecessors the migration claims.
_SERVICE_CANON = "814ff0f2385d19cd"
_ANON_CANON = "4cb89a29aea32ec6"
_LEGACY_T1 = "2026-11-29T18:06:49.760749+00:00"  # 4247e9ecf390 scan time
_LEGACY_T2 = "2026-11-29T18:23:25.586031+00:00"  # ddef8612d703 scan time


def _legacy_assessment(copy: Path, aid: str, created_at: str,
                       findings: list[dict]) -> dict:
    """One legacy-format (pre-Stage-5) assessment: the 9 top-level keys
    the Nov 29 snapshots carried — no project_id, no canonical fields,
    no lifecycle_summary. Summary counts are recomputed from the
    findings so the snapshot is self-consistent."""
    by_severity: dict[str, int] = {}
    by_scanner: dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_scanner[f["source_scanner"]] = \
            by_scanner.get(f["source_scanner"], 0) + 1
    return {
        "id": aid, "project": str(copy), "project_name": copy.name,
        "target": str(copy), "created_at": created_at,
        "discovery": {"root": str(copy)},
        "scanner_status": {s: "ok" for s in
                           ("gitleaks", "semgrep", "trivy", "osv-scanner",
                            "vulnora-check")},
        "findings": findings,
        "summary": {"total": len(findings), "by_severity": by_severity,
                    "by_scanner": by_scanner},
    }


def _reshape_legacy_finding(entry: dict, created_at: str) -> dict:
    """A golden-file finding re-shaped to the legacy format: Phase 5+
    canonical/lifecycle fields stripped, first/last_seen reset to the
    legacy assessment's scan time. Backfill ignores first/last_seen
    (it uses the assessment's created_at), but a Nov 29 snapshot must
    not claim Dec 1 stamps."""
    out = {k: v for k, v in entry.items() if k in _LEGACY_FINDING_KEYS}
    out["first_seen"] = created_at
    out["last_seen"] = created_at
    return out


def _seed_stage5_legacy_state(copy: Path) -> None:
    """Construct the Stage 5 legacy state in the copy's own
    .vulnora/assessments/. Any assessments the copy inherited from the
    source fixture are cleared first, so the constructed state is the
    whole state — the test is hermetic and fresh-checkout-faithful.

    - 4247e9ecf390 (T1, legacy): a single finding — the line-drift
      predecessor of the 003-env member (f8fa9be3ac3b5754, same
      VULNORA-NEXTJS-003/.env.local as 6eb312f93cfd2e19, built from
      that member's golden entry with only the id changed). The
      D2-predecessor claim is what backfills the service canonical's
      first_seen to T1. The other 50 Nov 29 records are omitted: they
      are unobserved by every scan and affect no asserted value.
    - ddef8612d703 (T2, legacy): the 49 non-canonical golden findings
      re-shaped to the legacy format, plus the four member entries
      first observed here (8dd2447e12d41b24, 6eb312f93cfd2e19,
      b479de10d5e4965c, cb26ebbe185aae17 — the two gitleaks jwt entries
      keep confidence "corroborated", as in the residue), plus the
      003-client predecessor efdd380f18febe19 (built from the golden
      05059aa80e1ae932 member entry with the id changed and the
      residue's title; its first_seen is never asserted).
    - 815c6d0ee1f0 (the golden file verbatim): the Stage 5 snapshot
      whose canonical findings + merged_from create the canonical
      records and the id_aliases the scan merges into.
    """
    golden = json.loads(_GOLDEN_ASSESSMENT.read_text())
    adir = copy / ".vulnora" / "assessments"
    shutil.rmtree(adir, ignore_errors=True)
    adir.mkdir(parents=True)
    merged = {m["id"]: m for f in golden["findings"]
              for m in f.get("merged_from") or []}
    pred_env = dict(merged["6eb312f93cfd2e19"])
    pred_env["id"] = "f8fa9be3ac3b5754"
    legacy_a = _legacy_assessment(
        copy, "4247e9ecf390", _LEGACY_T1,
        [_reshape_legacy_finding(pred_env, _LEGACY_T1)])
    findings_b = [_reshape_legacy_finding(f, _LEGACY_T2)
                  for f in golden["findings"]
                  if f["id"] not in (_SERVICE_CANON, _ANON_CANON)]
    for mid, confidence in (("8dd2447e12d41b24", "corroborated"),
                            ("6eb312f93cfd2e19", None),
                            ("b479de10d5e4965c", None),
                            ("cb26ebbe185aae17", "corroborated")):
        entry = dict(merged[mid])
        if confidence is not None:
            entry["confidence"] = confidence
        findings_b.append(_reshape_legacy_finding(entry, _LEGACY_T2))
    pred_client = dict(merged["05059aa80e1ae932"])
    pred_client["id"] = "efdd380f18febe19"
    pred_client["title"] = "Service-role key referenced in client-side code"
    findings_b.append(_reshape_legacy_finding(pred_client, _LEGACY_T2))
    legacy_b = _legacy_assessment(copy, "ddef8612d703", _LEGACY_T2,
                                  findings_b)
    (adir / "4247e9ecf390.json").write_text(json.dumps(legacy_a))
    (adir / "ddef8612d703.json").write_text(json.dumps(legacy_b))
    (adir / "815c6d0ee1f0.json").write_text(
        _GOLDEN_ASSESSMENT.read_text())


def run_scan(root: Path, findings, results=None, wanted=None,
             semgrep_targets=None, aid="aabbccddeeff"):
    pid = project_id_for(root)
    return apply_scan(root, pid, aid, findings,
                      results if results is not None else ok_results(*ALL5),
                      wanted if wanted is not None else set(ALL5),
                      semgrep_targets)


def read_history(root: Path) -> dict:
    with acquire_history_lock(root):
        history, status = load_history(root)
    assert status == "ok", status
    return history


def _record(fid: str, *, first_seen: str, last_seen: str | None = None,
            disposition: str = "open", updated_at: str | None = None,
            sources: list[str] | None = None, rule_id: str = "RULE-1",
            asset: str = "app/page.ts", lifecycle: str = "existing",
            unrecoverable: bool = False, scanner: str = "semgrep",
            severity: str = "high", title: str | None = None) -> dict:
    return {
        "first_seen": first_seen, "last_seen": last_seen or first_seen,
        "lifecycle": lifecycle, "disposition": disposition,
        "disposition_unrecoverable": unrecoverable,
        "disposition_updated_at": updated_at,
        "last_assessment_id": "aabbccddeeff", "resolved_at": None,
        "reappeared_count": 0, "coverage_gap": False,
        "possible_previous_id": None, "scanner": scanner,
        "sources": sorted(sources or [scanner]),
        "rule_id": rule_id, "asset": asset, "severity": severity,
        "title": title or f"{rule_id} in {asset}",
    }


def _write_history(root: Path, records: dict, aliases: dict | None = None):
    pid = project_id_for(root)
    history = new_history(pid)
    history["findings"] = records
    if aliases is not None:
        history["id_aliases"] = dict(aliases)
    with acquire_history_lock(root):
        save_history(root, history)


def _ev(file: str, line: int | None, rule: str) -> Evidence:
    return Evidence(file=file, line=line,
                    excerpt=f"excerpt {rule} {file}:{line}",
                    scanner_rule_id=rule)


def _finding(fid: str, *, rule: str, asset: str, scanner: str,
             sources: list[str] | None = None,
             evidence: list[Evidence] | None = None,
             severity: str = "critical", category: str = "secret",
             credential_token: str | None = "aabbccddeeff0011",
             canonical_id: str | None = None,
             canonical_key: str | None = None,
             merged_from: list[dict] | None = None) -> Finding:
    return Finding(
        id=fid, title=f"{rule} in {asset}", description="test finding",
        category=category, severity=Severity(severity),
        confidence=Confidence.single_source, source_scanner=scanner,
        rule_id=rule, asset=asset,
        evidence=evidence or [], provenance=Provenance.deterministic,
        first_seen="2026-11-30T00:00:00+00:00",
        last_seen="2026-11-30T00:00:00+00:00",
        sources=list(sources) if sources else [scanner],
        credential_token=credential_token,
        canonical_id=canonical_id, canonical_key=canonical_key,
        merged_from=list(merged_from) if merged_from else [])


def _member_entry(fid: str, rule: str, asset: str, scanner: str) -> dict:
    return {"id": fid, "rule_id": rule, "source_scanner": scanner,
            "asset": asset, "title": f"{rule} in {asset}",
            "description": "member", "severity": "critical"}


def _service_members() -> list[dict]:
    return [
        _member_entry(M1, "jwt", ".env.local", "gitleaks"),
        _member_entry(M2, "VULNORA-NEXTJS-003", ".env.local", "vulnora-check"),
        _member_entry(M3, "rules.vulnora-supabase-service-role-in-code",
                      "lib/client.ts", "semgrep"),
    ]


def _service_canonical(members: list[dict] | None = None,
                       evidence: list[Evidence] | None = None,
                       cid: str = CANON) -> Finding:
    members = members if members is not None else _service_members()
    if evidence is None:
        evidence = [_ev(".env.local", 3, "jwt"),
                    _ev(".env.local", 3, "VULNORA-NEXTJS-003"),
                    _ev("lib/client.ts", 5,
                        "rules.vulnora-supabase-service-role-in-code")]
    return _finding(cid, rule="jwt", asset=".env.local", scanner="gitleaks",
                    sources=["gitleaks", "semgrep", "vulnora-check"],
                    evidence=evidence, canonical_id=cid,
                    canonical_key="service-role:aabbccddeeff0011:browser-exposed",
                    merged_from=members)


def _cve_canonical(members: list[dict] | None = None,
                   evidence: list[Evidence] | None = None,
                   cid: str = CANON_CVE) -> Finding:
    members = members if members is not None else [
        _member_entry(D1, "CVE-2026-0001", "package-lock.json", "trivy"),
        _member_entry(D2, "CVE-2026-0001", "package-lock.json", "osv-scanner"),
    ]
    if evidence is None:
        evidence = [_ev("package-lock.json", None, "CVE-2026-0001")]
    return _finding(cid, rule="CVE-2026-0001", asset="package-lock.json",
                    scanner="trivy", sources=["osv-scanner", "trivy"],
                    evidence=evidence, category="dependency",
                    credential_token=None, canonical_id=cid,
                    canonical_key="cve:{CVE-2026-0001}:package-lock.json",
                    merged_from=members)


def _phase4_service_history() -> dict:
    """Phase 4 history for the service-role members: M1 earliest, M2
    carries a human disposition, M3 plain. M4 (Trivy jwt-token) has no
    record — the migration must skip it without fabricating one."""
    return {
        M1: _record(M1, first_seen="2026-11-01T00:00:00+00:00",
                    sources=["gitleaks", "trivy"], rule_id="jwt",
                    asset=".env.local", scanner="gitleaks",
                    severity="critical"),
        M2: _record(M2, first_seen="2026-11-02T00:00:00+00:00",
                    disposition="acknowledged",
                    updated_at="2026-11-05T00:00:00+00:00",
                    sources=["vulnora-check"],
                    rule_id="VULNORA-NEXTJS-003", asset=".env.local",
                    scanner="vulnora-check", severity="critical"),
        M3: _record(M3, first_seen="2026-11-03T00:00:00+00:00",
                    sources=["semgrep"],
                    rule_id="rules.vulnora-supabase-service-role-in-code",
                    asset="lib/client.ts", scanner="semgrep",
                    severity="critical"),
    }


def _migrated_service_root(tmp_path: Path, name: str = "proj") -> Path:
    """A tmp project whose history has already been migrated (T-10
    state): canonical record exists, members superseded, aliases set."""
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    _write_history(root, _phase4_service_history())
    run_scan(root, [_service_canonical()])
    return root


def _set_disposition_unknown(root: Path, fid: str) -> None:
    with acquire_history_lock(root):
        history, status = load_history(root)
        assert status == "ok"
        history["findings"][fid]["disposition"] = "unknown"
        history["findings"][fid]["disposition_unrecoverable"] = True
        save_history(root, history)


# --- T-10: first Phase 5 scan on a Phase 4 history --------------------------
def test_t10_first_phase5_scan_migrates_history(tmp_path):
    """T-10: first Phase 5 scan on a Phase 4 history -> canonical
    record with first_seen = min of members, disposition transferred,
    id_aliases written, members superseded_by; second scan is a no-op
    for those fields. The member with no record (M4) joins id_aliases
    but gets no fabricated record."""
    root = tmp_path / "proj"
    root.mkdir()
    _write_history(root, _phase4_service_history())
    members = _service_members() + [
        _member_entry(M4, "jwt-token", ".env.local", "trivy")]
    out = run_scan(root, [_service_canonical(members=members)])
    assert out["lifecycle_summary"]["existing"] == 1
    assert out["lifecycle_summary"]["new"] == 0
    history = read_history(root)
    canon = history["findings"][CANON]
    assert canon["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert canon["disposition"] == "acknowledged"
    assert canon["disposition_conflict"] == []
    assert sorted(canon["sources"]) == [
        "gitleaks", "semgrep", "trivy", "vulnora-check"]
    assert history["id_aliases"] == {M1: CANON, M2: CANON, M3: CANON,
                                     M4: CANON}
    for mid in (M1, M2, M3):
        assert history["findings"][mid]["superseded_by"] == CANON
    assert M4 not in history["findings"]
    assert len(history["findings"]) == 4  # canonical + 3 members, no dupes
    assert out["findings"][0].first_seen == "2026-11-01T00:00:00+00:00"
    assert out["findings"][0].disposition == "acknowledged"

    snapshot = {
        "aliases": dict(history["id_aliases"]),
        "first_seen": canon["first_seen"],
        "disposition": canon["disposition"],
        "superseded": {mid: history["findings"][mid]["superseded_by"]
                       for mid in (M1, M2, M3)},
        "n": len(history["findings"]),
    }
    out2 = run_scan(root, [_service_canonical(members=members)],
                    aid="112233445566")
    assert out2["lifecycle_summary"]["existing"] == 1
    history2 = read_history(root)
    assert dict(history2["id_aliases"]) == snapshot["aliases"]
    assert history2["findings"][CANON]["first_seen"] == snapshot["first_seen"]
    assert history2["findings"][CANON]["disposition"] == snapshot["disposition"]
    assert {mid: history2["findings"][mid]["superseded_by"]
            for mid in (M1, M2, M3)} == snapshot["superseded"]
    assert len(history2["findings"]) == snapshot["n"]


# --- Predecessor ambiguity (Stage 7 addition, §4.7 predecessor rule) --------
def test_predecessor_ambiguity_neither_orphan_absorbed(tmp_path):
    """Predecessor rule (§4.7, coordinator decision 2026-11-30): two
    distinct unobserved records sharing (rule_id, asset) with a
    canonical member (≥2 candidates) → NEITHER is absorbed: no alias
    entry, no superseded_by, and the canonical first_seen is the min
    of the true members only (not the orphans' earlier first_seen)."""
    root = tmp_path / "proj"
    root.mkdir()
    records = _phase4_service_history()
    # Two orphans for the same (rule_id, asset) as member M2
    # (VULNORA-NEXTJS-003, .env.local), both EARLIER than any member.
    records["d001000000000001"] = _record(
        "d001000000000001", first_seen="2026-10-01T00:00:00+00:00",
        rule_id="VULNORA-NEXTJS-003", asset=".env.local",
        scanner="vulnora-check", severity="critical")
    records["d002000000000002"] = _record(
        "d002000000000002", first_seen="2026-10-02T00:00:00+00:00",
        rule_id="VULNORA-NEXTJS-003", asset=".env.local",
        scanner="vulnora-check", severity="critical")
    _write_history(root, records)
    run_scan(root, [_service_canonical()])
    history = read_history(root)
    assert history["id_aliases"] == {M1: CANON, M2: CANON, M3: CANON}
    for orphan in ("d001000000000001", "d002000000000002"):
        assert "superseded_by" not in history["findings"][orphan]
        assert orphan not in history["findings"][CANON].get("member_ids", [])
    assert history["findings"][CANON]["first_seen"] == "2026-11-01T00:00:00+00:00"


# --- Stage 9 review (F-R2): predecessor must never absorb a member of
# another canonical -------------------------------------------------------
A1 = "a005000000000005"  # anon-key jwt, .env.local:2 (Gitleaks member)
A2 = "a006000000000006"  # anon-key jwt-token, .env.local:2 (Trivy member)
CANON_ANON = "c002000000000002"  # anon-key canonical


def test_stage9_predecessor_never_absorbs_member_of_another_canonical(tmp_path):
    """Stage 9 review (F-R2): the predecessor rule's "not already a
    member elsewhere" guard was enforced only via superseded_by -- but
    backfill creates canonical records + alias entries WITHOUT marking
    member records superseded, so a member of another canonical could
    be claimed as a predecessor. Reproduction: backfill-style history
    (both canonicals present, members NOT superseded, aliases set)
    where the anon canonical is NOT observed this scan (its key was
    removed) while the service-role canonical is observed. Before the
    fix, the anon members A1/A2 (rule jwt/jwt-token, asset .env.local)
    were absorbed into the service-role canonical -- which then even
    tripped the re-key detector (their alias target != service-role
    id), re-pointed the anon canonical at the service-role id, and
    transferred A1's `acknowledged` disposition onto the service-role
    finding. After the fix: aliases and memberships stay with the anon
    canonical, the service-role disposition stays `open`, its
    first_seen is the min of its own members only, and the anon
    canonical resolves cleanly on its own coverage."""
    root = tmp_path / "proj"
    root.mkdir()
    records = {
        M1: _record(M1, first_seen="2026-11-01T00:00:00+00:00",
                    sources=["gitleaks", "trivy"], rule_id="jwt",
                    asset=".env.local", scanner="gitleaks",
                    severity="critical"),
        M2: _record(M2, first_seen="2026-11-02T00:00:00+00:00",
                    sources=["vulnora-check"],
                    rule_id="VULNORA-NEXTJS-003", asset=".env.local",
                    scanner="vulnora-check", severity="critical"),
        M3: _record(M3, first_seen="2026-11-03T00:00:00+00:00",
                    sources=["semgrep"],
                    rule_id="rules.vulnora-supabase-service-role-in-code",
                    asset="lib/client.ts", scanner="semgrep",
                    severity="critical"),
        # Anon members: A1 is EARLIER than any service-role member and
        # carries a human disposition -- both must stay with the anon
        # canonical, never transfer to the service-role finding.
        A1: _record(A1, first_seen="2026-10-01T00:00:00+00:00",
                    disposition="acknowledged",
                    updated_at="2026-10-05T00:00:00+00:00",
                    sources=["gitleaks", "trivy"], rule_id="jwt",
                    asset=".env.local", scanner="gitleaks",
                    severity="critical"),
        A2: _record(A2, first_seen="2026-10-01T00:00:00+00:00",
                    sources=["trivy"], rule_id="jwt-token",
                    asset=".env.local", scanner="trivy",
                    severity="critical"),
    }
    svc_rec = _record(CANON, first_seen="2026-11-01T00:00:00+00:00",
                      sources=["gitleaks", "semgrep", "trivy",
                               "vulnora-check"],
                      rule_id="jwt", asset=".env.local",
                      scanner="gitleaks", severity="critical")
    svc_rec["member_ids"] = [M1, M2, M3]
    svc_rec["members"] = {
        M1: {"sources": ["gitleaks", "trivy"], "asset": ".env.local",
             "rule_id": "jwt"},
        M2: {"sources": ["vulnora-check"], "asset": ".env.local",
             "rule_id": "VULNORA-NEXTJS-003"},
        M3: {"sources": ["semgrep"], "asset": "lib/client.ts",
             "rule_id": "rules.vulnora-supabase-service-role-in-code"},
    }
    anon_rec = _record(CANON_ANON, first_seen="2026-10-01T00:00:00+00:00",
                       sources=["gitleaks", "trivy"], rule_id="jwt",
                       asset=".env.local", scanner="gitleaks",
                       severity="critical")
    anon_rec["member_ids"] = [A1, A2]
    anon_rec["members"] = {
        A1: {"sources": ["gitleaks", "trivy"], "asset": ".env.local",
             "rule_id": "jwt"},
        A2: {"sources": ["trivy"], "asset": ".env.local",
             "rule_id": "jwt-token"},
    }
    records[CANON] = svc_rec
    records[CANON_ANON] = anon_rec
    aliases = {M1: CANON, M2: CANON, M3: CANON,
               A1: CANON_ANON, A2: CANON_ANON}
    _write_history(root, records, aliases)
    # Only the service-role canonical is observed this scan.
    run_scan(root, [_service_canonical()])
    history = read_history(root)
    # Anon membership is untouched: no re-point, no superseded_by.
    assert history["id_aliases"][A1] == CANON_ANON
    assert history["id_aliases"][A2] == CANON_ANON
    assert history["id_aliases"].get(CANON_ANON) is None
    for orphan in (A1, A2):
        assert "superseded_by" not in history["findings"][orphan]
    assert "superseded_by" not in history["findings"][CANON_ANON]
    assert history["findings"][CANON_ANON]["member_ids"] == [A1, A2]
    # The service-role canonical took nothing from the anon key.
    svc = history["findings"][CANON]
    assert svc["member_ids"] == [M1, M2, M3]
    assert svc["disposition"] == "open"
    assert svc["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert svc.get("disposition_conflict") in (None, [])
    # The anon canonical resolves on its own coverage (both members'
    # producers ran ok and the key is gone) -- not by being absorbed.
    assert history["findings"][CANON_ANON]["lifecycle"] == "resolved"


# --- T-11: disposition conflict ---------------------------------------------
def test_t11_disposition_conflict_most_recent_wins(tmp_path):
    """T-11: two members with different human dispositions -> the most
    recently updated wins on the canonical record; the loser is
    recorded in disposition_conflict."""
    root = tmp_path / "proj"
    root.mkdir()
    records = _phase4_service_history()
    records[M1]["disposition"] = "acknowledged"
    records[M1]["disposition_updated_at"] = "2026-11-05T00:00:00+00:00"
    records[M3]["disposition"] = "resolved"
    records[M3]["disposition_updated_at"] = "2026-11-06T00:00:00+00:00"
    _write_history(root, records)
    run_scan(root, [_service_canonical()])
    canon = read_history(root)["findings"][CANON]
    assert canon["disposition"] == "resolved"
    assert canon["disposition_updated_at"] == "2026-11-06T00:00:00+00:00"
    # Both other human dispositions lose to "resolved": M1
    # (acknowledged) and M2 (acknowledged, from the base history).
    assert canon["disposition_conflict"] == [
        {"finding_id": M1, "disposition": "acknowledged",
         "disposition_updated_at": "2026-11-05T00:00:00+00:00"},
        {"finding_id": M2, "disposition": "acknowledged",
         "disposition_updated_at": "2026-11-05T00:00:00+00:00"}]


# --- T-12 (CLI part): alias resolution + acknowledge-recovery ----------------
def test_t12_alias_resolution_and_acknowledge_recovery(tmp_path):
    """T-12 (CLI part): after migration, old-id lookups resolve to the
    canonical record (no 404-style miss), and acknowledge-recovery
    accepts canonical ids — and old member ids, which resolve through
    id_aliases. The server PATCH half is Stage 7."""
    root = _migrated_service_root(tmp_path)
    cid, record = lookup_history(root, M1)
    assert cid == CANON
    assert record is not None
    assert record["disposition"] == "acknowledged"
    assert record["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert read_history(root)["findings"][M1]["superseded_by"] == CANON
    assert lookup_history(root, "ffffffffffffffff") == \
        ("ffffffffffffffff", None)

    _set_disposition_unknown(root, CANON)
    updated = acknowledge_recovery(root, CANON, "acknowledged")
    assert updated["disposition"] == "acknowledged"
    assert updated["disposition_unrecoverable"] is False

    _set_disposition_unknown(root, CANON)
    updated = acknowledge_recovery(root, M1, "false-positive")
    assert updated["disposition"] == "false-positive"
    assert read_history(root)["findings"][CANON]["disposition"] == \
        "false-positive"


# --- T-13: no unsafe resolution (canonical, OSV failed, not observed) --------
def test_t13_osv_failed_canonical_not_resolved(tmp_path):
    """T-13: scan with OSV failed and the canonical CVE finding not
    observed -> it is NOT resolved, coverage_gap is set on the record
    and in the summary, and no CVE appears in the resolved array (the
    F1 direction, canonical variant)."""
    root = tmp_path / "proj"
    root.mkdir()
    records = {
        D1: _record(D1, first_seen="2026-11-01T00:00:00+00:00",
                    sources=["osv-scanner", "trivy"],
                    rule_id="CVE-2026-0001", asset="package-lock.json",
                    scanner="trivy"),
        D2: _record(D2, first_seen="2026-11-01T00:00:00+00:00",
                    sources=["osv-scanner", "trivy"],
                    rule_id="CVE-2026-0001", asset="package-lock.json",
                    scanner="osv-scanner"),
    }
    _write_history(root, records)
    run_scan(root, [_cve_canonical()])
    failed = ok_results(*ALL5)
    failed["osv-scanner"] = ScannerResult(
        status=STATUS_FAILED, detail="simulated OSV failure")
    out = run_scan(root, [], results=failed, aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["coverage_gap"] >= 1
    assert out["resolved"] == []
    history = read_history(root)
    canon = history["findings"][CANON_CVE]
    assert canon["lifecycle"] != "resolved"
    assert canon["coverage_gap"] is True
    assert set(canon["member_coverage"].values()) == {"gap"}


# --- T-14: partial member coverage -------------------------------------------
def test_t14_partial_member_coverage_never_resolves(tmp_path):
    """T-14: incremental scan where only some canonical members are
    observed and a missing member's producer failed -> the canonical
    finding is kept, coverage_gap=True, member_coverage marks the
    missing member "gap", and it is never resolved."""
    root = _migrated_service_root(tmp_path)
    partial = _service_canonical(
        members=_service_members()[:2],
        evidence=[_ev(".env.local", 3, "jwt"),
                  _ev(".env.local", 3, "VULNORA-NEXTJS-003")])
    failed = ok_results(*ALL5)
    failed["semgrep"] = ScannerResult(
        status=STATUS_FAILED, detail="simulated semgrep failure")
    out = run_scan(root, [partial], results=failed, aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["coverage_gap"] == 1
    assert len(out["findings"]) == 1
    assert out["findings"][0].id == CANON
    assert out["findings"][0].lifecycle == "existing"
    assert out["findings"][0].member_coverage[M3] == "gap"
    history = read_history(root)
    assert history["findings"][CANON]["coverage_gap"] is True
    assert history["findings"][CANON]["lifecycle"] == "existing"


# --- T-17: sources never narrow ----------------------------------------------
def test_t17_sources_never_narrow(tmp_path):
    """T-17 (PD-7): scan 1 all-ok, scan 2 with a producer failed and
    the finding re-observed with only the surviving source -> the
    history record keeps the full sources union."""
    root = tmp_path / "proj"
    root.mkdir()
    _write_history(root, {
        "e001000000000001": _record(
            "e001000000000001", first_seen="2026-11-01T00:00:00+00:00",
            sources=["gitleaks", "trivy"], rule_id="jwt",
            asset=".env.local", scanner="gitleaks", severity="critical")})
    finding = _finding("e001000000000001", rule="jwt", asset=".env.local",
                       scanner="gitleaks", sources=["gitleaks", "trivy"],
                       evidence=[_ev(".env.local", 3, "jwt")],
                       credential_token=None)
    run_scan(root, [finding])
    assert read_history(root)["findings"]["e001000000000001"]["sources"] == \
        ["gitleaks", "trivy"]
    failed = ok_results(*ALL5)
    failed["trivy"] = ScannerResult(
        status=STATUS_FAILED, detail="simulated trivy failure")
    finding2 = _finding("e001000000000001", rule="jwt", asset=".env.local",
                        scanner="gitleaks", sources=["gitleaks"],
                        evidence=[_ev(".env.local", 3, "jwt")],
                        credential_token=None)
    run_scan(root, [finding2], results=failed, aid="112233445566")
    assert read_history(root)["findings"]["e001000000000001"]["sources"] == \
        ["gitleaks", "trivy"]


# --- T-21: equal-timestamp tie-break -----------------------------------------
def test_t21_migration_tie_break_smallest_id_wins(tmp_path):
    """T-21 (PD-14): two members with different human dispositions and
    exactly equal disposition_updated_at -> the lexicographically
    smallest member finding_id wins; the loser is recorded in
    disposition_conflict. The both-None case behaves the same way."""
    for name, updated_at in (("dated", "2026-11-05T00:00:00+00:00"),
                             ("undated", None)):
        root = tmp_path / name
        root.mkdir()
        records = _phase4_service_history()
        records[M1]["disposition"] = "acknowledged"
        records[M1]["disposition_updated_at"] = updated_at
        records[M2]["disposition"] = "resolved"
        records[M2]["disposition_updated_at"] = updated_at
        _write_history(root, records)
        run_scan(root, [_service_canonical()])
        canon = read_history(root)["findings"][CANON]
        # M1 < M2 lexicographically, so M1's "acknowledged" wins.
        assert canon["disposition"] == "acknowledged", name
        assert canon["disposition_updated_at"] == updated_at, name
        assert canon["disposition_conflict"] == [
            {"finding_id": M2, "disposition": "resolved",
             "disposition_updated_at": updated_at}], name


# --- T-22: repeated migration is a no-op --------------------------------------
def test_t22_repeated_migration_is_noop(tmp_path):
    """T-22: running the PD-6 migration twice more leaves the alias
    map, dispositions, first_seen and superseded_by markings identical
    and creates no duplicate records."""
    root = _migrated_service_root(tmp_path)

    def _snapshot():
        h = read_history(root)
        return {
            "aliases": dict(h["id_aliases"]),
            "first_seen": h["findings"][CANON]["first_seen"],
            "disposition": h["findings"][CANON]["disposition"],
            "conflict": list(h["findings"][CANON].get(
                "disposition_conflict") or []),
            "superseded": {mid: h["findings"][mid]["superseded_by"]
                           for mid in (M1, M2, M3)},
            "n": len(h["findings"]),
        }

    before = _snapshot()
    run_scan(root, [_service_canonical()], aid="112233445566")
    run_scan(root, [_service_canonical()], aid="223344556677")
    assert _snapshot() == before


# --- T-23: interrupted migration recovers -------------------------------------
def test_t23_interrupted_migration_recovers(tmp_path, monkeypatch):
    """T-23: a crash (fault-injected save_history raising) mid-migration
    leaves history.json as the old version, never half-written; a
    re-run completes cleanly with no partial aliases and no lost
    dispositions."""
    root = tmp_path / "proj"
    root.mkdir()
    _write_history(root, _phase4_service_history())
    before = (root / ".vulnora" / "history.json").read_bytes()

    def _boom(*args, **kwargs):
        raise RuntimeError("injected crash mid-migration")

    monkeypatch.setattr(history_mod, "save_history", _boom)
    with pytest.raises(RuntimeError, match="injected crash"):
        run_scan(root, [_service_canonical()])
    assert (root / ".vulnora" / "history.json").read_bytes() == before
    history, status = load_history(root)
    assert status == "ok"
    assert history.get("id_aliases") in (None, {})
    assert history["findings"][M2]["disposition"] == "acknowledged"

    monkeypatch.setattr(history_mod, "save_history", save_history)
    run_scan(root, [_service_canonical()], aid="112233445566")
    history = read_history(root)
    assert history["id_aliases"] == {M1: CANON, M2: CANON, M3: CANON}
    assert history["findings"][CANON]["first_seen"] == \
        "2026-11-01T00:00:00+00:00"
    assert history["findings"][CANON]["disposition"] == "acknowledged"
    assert history["findings"][M2]["superseded_by"] == CANON


# --- T-25: superseded reappearance --------------------------------------------
def test_t25_superseded_member_reappears_as_member(tmp_path):
    """T-25: a superseded member observed again re-enters as a member
    of the canonical finding (resolved through id_aliases); the old
    member id is never resurrected as a canonical finding — both via
    the canonical merge path and via a standalone observation."""
    root = _migrated_service_root(tmp_path)
    # Canonical path: only M1 reappears; the other members' producers
    # failed, so they are "gap", not resolved.
    failed = ok_results(*ALL5)
    failed["semgrep"] = ScannerResult(
        status=STATUS_FAILED, detail="simulated semgrep failure")
    failed["vulnora-check"] = ScannerResult(
        status=STATUS_FAILED, detail="simulated check failure")
    out = run_scan(root, [_service_canonical(
        members=_service_members()[:1],
        evidence=[_ev(".env.local", 3, "jwt")])],
        results=failed, aid="112233445566")
    assert [f.id for f in out["findings"]] == [CANON]
    assert out["findings"][0].member_coverage[M1] == "observed"
    assert out["findings"][0].member_coverage[M3] == "gap"
    assert read_history(root)["findings"][M1]["superseded_by"] == CANON
    # Standalone path: a bare finding carrying only the old member id.
    bare = _finding(M1, rule="jwt", asset=".env.local", scanner="gitleaks",
                    sources=["gitleaks"], evidence=[_ev(".env.local", 3, "jwt")],
                    credential_token=None)
    out2 = run_scan(root, [bare], results=failed, aid="223344556677")
    assert [f.id for f in out2["findings"]] == [CANON]
    assert out2["findings"][0].member_coverage[M1] == "observed"
    assert M1 not in [f.id for f in out2["resolved"]]


# --- T-26: re-key re-migration --------------------------------------------------
def test_t26_rekey_remigration(tmp_path):
    """T-26 (PD-6 step 7): a re-keyed scan (new canonical id, same
    members) prints a warning, re-points the alias map to the new
    canonical id, marks the old canonical superseded_by, and carries
    first_seen and disposition over — no data lost."""
    root = _migrated_service_root(tmp_path)
    rekeyed = _service_canonical(cid=CANON_NEW)
    rekeyed.canonical_key = "service-role:ffffffffffffffff:browser-exposed"
    out = run_scan(root, [rekeyed], aid="112233445566")
    assert any("identity key changed" in w for w in out["warnings"])
    assert out["lifecycle_summary"]["new"] == 1
    history = read_history(root)
    # Member aliases re-point to the new canonical id, and the old
    # canonical id itself aliases forward to the new one, so old ids
    # keep resolving after the re-key.
    assert history["id_aliases"] == {M1: CANON_NEW, M2: CANON_NEW,
                                     M3: CANON_NEW, CANON: CANON_NEW}
    assert history["findings"][CANON]["superseded_by"] == CANON_NEW
    new = history["findings"][CANON_NEW]
    assert new["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert new["disposition"] == "acknowledged"
    assert new["lifecycle"] == "new"
    for mid in (M1, M2, M3):
        assert history["findings"][mid]["superseded_by"] == CANON_NEW
        assert history["findings"][mid] is not None
    assert out["findings"][0].id == CANON_NEW
    assert out["findings"][0].first_seen == "2026-11-01T00:00:00+00:00"


# --- T-27: partial scan keeps evidence ------------------------------------------
def test_t27_partial_scan_keeps_evidence(tmp_path):
    """T-27 (PD-13): an incremental scan where a member file is
    untouched (its producer failed, so it is "gap") keeps the full
    evidence union: carried-forward excerpts have
    observed_this_scan=False, observed excerpts True — in the finding
    and in the stored canonical record."""
    root = _migrated_service_root(tmp_path)
    partial = _service_canonical(
        members=_service_members()[:2],
        evidence=[_ev(".env.local", 3, "jwt"),
                  _ev(".env.local", 3, "VULNORA-NEXTJS-003")])
    failed = ok_results(*ALL5)
    failed["semgrep"] = ScannerResult(
        status=STATUS_FAILED, detail="simulated semgrep failure")
    out = run_scan(root, [partial], results=failed, aid="112233445566")
    finding = out["findings"][0]
    by_key = {(e.file, e.line, e.scanner_rule_id): e.observed_this_scan
              for e in finding.evidence}
    assert by_key[(".env.local", 3, "jwt")] is True
    assert by_key[(".env.local", 3, "VULNORA-NEXTJS-003")] is True
    assert by_key[("lib/client.ts", 5,
                   "rules.vulnora-supabase-service-role-in-code")] is False
    assert finding.member_coverage[M3] == "gap"
    record = read_history(root)["findings"][CANON]
    stored_keys = {(e["file"], e["line"], e["scanner_rule_id"])
                   for e in record["evidence"]}
    assert ("lib/client.ts", 5,
            "rules.vulnora-supabase-service-role-in-code") in stored_keys
    assert all("observed_this_scan" not in e for e in record["evidence"])


# --- T-28: deleted member resolves only itself -----------------------------------
def test_t28_deleted_member_resolves_only_itself(tmp_path):
    """T-28 (PD-13): a member absent WITH coverage resolves only
    itself — the canonical finding survives with the reduced member
    set, member_coverage records the member as "resolved" and the
    others as "observed", coverage_gap stays False, and the resolved
    member's evidence drops from the union."""
    root = _migrated_service_root(tmp_path)
    partial = _service_canonical(
        members=_service_members()[:2],
        evidence=[_ev(".env.local", 3, "jwt"),
                  _ev(".env.local", 3, "VULNORA-NEXTJS-003")])
    out = run_scan(root, [partial], aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert out["lifecycle_summary"]["coverage_gap"] == 0
    assert [f.id for f in out["findings"]] == [CANON]
    finding = out["findings"][0]
    assert finding.member_coverage == {M1: "observed", M2: "observed",
                                       M3: "resolved"}
    assert finding.lifecycle == "existing"
    assert not any(e.scanner_rule_id ==
                   "rules.vulnora-supabase-service-role-in-code"
                   for e in finding.evidence)
    record = read_history(root)["findings"][CANON]
    assert record["coverage_gap"] is False
    assert record["member_coverage"][M3] == "resolved"
    assert not any(e["scanner_rule_id"] ==
                   "rules.vulnora-supabase-service-role-in-code"
                   for e in record["evidence"])
    assert read_history(root)["findings"][M3]["lifecycle"] == "resolved"


# --- T-29: OSV failure in an incremental scan --------------------------------------
def test_t29_osv_failure_incremental_scan(tmp_path):
    """T-29 (PD-13): an incremental scan observing only the Trivy
    member of a canonical CVE finding while OSV failed -> the
    canonical finding is NOT resolved, coverage_gap=True, the
    OSV-produced member is "gap" in member_coverage, and its evidence
    is carried forward flagged observed_this_scan=False."""
    root = tmp_path / "proj"
    root.mkdir()
    records = {
        D1: _record(D1, first_seen="2026-11-01T00:00:00+00:00",
                    sources=["osv-scanner", "trivy"],
                    rule_id="CVE-2026-0001", asset="package-lock.json",
                    scanner="trivy"),
        D2: _record(D2, first_seen="2026-11-01T00:00:00+00:00",
                    sources=["osv-scanner", "trivy"],
                    rule_id="CVE-2026-0001", asset="package-lock.json",
                    scanner="osv-scanner"),
    }
    _write_history(root, records)
    run_scan(root, [_cve_canonical()])
    failed = ok_results(*ALL5)
    failed["osv-scanner"] = ScannerResult(
        status=STATUS_FAILED, detail="simulated OSV failure")
    partial = _cve_canonical(
        members=[_member_entry(D1, "CVE-2026-0001", "package-lock.json",
                               "trivy")],
        evidence=[_ev("package-lock.json", None, "CVE-2026-0001")])
    out = run_scan(root, [partial], results=failed, aid="112233445566")
    assert out["lifecycle_summary"]["resolved"] == 0
    assert [f.id for f in out["findings"]] == [CANON_CVE]
    finding = out["findings"][0]
    assert finding.member_coverage[D2] == "gap"
    assert finding.member_coverage[D1] == "observed"
    assert read_history(root)["findings"][CANON_CVE]["coverage_gap"] is True
    assert out["lifecycle_summary"]["coverage_gap"] == 1


# --- T-43: CLI history lookup by old member id --------------------------------------
def test_t43_lookup_by_old_member_id(tmp_path):
    """T-43 (PD-1a): after migration, a history lookup by an old
    member id resolves through id_aliases to the canonical record —
    disposition and first_seen come from the canonical record, not a
    miss — and the member record stays marked superseded_by."""
    root = _migrated_service_root(tmp_path)
    cid, record = lookup_history(root, M2)
    assert cid == CANON
    assert record is not None
    assert record["disposition"] == "acknowledged"
    assert record["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert resolve_canonical_id(read_history(root), M2) == CANON
    assert read_history(root)["findings"][M2]["superseded_by"] == CANON
    cid2, record2 = lookup_history(root, CANON)
    assert (cid2, record2["disposition"]) == (CANON, "acknowledged")


# --- T-45 (CLI part): old id after re-key ----------------------------------------------
def test_t45_old_id_after_rekey_resolves_to_new_canonical(tmp_path):
    """T-45 (CLI part, PD-1a/§4.7 step 7): after a re-key re-migration,
    a lookup — and acknowledge-recovery — against the original old
    member id still resolves, now to the NEW canonical id, with
    disposition and first_seen carried over from the superseded
    canonical record. The server PATCH half is Stage 7."""
    root = _migrated_service_root(tmp_path)
    run_scan(root, [_service_canonical(cid=CANON_NEW)],
             aid="112233445566")
    cid, record = lookup_history(root, M1)
    assert cid == CANON_NEW
    assert record["first_seen"] == "2026-11-01T00:00:00+00:00"
    assert record["disposition"] == "acknowledged"
    _set_disposition_unknown(root, CANON_NEW)
    updated = acknowledge_recovery(root, M1, "resolved")
    assert updated["disposition"] == "resolved"
    assert read_history(root)["findings"][CANON_NEW]["disposition"] == \
        "resolved"
    assert read_history(root)["findings"][CANON]["superseded_by"] == \
        CANON_NEW


# --- Fixture: migration against the real Stage 5 state ---------------------------
def test_stage5_state_fixture_migration(tmp_path, monkeypatch):
    """The constructed Stage 5 legacy state (task §(d)): the fixture
    copy's own .vulnora/assessments/ holds two legacy Nov 29 snapshots
    plus the Stage 5 golden snapshot (see _seed_stage5_legacy_state) —
    no dependence on the git-ignored residue a dev VM accumulates.
    Backfill from them already contains canonical records created by
    the Stage 5 scan (first_seen = Stage 5 scan time) and the old
    member records as standalone entries. The first Stage 6 scan must
    merge INTO the existing canonical records — first_seen backfilled
    to the min member first_seen — absorb the already-resolved members,
    and never show an old member id as a resolved finding afterwards."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    from vulnora_cli.__main__ import main

    service_canon = "814ff0f2385d19cd"
    anon_canon = "4cb89a29aea32ec6"
    old_service_members = {"8dd2447e12d41b24", "6eb312f93cfd2e19",
                           "b479de10d5e4965c", "efdd380f18febe19"}
    old_anon_member = "cb26ebbe185aae17"
    with fixture_copy(tmp_path) as copy:
        _seed_stage5_legacy_state(copy)
        rc = main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        assessments = sorted((copy / ".vulnora" / "assessments").glob("*.json"),
                             key=lambda p: p.stat().st_mtime)
        data = json.loads(assessments[-1].read_text())
        assert data["summary"]["total"] == 51
        assert data["lifecycle_summary"] == {"new": 0, "existing": 51,
                                             "resolved": 0, "reappeared": 0,
                                             "coverage_gap": 0}
        history = read_history(copy)
        service = history["findings"][service_canon]
        anon = history["findings"][anon_canon]
        # first_seen backfilled to the earliest member observation —
        # the pre-Stage-5 003-env record (line-drift predecessor).
        assert service["first_seen"] == "2026-11-29T18:06:49.760749+00:00"
        assert anon["first_seen"] == "2026-11-29T18:23:25.586031+00:00"
        for mid in old_service_members:
            assert history["id_aliases"][mid] == service_canon
            assert history["findings"][mid]["superseded_by"] == service_canon
        assert history["id_aliases"][old_anon_member] == anon_canon
        assert history["findings"][old_anon_member]["superseded_by"] == \
            anon_canon
        canon_finding = next(
            f for f in data["findings"] if f["id"] == service_canon)
        assert {e["scanner_rule_id"] for e in canon_finding["evidence"]} == {
            "VULNORA-NEXTJS-003", "jwt", "jwt-token",
            "rules.vulnora-supabase-service-role-in-code"}
        assert canon_finding["lifecycle"] == "existing"

        rc = main(["scan", str(copy)])
        _assert_real_scan_exit(rc, copy)
        assessments = sorted((copy / ".vulnora" / "assessments").glob("*.json"),
                             key=lambda p: p.stat().st_mtime)
        data2 = json.loads(assessments[-1].read_text())
        assert data2["lifecycle_summary"]["new"] == 0
        assert data2["lifecycle_summary"]["existing"] == 51
        resolved_ids = {f["id"] for f in data2.get("resolved", [])}
        assert not (resolved_ids & old_service_members)
        assert old_anon_member not in resolved_ids
        assert service_canon not in resolved_ids
        history2 = read_history(copy)
        assert history2["findings"][service_canon]["first_seen"] == \
            "2026-11-29T18:06:49.760749+00:00"
        assert history2["id_aliases"] == history["id_aliases"]

    # --no-cache on a second fresh copy: same totals and canonical ids.
    with fixture_copy(tmp_path) as copy:
        rc = main(["scan", str(copy), "--no-cache"])
        # Phase 9: cold scan — sandboxed OSV is unavailable on this
        # VM (no offline DBs; the DB host returns 403), so the scan
        # is partial (exit 3) with OSV the only incomplete scanner.
        assert rc == 3, f"scan failed with exit {rc}"
        assessments = sorted((copy / ".vulnora" / "assessments").glob("*.json"),
                             key=lambda p: p.stat().st_mtime)
        data = json.loads(assessments[-1].read_text())
        assert data["incomplete_scanners"] == ["osv-scanner"]
        assert data["summary"]["total"] == 51
        assert {f["id"] for f in data["findings"]
                if f.get("canonical_id")} == {service_canon, anon_canon}
