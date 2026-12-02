"""Phase 5 Stage 2 tests: secret identity (PD-11, §4.10) — T-30–T-42.

No merging behaviour is asserted here (merging is Stage 5); these tests
pin token computation, the unambiguous-only env precedence rule, key
lifecycle, and the no-raw-material guarantees.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

from vulnora_cli.cache import build_cache_keys, Cache
from vulnora_cli.checks_nextjs_supabase import run_checks
from vulnora_cli.discovery import discover
from vulnora_cli.normalize import (
    Confidence, Evidence, Finding, Provenance, Severity, canonical_merge,
    dedupe,
)
from vulnora_cli.identity import (
    credential_token, identity_key_id, load_or_create_identity_key,
    normalize_secret_value, resolve_env_credential,
)
from vulnora_cli.scanners import _parse_trivy, run_gitleaks, run_semgrep

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

SERVICE_JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIs"
               "InJvbGUiOiJzZXJ2aWNlX3JvbGUifQ.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
ANON_JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIs"
            "InJvbGUiOiJhbm9uIn0.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")


def _make_project(tmp_path: Path, files: dict[str, str], name: str = "proj") -> Path:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(json.dumps(
        {"name": name, "dependencies": {"next": "14.0.0",
                                        "@supabase/supabase-js": "2.0.0"}}))
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return root


def _key(root: Path) -> bytes:
    key, _warnings = load_or_create_identity_key(root)
    return key


def _copy_fixture(tmp_path: Path, name: str = "vuln") -> Path:
    dest = tmp_path / name
    shutil.copytree(VULN, dest, ignore=shutil.ignore_patterns(".vulnora"))
    return dest


def _run_cli_scan(project: Path):
    env = {**os.environ, "PYTHONPATH": str(REPO / "cli"),
           "VULNORA_MIN_TMP_MB": "10"}
    r = subprocess.run([sys.executable, "-m", "vulnora_cli", "scan", str(project)],
                       capture_output=True, text=True, timeout=900,
                       cwd=REPO, env=env)
    return r


def _newest_assessment(project: Path) -> dict:
    adir = project / ".vulnora" / "assessments"
    newest = sorted(adir.glob("*.json"), key=lambda p: p.stat().st_mtime)[-1]
    return json.loads(newest.read_text())


# --- Token basics ------------------------------------------------------------

def test_normalize_secret_value():
    assert normalize_secret_value('  "abc"  ') == "abc"
    assert normalize_secret_value(" 'abc'\n") == "abc"
    assert normalize_secret_value("abc") == "abc"
    assert normalize_secret_value("   ") is None
    assert normalize_secret_value('""') is None
    assert normalize_secret_value(None) is None
    # One layer only: nested quotes keep the inner layer.
    assert normalize_secret_value('"\'abc\'"') == "'abc'"
    # Case preserved.
    assert normalize_secret_value("AbC") == "AbC"


def test_credential_token_is_16_hex_and_stable():
    raw = b"\x01" * 32
    t1 = credential_token(SERVICE_JWT, raw)
    t2 = credential_token(SERVICE_JWT, raw)
    assert t1 == t2 and len(t1) == 16 and all(c in "0123456789abcdef" for c in t1)
    assert credential_token("", raw) is None
    assert credential_token("   ", raw) is None
    assert credential_token(SERVICE_JWT, None) is None


def test_identity_key_id_is_16_hex():
    key = b"\x02" * 32
    kid = identity_key_id(key)
    assert len(kid) == 16 and all(c in "0123456789abcdef" for c in kid)
    assert kid != credential_token(SERVICE_JWT, key)
    assert identity_key_id(b"\x03" * 32) != kid


def test_load_or_create_is_stable_and_0600(tmp_path):
    root = _make_project(tmp_path, {})
    key1, w1 = load_or_create_identity_key(root)
    assert len(w1) == 1 and "created" in w1[0]
    key2, w2 = load_or_create_identity_key(root)
    assert key1 == key2 and w2 == []
    assert len(key1) == 32
    mode = stat.S_IMODE((root / ".vulnora" / "identity.key").stat().st_mode)
    assert mode == 0o600
    assert (root / ".vulnora" / "identity.key").read_text().strip() == key1.hex()


# --- T-30 / T-31 / T-32 --------------------------------------------------------

def test_t30_same_credential_two_files_same_token(tmp_path):
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
        ".env": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
    })
    key = _key(root)
    assert resolve_env_credential("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", root, key) \
        == credential_token(SERVICE_JWT, key)
    findings = [f for f in run_checks(root, discover(root), identity_key=key)
                if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(findings) == 2
    assert findings[0].credential_token == findings[1].credential_token
    assert findings[0].credential_token == credential_token(SERVICE_JWT, key)


def test_t31_distinct_credentials_same_key_name_different_tokens(tmp_path):
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
        ".env": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={ANON_JWT}\n",
    })
    key = _key(root)
    findings = [f for f in run_checks(root, discover(root), identity_key=key)
                if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(findings) == 2
    assert findings[0].credential_token != findings[1].credential_token
    assert {f.credential_token for f in findings} == {
        credential_token(SERVICE_JWT, key), credential_token(ANON_JWT, key)}


def test_t32_cross_scanner_same_token_synthetic(tmp_path):
    """Parser level, synthetic inputs: Trivy secret + Vulnora checks +
    env resolution all agree on one token for the same credential."""
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
        "lib/supabase-client.ts": (
            'import { createClient } from "@supabase/supabase-js";\n'
            "export const supabase = createClient(\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!\n);\n"),
    })
    key = _key(root)
    expected = credential_token(SERVICE_JWT, key)
    # Trivy secrets parser (synthetic report data; Match is masked).
    # Native RuleID "jwt-token" (Stage 5): the stored rule_id is the
    # native id, and the L2 pass reunites it with Gitleaks via the
    # canonical rule + token.
    data = {"Results": [{"Target": ".env.local", "Secrets": [
        {"RuleID": "jwt-token", "Match": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=***",
         "StartLine": 1}]}]}
    trivy = _parse_trivy(root, data, key)
    assert len(trivy) == 1 and trivy[0].credential_token == expected
    assert trivy[0].rule_id == "jwt-token"
    assert trivy[0].canonical_rule == "secret-jwt"
    # Vulnora checks: 003 env-file + 003 client-code.
    checks = [f for f in run_checks(root, discover(root), identity_key=key)
              if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(checks) == 2
    assert all(f.credential_token == expected for f in checks)
    # Env resolution (the path Semgrep uses) agrees too.
    assert resolve_env_credential(
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", root, key) == expected


def test_t32_fixture_four_service_role_findings_share_one_token(tmp_path):
    """Fixture level: Gitleaks jwt + Semgrep service-role + both 003
    findings share one token; the anon-key jwt has a different token."""
    root = _copy_fixture(tmp_path)
    key = _key(root)
    expected = credential_token(SERVICE_JWT, key)
    tokens = {}
    for f in run_gitleaks(root, identity_key=key).findings:
        if f.rule_id == "jwt":
            tokens[("gitleaks", f.asset, f.evidence[0].line)] = f.credential_token
    for f in run_semgrep(root, RULES, identity_key=key).findings:
        if "service-role" in f.rule_id:
            tokens[("semgrep", f.asset)] = f.credential_token
    for f in run_checks(root, discover(root), identity_key=key):
        if f.rule_id == "VULNORA-NEXTJS-003":
            tokens[("vulnora-check", f.asset)] = f.credential_token
    assert tokens[("gitleaks", ".env.local", 3)] == expected
    assert tokens[("semgrep", "lib/supabase-client.ts")] == expected
    assert tokens[("vulnora-check", ".env.local")] == expected
    assert tokens[("vulnora-check", "lib/supabase-client.ts")] == expected
    assert tokens[("gitleaks", ".env.local", 2)] == credential_token(ANON_JWT, key)
    assert tokens[("gitleaks", ".env.local", 2)] != expected


# --- T-30–T-33 merge behaviour (Stage 5) -------------------------------------
# Token-level behaviour was pinned in Stage 2 above; these tests assert
# the MERGE: what canonical_merge does with the tokens.

def _gitleaks_jwt(root, line, token, key_name, severity):
    return Finding.new(
        title=f"Secret detected: jwt ({key_name})",
        description="d", category="secret", severity=severity,
        confidence=Confidence.single_source, source_scanner="gitleaks",
        rule_id="jwt", asset=".env.local",
        evidence=[Evidence(file=".env.local", line=line,
                           excerpt=f"{key_name}=***REDACTED*** (rule jwt)",
                           scanner_rule_id="jwt")],
        provenance=Provenance.deterministic,
        credential_token=token, key_name=key_name)


def test_t30_merge_same_credential_two_files(tmp_path):
    """T-30 (merge level): the same SERVICE-ROLE credential under the
    same key name in two env files correlates to ONE canonical finding
    (the service-role key has no file component — one credential, one
    browser exposure). A NON-service-role secret with the same token in
    two files stays TWO findings: the secret key is file-scoped (§4.2)
    — the same credential committed in two files is two exposures.
    Both halves share one token; only the merge differs by class."""
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
        ".env": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
    })
    key = _key(root)
    checks = [f for f in run_checks(root, discover(root), identity_key=key)
              if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(checks) == 2
    assert checks[0].credential_token == checks[1].credential_token
    out, groups = canonical_merge(dedupe(checks))
    assert len(out) == 1
    assert groups == []
    assert out[0].canonical_key == \
        f"service-role:{checks[0].credential_token}:browser-exposed"
    assert len(out[0].merged_from) == 2
    # Non-service-role counter-case: same token, two files -> two
    # findings (file-scoped secret key), each canonicalized on its own
    # key so warm == no-cache ids hold for singletons too.
    token = credential_token(ANON_JWT, key)
    pair = [
        Finding.new(title="t", description="d", category="secret",
                    severity=Severity.high, confidence=Confidence.single_source,
                    source_scanner="gitleaks", rule_id="jwt", asset=".env.local",
                    evidence=[Evidence(file=".env.local", line=1, excerpt="e",
                                       scanner_rule_id="jwt")],
                    provenance=Provenance.deterministic,
                    credential_token=token, key_name="MY_API_KEY"),
        Finding.new(title="t", description="d", category="secret",
                    severity=Severity.high, confidence=Confidence.single_source,
                    source_scanner="gitleaks", rule_id="jwt", asset=".env",
                    evidence=[Evidence(file=".env", line=1, excerpt="e",
                                       scanner_rule_id="jwt")],
                    provenance=Provenance.deterministic,
                    credential_token=token, key_name="MY_API_KEY"),
    ]
    out2, _ = canonical_merge(pair)
    assert len(out2) == 2
    assert {f.credential_token for f in out2} == {token}
    assert out2[0].canonical_id != out2[1].canonical_id


def test_t31_merge_distinct_credentials_same_key_name(tmp_path):
    """T-31 (merge level): two different credential values under the
    same key name produce different tokens and do NOT merge — two
    canonical findings."""
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
        ".env": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={ANON_JWT}\n",
    })
    key = _key(root)
    # Each env-file finding resolves from its OWN line (per-file
    # context, not the ambiguous name lookup the client-code path
    # uses), so the two carry different tokens — and must not merge.
    # (The ambiguity rule bites only when a name must be resolved
    # without a file context; see T-39–T-41.)
    checks = [f for f in run_checks(root, discover(root), identity_key=key)
              if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(checks) == 2
    assert {f.credential_token for f in checks} == {
        credential_token(SERVICE_JWT, key), credential_token(ANON_JWT, key)}
    out, _ = canonical_merge(dedupe(checks))
    assert len(out) == 2
    assert out[0].canonical_id != out[1].canonical_id
    # Same for the resolved Gitleaks pair: two distinct tokens under
    # one key name stay two canonical findings.
    resolved = [
        _gitleaks_jwt(root, 1, credential_token(SERVICE_JWT, key),
                      "MY_API_KEY", Severity.high),
        _gitleaks_jwt(root, 2, credential_token(ANON_JWT, key),
                      "MY_API_KEY", Severity.high),
    ]
    out2, _ = canonical_merge(resolved)
    assert len(out2) == 2
    assert out2[0].canonical_id != out2[1].canonical_id
    assert {f.credential_token for f in out2} == {
        credential_token(SERVICE_JWT, key), credential_token(ANON_JWT, key)}


def test_t32_merge_cross_scanner_one_canonical(tmp_path):
    """T-32 (merge level): the same credential observed by Gitleaks +
    Trivy + Semgrep + Vulnora check merges to ONE canonical finding
    with all sources."""
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
        "lib/supabase-client.ts": (
            'import { createClient } from "@supabase/supabase-js";\n'
            "export const supabase = createClient(\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!\n);\n"),
    })
    key = _key(root)
    expected = credential_token(SERVICE_JWT, key)
    trivy = _parse_trivy(root, {"Results": [{"Target": ".env.local",
        "Secrets": [{"RuleID": "jwt-token",
                     "Match": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=***",
                     "StartLine": 1}]}]}, key)
    assert len(trivy) == 1
    semgrep = Finding.new(
        title="Service-role key in client code", description="d",
        category="secret", severity=Severity.critical,
        confidence=Confidence.single_source, source_scanner="semgrep",
        rule_id="rules.vulnora-supabase-service-role-in-code",
        asset="lib/supabase-client.ts",
        evidence=[Evidence(file="lib/supabase-client.ts", line=5,
                           excerpt="process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
                           scanner_rule_id="rules.vulnora-supabase-service-role-in-code")],
        provenance=Provenance.deterministic,
        credential_token=expected,
        key_name="NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY")
    gitleaks = _gitleaks_jwt(root, 1, expected,
                             "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
                             Severity.critical)
    checks = [f for f in run_checks(root, discover(root), identity_key=key)
              if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(checks) == 2
    findings = dedupe(trivy + [semgrep, gitleaks] + checks)
    assert len(findings) == 5  # no L1 merge across rule ids
    out, groups = canonical_merge(findings)
    assert len(out) == 1
    assert groups == []
    merged = out[0]
    assert merged.sources == [
        "gitleaks", "semgrep", "trivy", "vulnora-check"]
    assert merged.canonical_key == \
        f"service-role:{expected}:browser-exposed"
    assert len(merged.merged_from) == 5
    assert merged.confidence == Confidence.corroborated


def test_t33_merge_unresolved_never_merges(tmp_path):
    """T-33 (merge level): findings whose credential cannot be resolved
    (token None) do not merge with a resolved finding on key-name
    alone, nor with each other — they stay separate with
    canonical_id None. Two unresolved findings sharing (key_name,
    file) are GROUPED as related, never merged."""
    root = _make_project(tmp_path, {
        "lib/supabase-client.ts": (
            'import { createClient } from "@supabase/supabase-js";\n'
            "export const supabase = createClient(\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!\n);\n"),
    })
    key = _key(root)
    unresolved_checks = [
        f for f in run_checks(root, discover(root), identity_key=key)
        if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(unresolved_checks) == 1
    assert unresolved_checks[0].credential_token is None
    unresolved_semgrep = Finding.new(
        title="Service-role key in client code", description="d",
        category="secret", severity=Severity.critical,
        confidence=Confidence.single_source, source_scanner="semgrep",
        rule_id="rules.vulnora-supabase-service-role-in-code",
        asset="lib/supabase-client.ts",
        evidence=[Evidence(file="lib/supabase-client.ts", line=5,
                           excerpt="process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
                           scanner_rule_id="rules.vulnora-supabase-service-role-in-code")],
        provenance=Provenance.deterministic,
        credential_token=None,
        key_name="NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY")
    resolved = _gitleaks_jwt(root, 1, credential_token(SERVICE_JWT, key),
                             "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
                             Severity.critical)
    out, groups = canonical_merge(
        [unresolved_checks[0], unresolved_semgrep, resolved])
    assert len(out) == 3  # nothing merged
    unresolved_out = [f for f in out if f.credential_token is None]
    assert len(unresolved_out) == 2
    assert all(f.canonical_id is None for f in unresolved_out)
    # The resolved finding canonicalized on its own key; it did not
    # absorb either unresolved finding.
    canonicals = [f for f in out if f.canonical_id is not None]
    assert len(canonicals) == 1
    assert canonicals[0].credential_token == credential_token(SERVICE_JWT, key)
    assert len(canonicals[0].merged_from) == 1
    # The two unresolved findings are grouped as related (same
    # key_name + file), not merged.
    assert len(groups) == 1
    group = groups[0]
    assert group.kind == "secret-unresolved"
    assert group.key == ("secret-unresolved:"
                         "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY:"
                         "lib/supabase-client.ts")
    assert len(group.member_ids) == 2
    grouped = [f for f in out if f.group_id == group.id]
    assert len(grouped) == 2
    assert {f.id for f in grouped} == set(group.member_ids)


# --- T-33 / T-34 / T-35 / T-36 / T-37 ----------------------------------------

def test_t33_unresolved_never_merges(tmp_path):
    """Client code references a service-role var defined in no .env*
    file: token None, canonical_id None."""
    root = _make_project(tmp_path, {
        "lib/supabase-client.ts": (
            'import { createClient } from "@supabase/supabase-js";\n'
            "export const supabase = createClient(\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!\n);\n"),
    })
    key = _key(root)
    checks = [f for f in run_checks(root, discover(root), identity_key=key)
              if f.rule_id == "VULNORA-NEXTJS-003"]
    assert len(checks) == 1
    assert checks[0].credential_token is None
    assert checks[0].canonical_id is None
    assert checks[0].key_name == "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"


def test_t34_key_file_0600_gitignored_never_in_payload(tmp_path):
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
    })
    key = _key(root)
    key_path = root / ".vulnora" / "identity.key"
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    r = subprocess.run(["git", "check-ignore", ".vulnora/identity.key"],
                       cwd=REPO, capture_output=True, text=True)
    assert r.returncode == 0, "identity.key must be git-ignored"
    from vulnora_cli.store import save_assessment
    findings = run_checks(root, discover(root), identity_key=key)
    data = save_assessment(root, discover(root), findings,
                           {"vulnora-check": "ok"}, target=str(root))
    blob = json.dumps(data)
    assert key.hex() not in blob
    assert "identity.key" not in blob
    assert SERVICE_JWT not in blob


def test_t35_no_raw_material_anywhere(tmp_path, monkeypatch):
    """Grep the assessment JSON, the HTML report, and the server DB for
    the raw secret, the full (untruncated) HMAC, and the identity-key
    bytes — zero matches; only the 16-hex token may appear."""
    import db as db_mod
    from vulnora_cli.report import render_html
    project = _copy_fixture(tmp_path)
    r = _run_cli_scan(project)
    # Phase 9: the copy excludes .vulnora, so this is a cold scan and
    # sandboxed OSV is unavailable on this VM (no offline DBs; the DB
    # host returns 403) — exit 3, partial, OSV the only incomplete
    # scanner. The 51-finding content is asserted below.
    assert r.returncode == 3, r.stdout[-2000:] + r.stderr[-2000:]
    data = _newest_assessment(project)
    assert data["incomplete_scanners"] == ["osv-scanner"]
    assert len(data["findings"]) == 51  # Stage 5: 54 -> 51 (service-role collapse)
    key = bytes.fromhex((project / ".vulnora" / "identity.key").read_text().strip())
    full_hmac = hmac.new(key, SERVICE_JWT.encode(), hashlib.sha256).hexdigest()
    token = credential_token(SERVICE_JWT, key)
    assert len(token) == 16
    assessment_blob = json.dumps(data)
    html = render_html(data)
    assert SERVICE_JWT not in assessment_blob
    assert SERVICE_JWT not in html
    assert full_hmac not in assessment_blob
    assert full_hmac not in html
    assert key.hex() not in assessment_blob
    assert key.hex() not in html
    assert token in assessment_blob  # the 16-hex token is the only secret-derived value
    monkeypatch.setattr(db_mod, "DB_PATH", tmp_path / "test.db")
    db_mod.save_assessment(dict(data))
    db_bytes = (tmp_path / "test.db").read_bytes()
    assert SERVICE_JWT.encode() not in db_bytes
    assert full_hmac.encode() not in db_bytes
    assert key.hex().encode() not in db_bytes
    assert token.encode() in db_bytes


def test_t36_key_loss_rescan_succeeds_with_warning(tmp_path):
    project = _copy_fixture(tmp_path)
    r1 = _run_cli_scan(project)
    # Phase 9: cold scan (see test_t35) — exit 3, OSV-only partial.
    assert r1.returncode == 3, r1.stdout[-2000:]
    (project / ".vulnora" / "identity.key").unlink()
    r2 = _run_cli_scan(project)
    # The new identity key invalidates the cache, so the rescan is cold
    # again — exit 3, OSV-only partial.
    assert r2.returncode == 3, r2.stdout[-2000:] + r2.stderr[-2000:]
    assert "identity key created" in r2.stdout
    assert "51 findings" in r2.stdout  # Stage 5: 54 -> 51 (service-role collapse)
    assert (project / ".vulnora" / "identity.key").is_file()


def test_t37_tampered_key_regenerated_atomically(tmp_path):
    root = _make_project(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
    })
    key1 = _key(root)
    key_path = root / ".vulnora" / "identity.key"
    key_path.write_text("not-hex-at-all\n")
    key2, warnings = load_or_create_identity_key(root)
    assert key2 != key1 and len(key2) == 32
    assert any("corrupt" in w for w in warnings)
    assert key_path.read_text().strip() == key2.hex()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    # Scan still succeeds and the finding still gets a token (new key).
    findings = run_checks(root, discover(root), identity_key=key2)
    assert any(f.credential_token == credential_token(SERVICE_JWT, key2)
               for f in findings if f.rule_id == "VULNORA-NEXTJS-003")


# --- T-38 / T-39 / T-40 / T-41 / T-42 ----------------------------------------

def test_t38_normalization_quotes_whitespace_correlate_case_does_not(tmp_path):
    root = _make_project(tmp_path, {})
    key = _key(root)
    base = credential_token("my-secret-value", key)
    assert credential_token('  "my-secret-value"  ', key) == base
    assert credential_token("'my-secret-value'\n", key) == base
    assert credential_token("my-secret-value", key) == base
    assert credential_token("My-Secret-Value", key) != base
    assert credential_token("MY-SECRET-VALUE", key) != base


def test_t39_distinct_values_across_files_unresolved(tmp_path):
    root = _make_project(tmp_path, {
        ".env.local": "MY_KEY=value-one\n",
        ".env": "MY_KEY=value-two\n",
    })
    key = _key(root)
    assert resolve_env_credential("MY_KEY", root, key) is None


def test_t40_distinct_values_in_one_file_unresolved(tmp_path):
    root = _make_project(tmp_path, {
        ".env": "MY_KEY=value-one\nMY_KEY=value-two\n",
    })
    key = _key(root)
    assert resolve_env_credential("MY_KEY", root, key) is None


def test_t41_majority_never_wins(tmp_path):
    root = _make_project(tmp_path, {
        ".env.local": "MY_KEY=value-one\n",
        ".env": "MY_KEY=value-one\n",
        ".env.production": "MY_KEY=value-two\n",
    })
    key = _key(root)
    assert resolve_env_credential("MY_KEY", root, key) is None


def test_t42_quote_whitespace_only_differences_resolve(tmp_path):
    root = _make_project(tmp_path, {
        ".env.local": 'MY_KEY="value-one"\n',
        ".env": "MY_KEY=  value-one  \n",
    })
    key = _key(root)
    assert resolve_env_credential("MY_KEY", root, key) == credential_token("value-one", key)
    # A single definition resolves too.
    root2 = _make_project(tmp_path, {".env": "MY_KEY=value-one\n"}, name="proj2")
    key2 = _key(root2)
    assert resolve_env_credential("MY_KEY", root2, key2) == credential_token("value-one", key2)


# --- Cache fingerprint ---------------------------------------------------------

def test_cache_key_changes_on_rekey(tmp_path):
    root = _make_project(tmp_path, {})
    c = Cache(root)
    disc = discover(root)
    k1 = build_cache_keys(root, RULES, disc, c, identity_key_id="a" * 16)
    k2 = build_cache_keys(root, RULES, disc, c, identity_key_id="a" * 16)
    k3 = build_cache_keys(root, RULES, disc, c, identity_key_id="b" * 16)
    assert k1["gitleaks"].key == k2["gitleaks"].key
    assert k1["gitleaks"].key != k3["gitleaks"].key
    assert k1["trivy"].key != k3["trivy"].key
