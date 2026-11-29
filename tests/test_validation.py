"""Regression tests for the validation pass (2026-11-29).

Every test maps to an issue in VALIDATION.md. No test uses a real secret:
all seeded values are fake/example values.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

from vulnora_cli.discovery import discover
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity, dedupe
from vulnora_cli.privacy import mask_value, redact_finding_dict, redact_text
from vulnora_cli.checks_nextjs_supabase import run_checks

FIX = Path(__file__).resolve().parents[1] / "fixtures"
VULN = FIX / "vulnerable-nextjs-supabase"
CLEAN = FIX / "clean-nextjs-supabase"


def _f(rule, asset="a.ts", scanner="semgrep", line=None, evidence=None):
    ev = evidence
    return Finding.new(title="t", description="d", category="sast", severity=Severity.high,
                       confidence=Confidence.single_source, source_scanner=scanner,
                       rule_id=rule, asset=asset, provenance=Provenance.deterministic)


# --- A1: bare high-entropy tokens must be redacted -----------------------
def test_redact_bare_high_entropy_token():
    tok = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm9Nb8Vc7Xz6"
    assert tok not in redact_text(f"const x = '{tok}';")
    assert "REDACTED" in redact_text(f"const x = '{tok}';")


def test_redact_bare_hex40():
    tok = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c"
    assert tok not in redact_text(f"key={tok}")


def test_redact_unlabelled_short_token_not_overredacted():
    # Ordinary short words / identifiers must survive redaction.
    assert redact_text("hello world, next/image") == "hello world, next/image"


# --- A2: short secrets ----------------------------------------------------
def test_redact_short_labelled_secret():
    assert "Ab1!" not in redact_text("DB_PASSWORD=Ab1!")
    assert "Ab123" not in redact_text("SECRET=Ab123")
    assert "REDACTED" in redact_text("API_KEY=Ab12Cd34")


# --- A3: mask keeps no value characters -----------------------------------
def test_mask_value_has_no_prefix():
    assert mask_value("Ab1!") == "***REDACTED***"
    assert mask_value("AKIAIOSFODNN7EXAMPLE") == "***REDACTED***"


def test_redact_is_idempotent():
    once = redact_text("API_KEY=Ab12Cd34Ef56")
    assert redact_text(once) == once


# --- Fingerprint: line distinguishes occurrences --------------------------
def test_fingerprint_splits_same_rule_different_lines():
    from vulnora_cli.normalize import Evidence
    f1 = Finding.new(title="t", description="d", category="secret", severity=Severity.high,
                     confidence=Confidence.single_source, source_scanner="gitleaks",
                     rule_id="jwt", asset=".env.local", provenance=Provenance.deterministic,
                     evidence=[Evidence(file=".env.local", line=2, excerpt="a=***REDACTED***")])
    f2 = Finding.new(title="t", description="d", category="secret", severity=Severity.critical,
                     confidence=Confidence.single_source, source_scanner="gitleaks",
                     rule_id="jwt", asset=".env.local", provenance=Provenance.deterministic,
                     evidence=[Evidence(file=".env.local", line=3, excerpt="b=***REDACTED***")])
    assert f1.id != f2.id
    assert len(dedupe([f1, f2])) == 2


def test_fingerprint_still_merges_dependency_findings():
    # Dependency findings have line=None, so Trivy+OSV still merge.
    fs = dedupe([_f("CVE-2026-4800", asset="package-lock.json", scanner="trivy"),
                 _f("CVE-2026-4800", asset="package-lock.json", scanner="osv-scanner")])
    assert len(fs) == 1 and fs[0].confidence == Confidence.corroborated


# --- Vulnerable-fixture checks --------------------------------------------
def _vuln_checks():
    disc = discover(VULN)
    return run_checks(VULN, disc)


def test_no_nextjs_004_finding():
    rules = {f.rule_id for f in _vuln_checks()}
    assert "VULNORA-NEXTJS-004" not in rules


def test_server_action_finding_has_line_and_function_evidence():
    fs = [f for f in _vuln_checks() if f.rule_id == "VULNORA-NEXTJS-001"]
    assert len(fs) == 1
    assert fs[0].evidence[0].line == 1
    assert "deleteNote" in fs[0].evidence[0].excerpt


def test_get_route_via_privileged_client_is_flagged():
    fs = [f for f in _vuln_checks() if f.rule_id == "VULNORA-NEXTJS-002"]
    assert {f.evidence[0].line for f in fs} == {4, 9}  # POST and GET


def test_with_check_true_is_flagged():
    fs = [f for f in _vuln_checks() if f.rule_id == "VULNORA-SUPABASE-003"]
    assert len(fs) == 2  # update policy (no WITH CHECK) + insert policy (WITH CHECK (true))


def test_supabase_001_excerpt_is_actual_code():
    fs = [f for f in _vuln_checks() if f.rule_id == "VULNORA-SUPABASE-001"]
    assert len(fs) == 1
    assert fs[0].evidence[0].excerpt.startswith("create table")


def test_clean_fixture_get_not_flagged():
    disc = discover(CLEAN)
    fs = run_checks(CLEAN, disc)
    assert fs == []


# --- Store / discovery hardening ------------------------------------------
def test_load_assessment_rejects_traversal(tmp_path):
    from vulnora_cli.store import load_assessment
    assert load_assessment(tmp_path, "../secret") is None
    assert load_assessment(tmp_path, "x/../../etc/passwd") is None


def test_discovery_skips_symlinked_files(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET=topsecretvalue123")
    proj = tmp_path / "proj"
    (proj / "app").mkdir(parents=True)
    (proj / "app" / "page.ts").write_text("export const x = 1;")
    (proj / "app" / "link.ts").symlink_to(outside)
    d = discover(proj)
    assert "app/link.ts" not in str(d.routes) and "link.ts" not in d.server_actions


def test_redact_finding_dict_recurses():
    d = {"a": "API_KEY=Ab12Cd34", "b": [{"c": "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm9Nb8Vc7Xz6"}]}
    out = redact_finding_dict(d)
    assert "Ab12Cd34" not in str(out) and "Zx9Qw8Er" not in str(out)


def test_server_rejects_bad_assessment_id():
    import app as server_app
    assert not server_app._AID_RE.match("../etc/passwd")
    assert server_app._AID_RE.match("4247e9ecf390")

