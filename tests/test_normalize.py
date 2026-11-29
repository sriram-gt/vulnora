import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from vulnora_cli.normalize import Confidence, Finding, Provenance, Severity, dedupe

def _f(rule, asset="a.ts", scanner="semgrep"):
    return Finding.new(title="t", description="d", category="sast", severity=Severity.high,
                       confidence=Confidence.single_source, source_scanner=scanner,
                       rule_id=rule, asset=asset, provenance=Provenance.deterministic)

def test_dedupe_merges_same_fingerprint():
    fs = dedupe([_f("R1"), _f("R1"), _f("R2")])
    assert len(fs) == 2

def test_dedupe_corrobates_across_scanners():
    fs = dedupe([_f("R1", scanner="semgrep"), _f("R1", scanner="trivy")])
    assert len(fs) == 1
    assert fs[0].confidence == Confidence.corroborated

def test_finding_validates():
    f = _f("R1")
    assert f.severity == Severity.high and f.status == "open"

