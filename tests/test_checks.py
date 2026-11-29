import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from vulnora_cli.checks_nextjs_supabase import run_checks
from vulnora_cli.discovery import discover

VULN = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable-nextjs-supabase"
CLEAN = Path(__file__).resolve().parents[1] / "fixtures" / "clean-nextjs-supabase"

def test_vulnerable_has_expected_checks():
    d = discover(VULN)
    rules = {f.rule_id for f in run_checks(VULN, d)}
    assert "VULNORA-NEXTJS-001" in rules  # server action no auth
    assert "VULNORA-NEXTJS-002" in rules  # api route no auth
    assert "VULNORA-NEXTJS-003" in rules  # NEXT_PUBLIC service role
    assert "VULNORA-SUPABASE-001" in rules  # RLS disabled
    assert "VULNORA-SUPABASE-002" in rules  # using(true)
    assert "VULNORA-SUPABASE-003" in rules  # no WITH CHECK

def test_clean_has_no_vulnora_check_findings():
    d = discover(CLEAN)
    assert run_checks(CLEAN, d) == []

