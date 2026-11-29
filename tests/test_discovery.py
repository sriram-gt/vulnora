import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from vulnora_cli.discovery import discover

VULN = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable-nextjs-supabase"
CLEAN = Path(__file__).resolve().parents[1] / "fixtures" / "clean-nextjs-supabase"

def test_vulnerable_discovery():
    d = discover(VULN)
    assert d.is_nextjs and d.is_supabase
    assert d.has_supabase_migrations
    assert len(d.server_actions) == 1
    assert len(d.routes) >= 1
    assert d.env_files

def test_clean_discovery():
    d = discover(CLEAN)
    assert d.is_nextjs and d.is_supabase
    assert not d.env_files or all("example" in e for e in d.env_files)

