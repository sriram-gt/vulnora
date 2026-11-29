import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from vulnora_cli.privacy import mask_value, redact_secret_value, redact_text

def test_jwt_redacted():
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSJ9.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    out = redact_text(f"key={jwt}")
    assert jwt not in out and "REDACTED" in out

def test_mask_value():
    # Validation fix A3: mask keeps no value characters (old behaviour
    # "AKIA***REDACTED***" leaked the first 4 chars).
    assert redact_secret_value("AKIAIOSFODNN7EXAMPLE") == "***REDACTED***"
    assert "EXAMPLE" not in redact_secret_value("AKIAIOSFODNN7EXAMPLE")
    assert "AKIA" not in redact_secret_value("AKIAIOSFODNN7EXAMPLE")

def test_no_raw_secret_in_redacted_env_line():
    line = "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.abc1234567890abcdef"
    assert "service_role" not in redact_text(line).lower() or "REDACTED" in redact_text(line)

