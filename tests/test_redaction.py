"""Phase 9 §7 — structured redaction layer (core).

Every test asserts on the OUTPUT (redacted text / data), never on
configuration. All secret values below are obviously fake
(hunter2-style placeholders, the AWS documentation example key, or
synthetic JWT-shaped strings) — no real credential is used anywhere.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli.normalize import Confidence, Evidence, Finding
from vulnora_cli.privacy import (
    is_secret_key,
    redact_finding_dict,
    redact_secret_value,
    redact_text,
)

MASK = "***REDACTED***"
JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
       ".eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJhbm9uIn0"
       ".aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")


# --- Part 1: labelled keys, alternate spellings --------------------------

def test_labelled_short_secret_masked():
    # A2 (2026-11-29): short secrets used to leak (old >=8 floor).
    assert redact_text("passwd=Ab1!") == f"passwd={MASK}"
    assert redact_text("DB_PASSWORD=x") == f"DB_PASSWORD={MASK}"
    assert "Ab1!" not in redact_text("passwd=Ab1!")


def test_alternate_field_names_free_text():
    cases = [
        "passwd=hunter2",
        "apiKey: hunter2",
        "APIKEY=hunter2",
        "auth_token=hunter2",
        "authToken=hunter2",
        "client_secret = hunter2",
        "aws_secret_access_key=hunter2",
        "access_token=hunter2",
        "refresh_token=hunter2",
        "session_key=hunter2",
        "encryption_key=hunter2",
        "api.key=hunter2",
        "auth.token=hunter2",
        "X-Api-Key: hunter2",
    ]
    for text in cases:
        out = redact_text(text)
        assert "hunter2" not in out, text
        assert MASK in out, text


def test_case_variations():
    for text in ["PASSWORD=hunter2", "Password: hunter2",
                 "pAsSwOrD=hunter2", "ApiKey=hunter2"]:
        assert "hunter2" not in redact_text(text), text


def test_key_aware_structured_masking():
    # A short, unlabelled-in-text value under a secret-bearing KEY is
    # masked wholesale — the old text-only layer leaked exactly this.
    data = {
        "apiKey": "abc",
        "password": "x",
        "nested": {"auth_token": "tok123", "count": 3},
        "api_keys": ["aaa", "bbb"],
        "session": "sess-xyz",
        "cookie": "c-is-for-cookie",
        "regular": "keep me",
    }
    out = redact_finding_dict(data)
    assert out["apiKey"] == MASK
    assert out["password"] == MASK
    assert out["nested"]["auth_token"] == MASK
    assert out["nested"]["count"] == 3
    assert out["api_keys"] == [MASK, MASK]
    assert out["session"] == MASK
    assert out["cookie"] == MASK
    assert out["regular"] == "keep me"


def test_is_secret_key_negatives():
    for name in ["bypass", "secretary", "tokenizer", "key_name",
                 "rule_id", "asset", "category", "title"]:
        assert not is_secret_key(name), name
    for name in ["passwd", "apiKey", "auth_token", "client_secret",
                 "aws_secret_access_key", "accessToken", "session",
                 "cookie", "password_hash", "credentials", "tokens"]:
        assert is_secret_key(name), name


def test_key_aware_preserves_metadata():
    data = {
        "credential_token": "814ff0f2385d19cd",  # 16-hex HMAC identity
        "key_name": "NEXT_PUBLIC_SUPABASE_ANON_KEY",
        "canonical_key": "secret:secret-jwt:cd888de6e05acc80:.env.local",
        "rule_id": "CVE-2025-29927",
        "asset": "fixtures/vulnerable-nextjs-supabase/app/page.tsx",
        "id": "814ff0f2385d19cd",
    }
    out = redact_finding_dict(data)
    assert out == data  # nothing here is a raw secret


def test_malformed_credential_token_is_redacted():
    # A credential_token that is NOT 16 hex is not a valid HMAC token
    # and is redacted as free text instead of passed through.
    out = redact_finding_dict({"credential_token": JWT})
    assert JWT not in json.dumps(out)
    assert out["credential_token"] == MASK


def test_key_name_with_secret_value_is_redacted():
    out = redact_finding_dict({"key_name": JWT})
    assert JWT not in json.dumps(out)


# --- Known formats ---------------------------------------------------------

def test_jwt_and_provider_formats():
    cases = [
        f"key={JWT}",
        "token=ghp_abcdefghij1234567890ABCDEFGH",
        "token=gho_abcdefghij1234567890ABCDEFGH",
        "token=github_pat_11ABCDEFGH0abcdefghij1234567890",
        "key=sk-ant-api03-abcdefgh12345678",
        "key=sk-proj-abcdefgh12345678",
        "key=" + "sk_live_" + "abcdefghijklmnop1234567890",  # concatenated: the literal trips GitHub push protection
        "key=xoxb-123456789012-ABCDEFGHIJ",
        "key=" + "SG." + "abcdefghijklmnopqrstuv" + "." + "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",  # concatenated: same reason
        "key=AIzaSyD1234567890abcdefghijklmnopqrstuv",
        "key=ya29.a0AfH6SMCabcdefghij1234567890",
        "key=npm_abcdefghijklmnopqrstuvwxyz0123456789",
        "key=AKIAIOSFODNN7EXAMPLE",
    ]
    for text in cases:
        out = redact_text(text)
        assert MASK in out, text
        # no long run of the original token may survive
        assert "abcdefgh" not in out, text


def test_publishable_keys_survive():
    # Stripe publishable keys are public by design (shipped in client
    # JS); masking them would destroy useful evidence.
    for text in ["pk_live_abcdefghijklmnop1234567890",
                 "pk_test_abcdefghijklmnop1234567890"]:
        assert redact_text(text) == text


def test_private_key_block_multiline():
    block = ("-----BEGIN RSA PRIVATE KEY-----\n"
             "MIIEowIBAAKCAQEA7\n"
             "-----END RSA PRIVATE KEY-----")
    out = redact_text(f"key file:\n{block}\ndone")
    assert "MIIEowIBAAKCAQEA7" not in out
    assert "PRIVATE KEY" not in out
    assert out.startswith("key file:\n") and out.endswith("\ndone")
    assert redact_text(block) == MASK


def test_certificate_is_not_a_secret():
    # A certificate is public; only PRIVATE keys are masked.
    cert = ("-----BEGIN CERTIFICATE-----\nMIIBvg==\n-----END CERTIFICATE-----")
    assert redact_text(cert) == cert


# --- Headers and URLs ------------------------------------------------------

def test_authorization_headers():
    out = redact_text("Authorization: Bearer abcDEF123456")
    assert out == f"Authorization: Bearer {MASK}"
    out = redact_text("Authorization: Basic dXNlcjpwYXNz")
    assert out == f"Authorization: Basic {MASK}"
    assert "abcDEF123456" not in redact_text("Bearer abcDEF123456")


def test_credential_urls():
    out = redact_text("postgres://bob:hunter2@db.example.com:5432/app")
    assert out == f"postgres://bob:{MASK}@db.example.com:5432/app"
    out = redact_text("mongodb+srv://alice:s3cret@cluster.example.net/db")
    assert "s3cret" not in out and "cluster.example.net" in out
    out = redact_text("redis://:redispass123@cache.example.com:6379/0")
    assert "redispass123" not in out and "cache.example.com" in out
    out = redact_text("amqp://guest:guestpass@mq.example.com/vhost")
    assert "guestpass" not in out and "mq.example.com" in out
    # A plain short username is not a secret and survives.
    out = redact_text("postgres://postgres@db.example.com/app")
    assert out == "postgres://postgres@db.example.com/app"
    # A lone long userinfo token is masked whole.
    out = redact_text("https://mytokenvalue123456@github.com/org/repo")
    assert "mytokenvalue123456" not in out and "github.com/org/repo" in out


def test_query_param_tokens():
    out = redact_text("https://example.com/cb?token=abcDEF123456&next=/home")
    assert "abcDEF123456" not in out
    assert "example.com/cb" in out


def test_database_url_labelled_value_masked():
    out = redact_text("DATABASE_URL=mysql://root:pw1234@localhost/db")
    assert "pw1234" not in out and MASK in out


# --- Quoted / JSON values ---------------------------------------------------

def test_quoted_json_values():
    out = redact_text('{"password": "a, b c"}')
    assert out == f'{{"password": "{MASK}"}}'
    out = redact_text("{'apiKey': 'hunter2, with comma'}")
    assert "hunter2" not in out and MASK in out
    # Quoted value containing a semicolon is masked whole.
    out = redact_text('{"token": "abc;def,ghi"}')
    assert "abc" not in out and "def" not in out and MASK in out


def test_unquoted_value_stops_at_delimiters():
    # Connection-string style: the value stops at ";", the next
    # labelled field survives (it is metadata, not part of the secret).
    out = redact_text("Password=hunter2;Server=myserver.example.com")
    assert "hunter2" not in out
    assert "Server=myserver.example.com" in out


# --- Over-redaction guards --------------------------------------------------

def test_prose_not_destroyed():
    cases = [
        "The secretary: notes from the meeting",
        "tokenization: the process splits text",
        "author: Jane Doe",
        "bypass: use the side door",
        "secret: the following keys are rotated",
        "password: the value is shown below",
    ]
    for text in cases:
        assert redact_text(text) == text, text


def test_paths_and_advisory_urls_survive():
    assert redact_text(
        "target is /home/hatch/workspace/vulnora2/src/app/page.tsx"
    ) == "target is /home/hatch/workspace/vulnora2/src/app/page.tsx"
    assert redact_text(
        "see fixtures/vulnerable-nextjs-supabase/app/page.tsx"
    ) == "see fixtures/vulnerable-nextjs-supabase/app/page.tsx"
    url = "https://osv.dev/vulnerability/GHSA-ab12-cd34-ef56"
    assert redact_text(f"see {url} for details") == f"see {url} for details"
    url2 = "https://osv.dev/vulnerability/CVE-2025-29927"
    assert redact_text(url2) == url2
    reg = "https://registry.npmjs.org/next/14.2.25"
    assert redact_text(reg) == reg


def test_canonical_and_group_keys_survive_text():
    cases = [
        "service-role:814ff0f2385d19cd:browser-exposed",
        "secret:secret-jwt:cd888de6e05acc80:.env.local",
        "cve:{CVE-2025-29927}:package-lock.json",
        "secret-unresolved:NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY:.env.local",
        "rls:notes:001_init.sql",
    ]
    for text in cases:
        assert redact_text(text) == text, text


def test_malformed_canonical_key_is_redacted():
    # A secret-class key whose asset carries a JWT is NOT a safe key:
    # the JWT must not survive.
    bad = f"secret:secret-jwt:cd888de6e05acc80:file-{JWT}.txt"
    out = redact_text(bad)
    assert JWT not in out


def test_versions_rule_ids_and_hashes_survive():
    assert redact_text("next 14.2.25") == "next 14.2.25"
    assert redact_text("CVE-2025-29927 GHSA-ab12-cd34-ef56") == \
        "CVE-2025-29927 GHSA-ab12-cd34-ef56"
    assert redact_text("VULNORA-NEXTJS-003") == "VULNORA-NEXTJS-003"


def test_generic_high_entropy_and_hex():
    assert redact_text("token AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef") \
        .endswith(MASK)
    # Bare >=32-hex is redacted by design (a hex secret and a content
    # hash are indistinguishable in free text — see docs/REDACTION.md).
    assert redact_text("sha256 " + "ab" * 32) == f"sha256 {MASK}"
    # Short ordinary words survive.
    assert redact_text("hello world") == "hello world"


def test_idempotent_and_empty():
    text = "password=hunter2 and token=ghp_abcdefghij1234567890ABCDEFGH"
    once = redact_text(text)
    assert redact_text(once) == once
    assert redact_text("") == ""
    assert redact_text(None) is None


def test_redact_secret_value_no_prefix():
    assert redact_secret_value("AKIAIOSFODNN7EXAMPLE") == MASK
    assert redact_secret_value("short") == MASK
    assert redact_secret_value("") == MASK


# --- Persistence paths (owned layers) ---------------------------------------

def test_assessment_save_redacts_and_preserves_identity(tmp_path):
    from vulnora_cli.discovery import Discovery
    from vulnora_cli.store import list_assessments, save_assessment

    finding = Finding.new(
        title=f"Secret detected: jwt ({JWT[:10]})",
        description="Gitleaks rule jwt matched. password=hunter2 here.",
        category="secret", severity="high",
        confidence=Confidence.single_source,
        source_scanner="gitleaks", rule_id="jwt", asset=".env.local",
        evidence=[Evidence(file=".env.local", line=2,
                           excerpt=f"KEY={JWT}",
                           scanner_rule_id="jwt")],
        remediation="Rotate it.",
    )
    disc = Discovery(root=str(tmp_path))
    data = save_assessment(tmp_path, disc, [finding], {"gitleaks": "ok"},
                           target=str(tmp_path), project_id="a" * 64)
    raw = (tmp_path / ".vulnora" / "assessments" / f"{data['id']}.json"
           ).read_text()
    assert "hunter2" not in raw
    assert JWT not in raw
    assert MASK in raw
    # The 64-hex project_id survives: save redacts payloads only.
    assert "a" * 64 in raw
    assert list_assessments(tmp_path)[0]["id"] == data["id"]


def test_load_assessment_re_redacts(tmp_path):
    from vulnora_cli.store import assessment_dir, load_assessment

    aid = "abc123def456"
    payload = {
        "id": aid, "project": str(tmp_path), "project_name": "p",
        "target": str(tmp_path), "created_at": "2026-12-01T00:00:00Z",
        "discovery": {}, "scanner_status": {"gitleaks": "ok"},
        "summary": {"total": 1, "by_severity": {}},
        "findings": [{"id": "x" * 16, "title": f"leak {JWT}",
                      "description": "password=hunter2"}],
        "resolved": [], "finding_groups": [],
    }
    d = assessment_dir(tmp_path)
    (d / f"{aid}.json").write_text(json.dumps(payload))
    loaded = load_assessment(tmp_path, aid)
    assert JWT not in json.dumps(loaded)
    assert "hunter2" not in json.dumps(loaded)


def test_cache_store_and_lookup_redact_detail(tmp_path):
    from vulnora_cli.cache import Cache, CacheKey
    from vulnora_cli.scanners import ScannerResult

    cache = Cache(tmp_path)
    key = CacheKey(scanner="gitleaks", key="a" * 64, components={})
    result = ScannerResult(findings=[], status="ok",
                           detail="boom password=hunter2")
    assert cache.store(key, result) is True
    entry = (tmp_path / ".vulnora" / "cache"
             / f"gitleaks-{'a' * 24}.json").read_text()
    assert "hunter2" not in entry
    assert MASK in entry
    lookup = cache.lookup(key)
    assert lookup.status == "hit"
    assert "hunter2" not in lookup.result.detail
    assert MASK in lookup.result.detail


def test_history_save_redacts_findings_and_notes(tmp_path):
    from vulnora_cli.history import (
        acquire_history_lock, load_history, new_history, save_history,
    )

    root = tmp_path
    history = new_history("b" * 64)
    history["findings"]["814ff0f2385d19cd"] = {
        "first_seen": "2026-12-01T00:00:00Z",
        "last_seen": "2026-12-01T00:00:00Z",
        "lifecycle": "existing", "disposition": "open",
        "title": f"Secret leak password=hunter2 {JWT}",
        "remediation_state": "in_progress",
        "remediation_state_updated_at": None,
        "remediation_state_history": [{
            "from_state": "not_started", "to_state": "in_progress",
            "at": "2026-12-01T00:00:00Z", "reason": "manual",
            "note": f"rotating password=hunter2 now",
        }],
    }
    with acquire_history_lock(root):
        save_history(root, history)
    raw = (root / ".vulnora" / "history.json").read_text()
    assert "hunter2" not in raw
    assert JWT not in raw
    assert MASK in raw
    with acquire_history_lock(root):
        loaded, status = load_history(root)
    assert status == "ok"
    assert loaded["findings"]["814ff0f2385d19cd"]["title"].startswith("Secret leak")


def test_history_backfill_redacts_title(tmp_path):
    from vulnora_cli.history import backfill_history

    assessment = {
        "id": "a1b2c3d4e5f6", "created_at": "2026-12-01T00:00:00Z",
        "scanner_status": {"gitleaks": "ok"},
        "findings": [{
            "id": "814ff0f2385d19cd", "source_scanner": "gitleaks",
            "rule_id": "jwt", "asset": ".env.local", "severity": "high",
            "title": f"Secret detected password=hunter2 {JWT}",
            "disposition": "open",
        }],
        "resolved": [],
    }
    history = backfill_history(tmp_path, "b" * 64, [assessment])
    title = history["findings"]["814ff0f2385d19cd"]["title"]
    assert "hunter2" not in title
    assert JWT not in title
    assert MASK in title


def test_report_redacts_and_preserves_structure(tmp_path):
    from vulnora_cli.report import render_html

    assessment = {
        "id": "a1b2c3d4e5f6", "project": "/home/user/project2",
        "project_name": "project2",
        "target": "/home/user/project2/src/app/page.tsx",
        "created_at": "2026-12-01T00:00:00Z",
        "project_id": "c" * 64,
        "scanner_status": {"gitleaks": "ok"},
        "summary": {"total": 1, "by_severity": {"high": 1},
                    "by_risk_band": {}},
        "findings": [{
            "id": "814ff0f2385d19cd", "title": f"leak password=hunter2",
            "category": "secret", "severity": "high",
            "confidence": "single-source", "provenance": "deterministic",
            "source_scanner": "gitleaks", "rule_id": "jwt",
            "asset": ".env.local", "cwe": "CWE-798", "cve": None,
            "evidence": [{"file": ".env.local", "line": 2,
                          "excerpt": f"KEY={JWT}",
                          "scanner_rule_id": "jwt"}],
            "remediation": "Rotate it.",
            "remediation_detail": {
                "id": "rem-814ff0f2385d19cd", "type": "secret-rotation",
                "title": "Rotate the secret", "explanation": "It leaked.",
                "applicability": "In .env.local",
                "verification": "partially_verified",
                "suggested_patch": "export KEY='new-value-here'",
                "provenance": [{"source": "gitleaks",
                                "verified_at": "2026-12-01T00:00:00Z"}],
                "verified_at": "2026-12-01T00:00:00Z",
                "limitations": [], "sources": ["gitleaks"],
            },
            "risk": None,
        }],
        "resolved": [],
        "finding_groups": [{
            "id": "d3aae462fb84b94e", "kind": "secret-unresolved",
            "key": "secret-unresolved:NEXT_PUBLIC_SUPABASE_ANON_KEY:.env.local",
            "title": "Unresolved secret identity for "
                     "NEXT_PUBLIC_SUPABASE_ANON_KEY in .env.local",
            "member_ids": ["814ff0f2385d19cd"],
            "member_rule_ids": ["jwt"],
        }],
        "lifecycle_summary": {},
        "incomplete_scanners": [],
    }
    html = render_html(assessment)
    assert "hunter2" not in html
    assert JWT not in html
    assert "/home/user/project2/src/app/page.tsx" in html
    assert "secret-unresolved:NEXT_PUBLIC_SUPABASE_ANON_KEY:.env.local" in html
    assert "Rotate the secret" in html  # remediation title still renders
    assert "Suggested patch" in html
    assert MASK in html


def test_crafted_url_token_is_masked_not_protected_as_path():
    # Regression (Phase 9 review): a non-allowlisted URL's long path
    # token must be masked. The path-protection pattern used to match
    # "//evil.example/<token>" as a filesystem path and shield the
    # token from the generic rule, so the crafted URL passed through
    # redaction unchanged (test_remediation
    # test_crafted_provenance_url_is_not_passed_through).
    url = "https://evil.example/verylongtokenthatlookssecret1234567890"
    assert redact_text(url) != url
    assert "verylongtokenthatlookssecret1234567890" not in redact_text(url)
    dumped = redact_finding_dict({"url": url})
    assert dumped["url"] != url
    assert "verylongtokenthatlookssecret1234567890" not in dumped["url"]
    # ...while genuine paths and allowlisted/registry URLs still survive.
    assert redact_text(
        "target is /home/hatch/workspace/vulnora2/src/app/page.tsx"
    ) == "target is /home/hatch/workspace/vulnora2/src/app/page.tsx"
    assert redact_text(
        "see fixtures/vulnerable-nextjs-supabase/app/page.tsx"
    ) == "see fixtures/vulnerable-nextjs-supabase/app/page.tsx"
    assert redact_text("https://registry.npmjs.org/next/14.2.25") == \
        "https://registry.npmjs.org/next/14.2.25"


def test_angle_bracket_placeholders_survive_unquoted():
    # Regression (Phase 9 review): remediation guidance uses
    # "<paste the rotated key here>" as an instruction, not a
    # credential. Masking only its first token ("<paste") corrupted
    # the instruction (test_report_phase6
    # test_service_role_renders_rotation_guidance).
    assert redact_text(
        "SUPABASE_SERVICE_ROLE_KEY=<paste the rotated key here>"
    ) == "SUPABASE_SERVICE_ROLE_KEY=<paste the rotated key here>"
    assert redact_text(
        "key = <paste the rotated key here>"
    ) == "key = <paste the rotated key here>"
    # A single-token bracketed value is NOT a placeholder: still masked.
    assert redact_text("password=<abc123>") == f"password={MASK}"
    assert redact_text("api_key=<tok_9f8e7d6c5b4a>") == f"api_key={MASK}"
    # And a real secret after a label is still masked.
    assert redact_text("DB_PASSWORD=hunter2") == f"DB_PASSWORD={MASK}"
