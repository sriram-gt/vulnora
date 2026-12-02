"""Phase 9 §7 — redaction adversarial tests.

Each test feeds a hostile or awkward input and asserts on the OUTPUT
only. All secret values are obviously fake (hunter2-style, synthetic
JWT-shaped strings, the AWS documentation example key) — no real
credential is used anywhere.
"""
import base64
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli.privacy import redact_finding_dict, redact_text

MASK = "***REDACTED***"
JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
       ".eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJzZXJ2aWNlX3JvbGUifQ"
       ".bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")


def test_nested_json_secrets():
    data = {"a": {"b": {"c": {"d": {"apiKey": "abc",
                                    "deep": [{"token": "tok1"},
                                             {"other": "keep"}]}}}},
            "list": [{"credentials": {"user": "bob",
                                      "password": "hunter2"}}]}
    out = redact_finding_dict(data)
    dumped = json.dumps(out)
    assert "hunter2" not in dumped
    assert "tok1" not in dumped
    assert "abc" not in dumped
    assert "bob" in dumped  # a username is not a secret value
    assert "keep" in dumped


def test_secrets_embedded_in_scanner_messages():
    msg = (f"Semgrep rule matched: service_role key {JWT} was found in "
           "client code; see also password=hunter2 for the test user.")
    out = redact_text(msg)
    assert JWT not in out
    assert "hunter2" not in out
    assert "Semgrep rule matched" in out
    trivy = ("Trivy secret rule jwt-token matched in .env.local line 3. "
             f"Match: NEXT_PUBLIC_SUPABASE_ANON_KEY={JWT}")
    out = redact_text(trivy)
    assert JWT not in out


def test_secrets_in_multiline_evidence():
    excerpt = ("const supabase = createClient(url, key)\n"
               "// TODO: rotate this\n"
               "const key = 'hunter2-secret-value'\n"
               f"Authorization: Bearer {JWT}\n"
               "-----BEGIN OPENSSH PRIVATE KEY-----\n"
               "b3BlbnNzaC1rZXktdjEAAAAA\n"
               "-----END OPENSSH PRIVATE KEY-----")
    out = redact_text(excerpt)
    assert "hunter2-secret-value" not in out
    assert JWT not in out
    assert "b3BlbnNzaC1rZXktdjEAAAAA" not in out
    assert "PRIVATE KEY" not in out
    assert "createClient" in out
    assert "TODO: rotate this" in out


def test_tokens_inside_urls():
    cases = [
        "https://oauth2:abcDEF123456@github.com/org/repo.git",
        "postgres://user:hunter2@db.internal:5432/app?sslmode=require",
        "mongodb://admin:s3cretpass@mongo.internal:27017/db",
        "mongodb+srv://user:pw1234@cluster.example.net/db",
        "redis://default:cachepass99@redis.internal:6379",
        "amqp://rabbit:carrotpass@mq.internal:5672/vhost",
        "mysql://root:rootpass@db.internal/app",
        "https://hooks.slack.com/services/T00000000/B00000000/abcDEF1234567890abcdef",
    ]
    for text in cases:
        out = redact_text(text)
        assert "hunter2" not in out, text
        assert "s3cretpass" not in out, text
        assert "pw1234" not in out, text
        assert "cachepass99" not in out, text
        assert "carrotpass" not in out, text
        assert "rootpass" not in out, text
        assert "abcDEF123456" not in out, text
    # Hosts survive the userinfo redaction.
    out = redact_text("postgres://user:hunter2@db.internal:5432/app")
    assert "db.internal:5432/app" in out


def test_private_key_variants():
    for header in ["RSA PRIVATE KEY", "EC PRIVATE KEY",
                   "OPENSSH PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY"]:
        block = (f"-----BEGIN {header}-----\nMIIBvgIBAA\n"
                 f"-----END {header}-----")
        out = redact_text(block)
        assert "MIIBvgIBAA" not in out, header
        assert header not in out, header
    # A public key block is not a secret — but a >=32-char high-entropy
    # body is masked by the generic rule regardless (fail safe), so use
    # a short body here to assert the headers + shape survive.
    pub = ("-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0B\n"
           "-----END PUBLIC KEY-----")
    assert redact_text(pub) == pub


def test_alternate_field_names_structured():
    data = {
        "passwd": "x", "pwd": "x", "apiKey": "x", "api_key": "x",
        "auth_token": "x", "access_token": "x", "refresh_token": "x",
        "client_secret": "x", "aws_secret_access_key": "x",
        "private_key": "x", "session_key": "x", "encryption_key": "x",
        "signing_key": "x", "webhook_secret": "x", "bearer": "x",
        "authorization": "x", "credentials": {"password": "x"},
        "not_secret": "keep",
    }
    out = redact_finding_dict(data)
    dumped = json.dumps(out)
    assert dumped.count(MASK) >= 17
    assert out["not_secret"] == "keep"


def test_unicode_and_whitespace_variations():
    # Non-breaking space, tab, and full-width colon as delimiters.
    assert "hunter2" not in redact_text("password\u00a0=\u00a0hunter2")
    assert "hunter2" not in redact_text("password\t=\thunter2")
    assert "hunter2" not in redact_text("password\uff1ahunter2")
    assert "hunter2" not in redact_text("password  :  hunter2")
    # A unicode secret value is masked whole.
    assert "pässwörd✓123" not in redact_text("password=pässwörd✓123")
    # JSON with unicode whitespace after the colon.
    assert "hunter2" not in redact_text('{"token":\u00a0"hunter2"}')


def test_base64_encoded_secrets():
    labelled = base64.b64encode(b"password=hunter2").decode()
    assert labelled not in redact_text(f"blob {labelled} end")
    jwt_b64 = base64.b64encode(JWT.encode()).decode()
    assert jwt_b64 not in redact_text(f"blob {jwt_b64} end")
    pem_b64 = base64.b64encode(
        b"-----BEGIN PRIVATE KEY-----\nMIIBvg==\n-----END PRIVATE KEY-----"
    ).decode()
    assert pem_b64 not in redact_text(f"blob {pem_b64} end")
    # Short base64 of ordinary prose survives (decode-and-check gate).
    prose = base64.b64encode(b"hello world!").decode()
    assert prose in redact_text(f"blob {prose} end")
    # Short base64 of a URL-encoded-style assignment is caught too.
    assert base64.b64encode(b"apiKey=abcdef").decode() not in \
        redact_text("blob " + base64.b64encode(b"apiKey=abcdef").decode())


def test_urlencoded_secrets():
    enc = urllib.parse.quote("password=hunter2", safe="")
    assert enc not in redact_text(f"data {enc} end")
    enc_url = urllib.parse.quote(
        "https://user:s3cretpass@host.example.com/db")
    assert "s3cretpass" not in redact_text(f"data {enc_url} end")
    enc_jwt = urllib.parse.quote(JWT, safe="")
    assert JWT not in redact_text(f"data {enc_jwt} end")
    # An encoded ordinary path survives.
    enc_path = urllib.parse.quote("/home/user/some path/file.txt")
    out = redact_text(f"data {enc_path} end")
    assert "some%20path" in out


def test_json_escaped_secrets():
    text = r'{\"password\": \"hunter2\"}'
    out = redact_text(text)
    assert "hunter2" not in out
    assert MASK in out
    text2 = r'{\"apiKey\": \"abc, def; ghi\"}'
    out2 = redact_text(text2)
    assert "abc" not in out2 and "def" not in out2
    # Single-quoted JSON-ish with an escaped quote inside the value.
    text3 = r"{'token': 'abc\'def'}"
    assert "abc" not in redact_text(text3)


def test_secrets_in_exception_messages():
    exc = ("Traceback (most recent call last):\n"
           "  File \"scan.py\", line 42, in run\n"
           f"ValueError: bad credential password=hunter2 for user bob\n"
           f"Caused by token {JWT}")
    out = redact_text(exc)
    assert "hunter2" not in out
    assert JWT not in out
    assert "ValueError" in out
    assert "scan.py" in out
    # A scanner crash detail is redacted the same way (the layer the
    # CLI crash path uses — scanners.py:1405).
    assert "hunter2" not in redact_text(
        "runner crashed: KeyError('password=hunter2')")


def test_secrets_in_remediation_snippets():
    from vulnora_cli.remediation import Remediation

    rem = Remediation(
        id="rem-814ff0f2385d19cd", type="secret-rotation",
        title="Rotate the secret",
        explanation="The key leaked into the repo.",
        applicability="In .env.local",
        verification="partially_verified",
        affected_file=".env.local",
        suggested_patch="export KEY='hunter2'\n# rotate now",
        provenance=[{"source": "gitleaks",
                     "reference": f"see token {JWT}",
                     "verified_at": "2026-12-01T00:00:00Z",
                     "url": "https://osv.dev/vulnerability/CVE-2025-29927"}],
        verified_at="2026-12-01T00:00:00Z",
        limitations=[], sources=["gitleaks"],
    )
    out = redact_finding_dict(rem.model_dump(mode="json"))
    dumped = json.dumps(out)
    assert "hunter2" not in dumped
    assert JWT not in dumped
    assert out["id"] == "rem-814ff0f2385d19cd"
    assert out["provenance"][0]["url"] == \
        "https://osv.dev/vulnerability/CVE-2025-29927"
    assert "rotate now" in out["suggested_patch"]


def test_secrets_in_reports_and_exports(tmp_path):
    from vulnora_cli.discovery import Discovery
    from vulnora_cli.normalize import Confidence, Evidence, Finding
    from vulnora_cli.report import render_html
    from vulnora_cli.store import load_assessment, save_assessment

    finding = Finding.new(
        title="Secret detected: jwt",
        description=f"Leaked token {JWT}",
        category="secret", severity="high",
        confidence=Confidence.single_source,
        source_scanner="gitleaks", rule_id="jwt", asset=".env.local",
        evidence=[Evidence(file=".env.local", line=1,
                           excerpt=f"KEY={JWT}",
                           scanner_rule_id="jwt")],
    )
    data = save_assessment(tmp_path, Discovery(root=str(tmp_path)),
                           [finding], {"gitleaks": "ok"},
                           target=str(tmp_path))
    stored = (tmp_path / ".vulnora" / "assessments"
              / f"{data['id']}.json").read_text()
    assert JWT not in stored
    loaded = load_assessment(tmp_path, data["id"])
    assert JWT not in json.dumps(loaded)
    html = render_html(loaded)
    assert JWT not in html
    assert MASK in html


def test_secret_in_remediation_state_note(tmp_path):
    from vulnora_cli.history import (
        acquire_history_lock, load_history, new_history, save_history,
    )

    history = new_history("d" * 64)
    history["findings"]["814ff0f2385d19cd"] = {
        "first_seen": "2026-12-01T00:00:00Z",
        "last_seen": "2026-12-01T00:00:00Z",
        "lifecycle": "existing", "disposition": "open",
        "title": "Secret finding",
        "remediation_state": "in_progress",
        "remediation_state_updated_at": None,
        "remediation_state_history": [{
            "from_state": "not_started", "to_state": "in_progress",
            "at": "2026-12-01T00:00:00Z", "reason": "manual",
            "note": f"new key is {JWT}",
        }],
    }
    with acquire_history_lock(tmp_path):
        save_history(tmp_path, history)
    raw = (tmp_path / ".vulnora" / "history.json").read_text()
    assert JWT not in raw
    with acquire_history_lock(tmp_path):
        loaded, status = load_history(tmp_path)
    assert status == "ok"


def test_mixed_delimiters_and_equals():
    assert "hunter2" not in redact_text("password==hunter2")
    assert "hunter2" not in redact_text("password => hunter2")
    assert "hunter2" not in redact_text('"passwd": "hunter2"')
    assert "hunter2" not in redact_text("apiKey=>hunter2")


def test_secret_value_with_semicolon_and_comma_quoted():
    # Quoted: the whole value (commas/semicolons included) is masked.
    out = redact_text('{"password": "a;b,c d"}')
    assert "a;b" not in out and "c d" not in out
    # Unquoted: the value stops at ";" — the remainder is a new field,
    # not part of the secret (connection-string convention).
    out = redact_text("Password=hunter2;Server=x")
    assert out == f"Password={MASK};Server=x"


def test_encoded_jwt_in_url_query():
    out = redact_text(
        f"https://example.com/callback?token={JWT}&state=xyz")
    assert JWT not in out
    assert "example.com/callback" in out
    assert "state=xyz" in out


# --- H4 (2026-12-02): labelled quoted value, unquoted key --------------
# The quoted-value patterns used to require a QUOTED key (JSON style),
# so `password = "hunter2"` / `api_key: 'abc123'` / `const token = "…"`
# leaked verbatim: the unquoted pass then saw a leading quote and
# matched an empty value. Short/low-entropy quoted secrets are the
# common hardcoded-secret shape in code, config and YAML, so they
# must be masked whole — quotes and delimiter preserved, exactly as
# the JSON-quoted-key case renders.
@pytest.mark.parametrize("text,secret", [
    ('password = "hunter2"', "hunter2"),
    ("password = 'hunter2'", "hunter2"),
    ('password = "Ab1!"', "Ab1!"),
    ("password = 'Ab1!'", "Ab1!"),
    ('password="hunter2"', "hunter2"),
    ('password: "hunter2"', "hunter2"),
    ("password: 'Ab1!'", "Ab1!"),
    ('password == "Ab1!"', "Ab1!"),
    ('api_key = "Ab1!xYz9"', "Ab1!xYz9"),
    ('api_key: "hunter2"', "hunter2"),
    ('const token = "hunter2"', "hunter2"),
    ('const token = "Ab1!"', "Ab1!"),
    ('let password = "hunter2";', "hunter2"),
    ('SECRET_KEY = "Ab1!"', "Ab1!"),
    ('DB_PASSWORD="Ab1!"', "Ab1!"),
])
def test_redact_labelled_quoted_value_unquoted_key(text, secret):
    out = redact_text(text)
    assert secret not in out, text
    assert MASK in out, text
    # The JSON-quoted-key and unquoted cases still pass unchanged.
    assert redact_text('{"password": "hunter2"}') == \
        f'{{"password": "{MASK}"}}'
    assert redact_text("password=hunter2") == f"password={MASK}"
    # Rendering matches the JSON-quoted-key case: quotes, delimiter
    # and any code prefix / trailing semicolon are preserved.
    assert redact_text('password = "hunter2"') == \
        f'password = "{MASK}"'
    assert redact_text("password = 'hunter2'") == \
        f"password = '{MASK}'"
    assert redact_text('password: "hunter2"') == \
        f'password: "{MASK}"'
    assert redact_text('const password = "hunter2";') == \
        f'const password = "{MASK}";'


def test_redact_labelled_quoted_value_in_finding_dict():
    # Same H4 shapes inside a finding: description + evidence excerpt.
    data = {"description": 'const password = "hunter2";',
            "evidence": [{"excerpt": 'api_key = "Ab1!xYz9"'}]}
    out = redact_finding_dict(data)
    dumped = json.dumps(out)
    assert "hunter2" not in dumped
    assert "Ab1!xYz9" not in dumped
    assert MASK in dumped
    assert out["description"] == f'const password = "{MASK}";'
    assert out["evidence"][0]["excerpt"] == f'api_key = "{MASK}"'
