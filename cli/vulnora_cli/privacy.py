"""Privacy redaction — runs before ANY finding is stored or displayed.

Rules: secret values are never stored raw. No value characters are kept
— the masked form is always the fixed string "***REDACTED***".
This module is the only place that decides what a secret looks like
after redaction.

Validation findings fixed here (2026-11-29):
- A1: the generic high-entropy pattern existed but was never applied,
  so bare/unlabelled 32+ char tokens leaked via Semgrep excerpts.
- A2: the labelled-key pattern required >=8 chars, so short secrets
  (e.g. DB_PASSWORD=Ab1!) leaked verbatim.
- A3: mask_value kept the first 4 chars — 100% of a 4-char secret.
Redaction is pattern-based, not a guarantee; see VALIDATION.md.
"""
from __future__ import annotations

import re

# Labelled secret keys: redact ANY non-empty value, no length floor.
_SECRET_PATTERNS = [
    re.compile(r"(?i)(supabase_service_role|service_role|api[_-]?key|secret|password|token|private[_-]?key)\s*[:=]\s*['\"]?([^\s'\";,]+)"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT
    re.compile(r"(?i)sk-(?:ant|proj)-[A-Za-z0-9_-]{8,}"),  # Anthropic / OpenAI project keys
    re.compile(r"(?i)(sk-[A-Za-z0-9]{8,})"),
    re.compile(r"(?i)(ghp_[A-Za-z0-9]{20,})"),
    re.compile(r"(?i)((?:AKIA|ASIA|ABIA)[0-9A-Z]{16})"),  # AWS access key ids
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
]

# Bare high-entropy tokens: >=32 chars, mixed case + digit, or hex >=32.
# Applied with a function (not a blind substitution) so ordinary long
# words (all-lowercase identifiers, URLs, hashes in prose) are not
# needlessly destroyed, while realistic secrets are caught.
_GENERIC_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{32,}")
_HEX_TOKEN = re.compile(r"\b[0-9a-f]{32,}\b")


def _is_high_entropy(tok: str) -> bool:
    if len(tok) < 32:
        return False
    has_lower = any(c.islower() for c in tok)
    has_upper = any(c.isupper() for c in tok)
    has_digit = any(c.isdigit() for c in tok)
    return (has_lower and has_upper and has_digit) or (has_lower and has_digit) or (has_upper and has_digit)


def mask_value(value: str) -> str:
    # Fixed mask, no prefix: keeping the first 4 chars leaks 100% of a
    # 4-char secret and 50% of an 8-char one.
    return "***REDACTED***"


def redact_text(text: str) -> str:
    """Replace secret values with a masked form. Idempotent."""
    if not text:
        return text
    out = text
    for pat in _SECRET_PATTERNS:
        def _repl(m: re.Match) -> str:
            if m.lastindex and m.lastindex >= 2:
                return m.group(0).replace(m.group(2), mask_value(m.group(2)), 1)
            return mask_value(m.group(0))
        out = pat.sub(_repl, out)
    out = _HEX_TOKEN.sub(lambda m: mask_value(m.group(0)), out)
    out = _GENERIC_TOKEN.sub(
        lambda m: mask_value(m.group(0)) if _is_high_entropy(m.group(0)) else m.group(0), out)
    return out


def redact_secret_value(value: str) -> str:
    """For Gitleaks-style findings: never keep the raw secret."""
    return mask_value(value.strip()) if value else "***REDACTED***"


def _is_safe_canonical_key(value: str) -> bool:
    """True only for a well-formed Phase 5 canonical key whose asset
    component carries no secret-like text (F-R1 guard). The key grammar
    is: `service-role:<16-hex token>:browser-exposed`,
    `cve:{CVE-...[,GHSA-...]}:<repo-relative asset>`, or
    `secret:<canonical-rule>:<16-hex token>:<repo-relative asset>`.
    Anything else -- including a key whose asset part redact_text would
    change (e.g. a crafted filename containing secret-like text) --
    is NOT passed through and gets the normal redaction. The check
    fails safe: a too-strict grammar redacts a legitimate key (data
    loss, visible), it never leaks a raw secret."""
    if not isinstance(value, str):
        return False
    if value.startswith("service-role:"):
        parts = value.split(":")
        return (len(parts) == 3 and re.fullmatch(r"[0-9a-f]{16}", parts[1])
                and parts[2] == "browser-exposed")
    if value.startswith("cve:{"):
        m = re.fullmatch(r"cve:\{([A-Za-z0-9,\-]*)\}:(.+)", value, re.S)
        if not m:
            return False
        return redact_text(m.group(2)) == m.group(2)
    if value.startswith("secret:"):
        parts = value.split(":", 3)
        if len(parts) != 4:
            return False
        _prefix, rule, token, asset = parts
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", rule):
            return False
        if not re.fullmatch(r"[0-9a-f]{16}", token):
            return False
        return redact_text(asset) == asset
    return False


_SAFE_PROVENANCE_URL = re.compile(
    r"^https://osv\.dev/vulnerability/"
    r"(?:CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$")


def _is_safe_provenance_url(value: str) -> bool:
    """True only for an allowlisted advisory URL: exactly
    https://osv.dev/vulnerability/<validated CVE/GHSA id>. The
    remediation engine builds this URL only from an id that already
    passed the same grammar (remediation.advisory_url), so the
    pass-through below can never smuggle an arbitrary URL past
    redaction. Anything else -- including a longer or differently
    shaped URL -- is NOT passed through and gets normal redaction.
    The check fails safe: a too-strict grammar redacts a legitimate
    URL (data loss, visible), it never leaks a secret. Needed because
    the generic high-entropy rule would otherwise mask the GHSA form
    (the "dev/vulnerability/GHSA-…" run is >=32 chars with mixed case
    and digits)."""
    return isinstance(value, str) and bool(_SAFE_PROVENANCE_URL.match(value))


def redact_finding_dict(obj):
    """Defence-in-depth: recursively redact every string in a finding /
    assessment dict before storage or display. Idempotent.

    Exception (Stage 9 review, F-R1): a well-formed structured
    `canonical_key` field is passed through unredacted (see
    _is_safe_canonical_key). It is built only from (class,
    canonical_rule, the 16-hex HMAC credential token, repo-relative
    asset) -- it contains no raw secret by construction, and the
    16-hex token is explicitly storable (PD-11, section 4.10).
    Redacting it destroys the key: the labelled-secret pattern
    matches `secret:<rule>:<token>:<file>` (the `secret:` label plus
    the rest of the string as the "value") and rewrites every
    secret-class canonical key to `secret:***REDACTED***` on save
    (assessment JSON, cache, server import, report). Free-text fields
    (titles, descriptions, excerpts) are still redacted as before,
    and any malformed canonical_key -- or one whose asset part looks
    secret-like -- is redacted normally.

    Exception (Phase 6): a `url` field inside remediation provenance
    whose value is an allowlisted advisory URL (see
    _is_safe_provenance_url) is passed through unredacted, for the
    same reason — the generic high-entropy rule would mask the GHSA
    form. Any other `url` value is redacted normally."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_finding_dict(v) for v in obj]
    if isinstance(obj, dict):
        return {k: (v if (k == "canonical_key"
                          and isinstance(v, str) and _is_safe_canonical_key(v))
                    or (k == "url"
                        and isinstance(v, str) and _is_safe_provenance_url(v))
                    else redact_finding_dict(v))
                for k, v in obj.items()}
    return obj


def is_secret_key(name: str) -> bool:
    return bool(re.search(r"(?i)(service_role|secret|password|private[_-]?key|api[_-]?key|token)", name))

