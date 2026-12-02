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

Phase 9 §7 (2026-12-01) — structured redaction layer. The old layer
was one labelled-key regex plus JWT/format patterns plus a generic
high-entropy rule, applied blindly to every string. It missed:
- secret-bearing FIELD NAMES (a JSON object {"apiKey": "abc"} leaks:
  the value is short, unlabelled in the text, and no format matches);
- alternate spellings (passwd, apiKey, auth_token, client_secret,
  aws_secret_access_key, session/cookie values);
- credential-bearing URLs (userinfo, database connection strings) and
  Authorization / Bearer / Basic headers;
- quoted values (JSON `"password": "a, b"`, JSON-escaped
  `\"password\": \"...\"`) — the old value class stopped at the first
  comma/quote, so quoted secrets with spaces or commas leaked their tail;
- encoded secrets (base64 of a labelled secret, URL-encoded
  `password%3D...`), and secrets in multiline evidence / PEM blocks
  (PEM was covered; the surrounding text was not re-checked);
- and it OVER-redacted: long filesystem paths and advisory URLs were
  destroyed by the generic high-entropy rule (see store.py /
  server/db.py comments about whole-dict redaction).

The layer below therefore works on three levels:
1. `redact_text` — value-shape detectors on free text (labelled keys
   with prefix/suffix-tolerant matching, quoted values, auth headers,
   URL userinfo, known secret formats, base64/URL-encoded secrets,
   generic high-entropy tokens), with Vulnora-constructed identifiers
   (canonical keys, group keys, osv.dev advisory URLs) and filesystem
   paths protected from the generic rule so they survive verbatim.
2. `redact_finding_dict` — KEY-AWARE structured redaction: a dict key
   whose name is secret-bearing (see `is_secret_key`) has its string
   value masked wholesale, however short or oddly shaped the value
   is; containers under such a key are recursed. Safe pass-throughs
   (canonical_key, credential_token, key_name, advisory URLs) are
   preserved exactly, with fail-safe grammar checks.
3. Call-site discipline (unchanged architecture): redaction is applied
   to payloads only — findings / resolved / scanner_status /
   scanner_details / history findings — never to whole-assessment
   headers, because whole-dict redaction destroys the 64-hex
   project_id and long paths. See docs/REDACTION.md for the full
   field coverage, the audited write paths, and what redaction
   cannot catch.
"""
from __future__ import annotations

import base64
import binascii
import re
import urllib.parse

MASK = "***REDACTED***"

# ---------------------------------------------------------------------------
# Labelled secret keys (free text)
# ---------------------------------------------------------------------------
# A label is: an optional same-token prefix (e.g. "client_", "aws_",
# "NEXT_PUBLIC_SUPABASE_"), a secret STEM, an optional run of suffix
# words drawn from a small allowlist (key/token/value/id/hash/access/
# path), and an optional plural "s" — then a delimiter (:, =, ==, =>,
# or the full-width forms) and the value. The suffix allowlist is what
# keeps prose safe: "secret-unresolved:..." (suffix "unresolved" is not
# allowed) and "secretary:" / "tokenization:" / "author:" do NOT match,
# while "secret_access_key=", "api_key_id=", "auth_token=",
# "aws_secret_access_key=" DO. Bare "pass" and bare "auth" are NOT
# stems in free text ("bypass:", "author:" must survive); "password",
# "passwd", "pwd", "auth_token"/"auth_key" are.
_LABEL_STEMS = (
    r"supabase[._-]?service[._-]?role|service[._-]?role",
    r"api[._-]?key|apikey",
    r"secret",
    r"password|passwd|pwd",
    r"token",
    r"private[._-]?key",
    r"credential",
    r"access[._-]?key",
    r"auth[._-]?(?:token|key|header)?|authorization",
    r"bearer",
    r"encryption[._-]?key|signing[._-]?key|session[._-]?(?:id|token|key)?|cookie",
    r"client[._-]?secret|webhook[._-]?secret",
    r"x-api-key",
)
_LABEL_SUFFIX = r"(?:[._-]?(?:key|token|value|id|hash|access|path))*s?"
_LABEL_KEY_SRC = (
    r"[A-Za-z0-9_.\-]*?(?:" + "|".join(_LABEL_STEMS) + r")"
    + _LABEL_SUFFIX
)
_WS = r"[ \t\u00a0\u2000-\u200a]*"
_DELIM = r"[:=：＝]{1,2}>?"
_LABEL_KEY_RE = re.compile(
    r"(?i)" + _LABEL_KEY_SRC + _WS + _DELIM + _WS, re.IGNORECASE)
# Quoted value after a label: the key itself may be quoted (JSON) and
# the quotes may be backslash-escaped (JSON-escaped text). Two patterns
# (double / single quotes) because the closing quote must match.
# H4 (2026-12-02): the key's closing quote is OPTIONAL — the old
# patterns required it, so an UNQUOTED key with a quoted value
# (`password = "hunter2"`, `api_key: 'abc123'`, `const token = "…"`)
# matched nothing in this pass, and the unquoted pass then saw a
# leading quote and matched an empty value. Short/low-entropy secrets
# in that shape leaked verbatim. The closing quote may be " or '
# regardless of the value's quote (mixed `'key': "value"` JSON), and
# the key's OPENING quote needs no handling: the match starts at the
# label itself, so a leading quote stays in the text untouched and the
# rendered form matches the JSON-quoted-key case
# (`{"password": "***REDACTED***"}` — quotes and delimiter preserved).
_LABEL_QUOTED_DQ_RE = re.compile(
    r"(?i)(" + _LABEL_KEY_SRC + r")" + _WS + r"(?:\\?[\"'])?"
    + _WS + _DELIM + _WS + r"\\?\""
    + r"((?:\\.|[^\"\\])+)" + r"\\?\"")
_LABEL_QUOTED_SQ_RE = re.compile(
    r"(?i)(" + _LABEL_KEY_SRC + r")" + _WS + r"(?:\\?[\"'])?"
    + _WS + _DELIM + _WS + r"\\?\'"
    + r"((?:\\.|[^'\\])+)" + r"\\?'")

# Bare `key =` assignments (equals only, never colon): `const key =
# '...'` / `KEY='...'` in code is the classic hardcoded-secret shape,
# while `key:` headings and JSON `"key":` are metadata (a field name,
# a group key) and must survive — so bare "key" is NOT a labelled
# stem above, and is handled here only with "=". Word boundaries keep
# "monkey" / "keyboard" / "ANON_KEY" out.
_KEY_EQ_QUOTED_DQ_RE = re.compile(
    r"(?i)(\bkey\b[ \t]*=[ \t]*\\?\")((?:\\.|[^\"\\])+)\\?\"")
_KEY_EQ_QUOTED_SQ_RE = re.compile(
    r"(?i)(\bkey\b[ \t]*=[ \t]*\\?\')((?:\\.|[^'\\])+)\\?'")
_KEY_EQ_UNQUOTED_RE = re.compile(
    r"(?i)(\bkey\b[ \t]*=[ \t]*)([^\s'\";&,]+)")

# A bare high-entropy token as a lone URL path segment (e.g. a Slack
# webhook secret): >=20 chars, lower + upper + digit, no dot (a dotted
# segment is a filename/version and survives). A lowercase-only or
# hex-only segment is left alone — it is more likely a build hash or a
# slug than a credential.
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


def _is_url_token_segment(seg: str) -> bool:
    if len(seg) < 20 or "." in seg:
        return False
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", seg):
        return False
    return (any(c.islower() for c in seg)
            and any(c.isupper() for c in seg)
            and any(c.isdigit() for c in seg))


def _redact_url_path_tokens(text: str) -> str:
    """Mask token-like path segments of http(s) URLs. Query strings
    and fragments are left untouched (the labelled pass handles
    ?token= / ?api_key=); osv.dev advisory URLs are already protected
    placeholders by the time this runs."""
    def _url_repl(m: re.Match) -> str:
        url = m.group(0)
        trail = ""
        while url and url[-1] in ".,;:!?)]}":
            trail = url[-1] + trail
            url = url[:-1]
        if "://" not in url or "/" not in url.split("://", 1)[1]:
            return m.group(0)
        scheme, rest = url.split("://", 1)
        host, path = rest.split("/", 1)
        changed = False
        new_segments: list[str] = []
        for seg in path.split("/"):
            core, suffix = seg, ""
            for sep in ("?", "#"):
                if sep in core:
                    core, suffix = core.split(sep, 1)
                    suffix = sep + suffix
                    break
            if _is_url_token_segment(core):
                new_segments.append(MASK + suffix)
                changed = True
            else:
                new_segments.append(seg)
        if not changed:
            return m.group(0)
        return f"{scheme}://{host}/" + "/".join(new_segments) + trail
    return _URL_RE.sub(_url_repl, text)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization" + _WS + r"[:=]" + _WS
    + r"(?:bearer|basic|token|digest)[ \t]+)([^\s'\";,]+)")
_BEARER_RE = re.compile(
    r"(?i)\b(bearer[ \t]+)([A-Za-z0-9_\-\.~+/=]{8,})")

# Credential-bearing URLs: scheme://[user[:password]@]host...
# The password after the colon is masked; a lone userinfo token
# (>=16 chars, or JWT/high-entropy shaped) is masked whole; a plain
# short username (e.g. "postgres") is kept — it is not a secret.
# Backslash-escaped slashes (JSON-escaped URLs) are tolerated.
_URL_USERINFO_RE = re.compile(
    r"(?i)([A-Za-z][A-Za-z0-9+.\-]*:(?:\\?/){2})([^\s/'\"<>\\]+)@")

# ---------------------------------------------------------------------------
# Known secret formats (value shape, no label needed)
# ---------------------------------------------------------------------------
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.S)
_FORMAT_PATTERNS = [
    _JWT_RE,
    re.compile(r"(?i)sk-(?:ant|proj)-[A-Za-z0-9_-]{8,}"),  # Anthropic / OpenAI project keys
    re.compile(r"(?i)(?:sk|rk)_live_[A-Za-z0-9]{16,}"),  # Stripe secret / restricted keys (publishable pk_ keys are public by design and are NOT matched)
    re.compile(r"(?i)(sk-[A-Za-z0-9]{8,})"),
    re.compile(r"(?i)(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),  # GitHub personal / OAuth / user-to-server / server-to-server / refresh tokens
    re.compile(r"(?i)github_pat_[A-Za-z0-9_]{22,}"),  # GitHub fine-grained PAT
    re.compile(r"(?i)((?:AKIA|ASIA|ABIA)[0-9A-Z]{16})"),  # AWS access key ids
    re.compile(r"(?i)xox[baprs]-[A-Za-z0-9-]{10,}"),  # Slack tokens
    re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),  # SendGrid API keys
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),  # Google API keys
    re.compile(r"ya29\.[A-Za-z0-9_\-]{10,}"),  # Google OAuth access tokens
    re.compile(r"npm_[A-Za-z0-9]{36}"),  # npm access tokens
    re.compile(r"pypi-AgEI[A-Za-z0-9_\-]{10,}"),  # PyPI API tokens
    _PEM_RE,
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
    return MASK


def _looks_secret_like(text: str) -> bool:
    """True when `text` itself contains a secret indicator (labelled
    assignment, JWT, PEM block, credential URL, auth header, or a known
    secret format). Used to judge DECODED content: a base64 / URL-encoded
    blob is only redacted when what it decodes to is secret-like, so
    ordinary encoded data (images, hashes, prose) survives."""
    if not text:
        return False
    if _LABEL_KEY_RE.search(text):
        return True
    if _AUTH_HEADER_RE.search(text) or _BEARER_RE.search(text):
        return True
    if _JWT_RE.search(text) or _PEM_RE.search(text):
        return True
    if _URL_USERINFO_RE.search(text):
        return True
    return any(p.search(text) for p in _FORMAT_PATTERNS)


# ---------------------------------------------------------------------------
# Encoded secrets: base64 / URL-encoded
# ---------------------------------------------------------------------------
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/\-_]{16,}={0,2}")
# "/" is in the class deliberately: quote() leaves "/" unencoded by
# default, so an encoded credential URL arrives as
# "https%3A//user%3Apass%40host/db" — without "/" the span would split
# at the slashes and the userinfo would never be seen whole.
_URLENCODED_CANDIDATE_RE = re.compile(r"[A-Za-z0-9%._~\-/]{16,}")


def _decoded_secret_like(token: str) -> bool:
    """True when `token` base64-decodes (standard or URL-safe alphabet)
    to >=8 printable ASCII chars that are themselves secret-like. The
    decoded-content gate is what keeps this from masking every long
    base64 blob: a hash, an image fragment, or encoded prose decodes to
    something with no secret indicator and is left alone."""
    core = token.rstrip("=")
    if len(core) < 16 or len(core) % 4 == 1:
        return False
    if re.search(r"[^A-Za-z0-9+/\-_]", core):
        return False
    padded = core + "=" * (-len(core) % 4)
    try:
        raw = base64.b64decode(
            padded.translate(str.maketrans("-_", "+/")), validate=True)
    except (binascii.Error, ValueError):
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if len(text) < 8:
        return False
    if not all(32 <= ord(c) < 127 or c in "\t\r\n" for c in text):
        return False
    return _looks_secret_like(text)


def _redact_base64(text: str) -> str:
    def _repl(m: re.Match) -> str:
        tok = m.group(0)
        if tok.startswith(("pk_live_", "pk_test_")):
            return tok  # Stripe publishable keys are public by design
        return MASK if _decoded_secret_like(tok) else tok
    return _B64_CANDIDATE_RE.sub(_repl, text)


def _redact_urlencoded(text: str) -> str:
    def _repl(m: re.Match) -> str:
        span = m.group(0)
        if "%" not in span or not re.search(r"%[0-9A-Fa-f]{2}", span):
            return span
        try:
            decoded = urllib.parse.unquote(span)
        except Exception:
            return span
        if decoded == span:
            return span
        return MASK if _looks_secret_like(decoded) else span
    return _URLENCODED_CANDIDATE_RE.sub(_repl, text)


# ---------------------------------------------------------------------------
# Protected spans: Vulnora-constructed identifiers and filesystem paths
# ---------------------------------------------------------------------------
# These are masked by NO detector: they are identifiers Vulnora itself
# built (the 16-hex HMAC token inside a canonical key is explicitly
# storable, PD-11 §4.10), or public advisory URLs, or paths — and the
# generic high-entropy rule would otherwise destroy them. Identifier
# protection runs FIRST (a canonical key must survive the labelled pass
# too — "service-role:<16-hex>:browser-exposed" matches the labelled
# "service_role" stem); path protection runs only after the
# labelled/format passes (a path containing "password=..." is
# suspicious and must still be redacted). Placeholders use NUL bytes,
# which no detector pattern matches.
_CANONICAL_TEXT_RE = re.compile(
    r"(?:service-role:[0-9a-f]{16}:browser-exposed"
    r"|secret:[A-Za-z0-9_.\-]+:[0-9a-f]{16}:[^\s'\";,]+"
    r"|cve:\{[A-Za-z0-9,\-]+\}:[^\s'\";,]*)")
_GROUP_KEY_TEXT_RE = re.compile(
    r"(?:secret-unresolved:[A-Za-z0-9_]+:[^\s'\";,]+"
    r"|rls:[A-Za-z0-9_]+:[^\s'\";,]+)")
_OSV_URL_TEXT_RE = re.compile(
    r"https://osv\.dev/vulnerability/"
    r"(?:CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b")
# Absolute paths (>=2 segments) and relative paths (>=2 slashes AND a
# dot, i.e. a file with an extension). The negative lookbehind keeps
# URL paths out: in "https://evil.example/<token>" the slashes are
# preceded by ":" / "/" / word characters, so the URL's path is NOT
# protected as a filesystem path and a long token in it is still
# masked by the generic rule (a crafted non-allowlisted URL must never
# pass through redaction — test_crafted_provenance_url). A bare
# high-entropy token used as a lone URL path segment is NOT protected
# by this — it is still masked by the generic rule — but a token
# embedded as one segment of a dotted multi-segment path IS preserved:
# that is the documented trade-off for not destroying every long path
# (see docs/REDACTION.md).
_PATH_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-:/])/(?:[A-Za-z0-9_.\-]+/)+[A-Za-z0-9_.\-]*"
    r"|(?<![A-Za-z0-9_.\-:/])(?:[A-Za-z0-9_.\-]+/){2,}[A-Za-z0-9_.\-]*\.[A-Za-z0-9_.\-]*")


def _is_safe_group_key(value: str) -> bool:
    """True only for a well-formed Vulnora finding-group key whose
    parts carry no secret-like text: `secret-unresolved:<env-var
    name>:<repo-relative asset>` or `rls:<table>:<repo-relative
    file>`. The name/table must match identifier grammar and the asset
    must survive redact_text unchanged (a crafted filename containing
    secret-like text fails safe to normal redaction)."""
    if not isinstance(value, str):
        return False
    parts = value.split(":")
    if len(parts) != 3:
        return False
    if value.startswith("secret-unresolved:"):
        return bool(_KEY_NAME_RE.match(parts[1])) \
            and redact_text(parts[2]) == parts[2]
    if value.startswith("rls:"):
        return bool(re.fullmatch(r"[A-Za-z0-9_]+", parts[1])) \
            and redact_text(parts[2]) == parts[2]
    return False


def _protect_spans(text: str, spans: list[str],
                   protections: list[tuple]) -> str:
    """Apply (pattern, validator-or-None) protections, replacing each
    accepted match with a placeholder recorded in `spans`. A match
    whose validator rejects it is left in place for normal redaction
    (fail safe). Placeholders are indexed into the shared `spans`
    list so identifiers and paths can be protected in separate passes
    and restored together."""
    def _placeholder(value: str) -> str:
        spans.append(value)
        return f"\x00VULNORA-PROTECT-{len(spans) - 1}\x00"

    for pattern, validator in protections:
        def _repl(m: re.Match, _v=validator) -> str:
            if _v is not None and not _v(m.group(0)):
                return m.group(0)
            return _placeholder(m.group(0))
        text = pattern.sub(_repl, text)
    return text


def _restore(text: str, spans: list[str]) -> str:
    for i, value in enumerate(spans):
        text = text.replace(f"\x00VULNORA-PROTECT-{i}\x00", value)
    return text


# ---------------------------------------------------------------------------
# redact_text — the free-text entry point
# ---------------------------------------------------------------------------
def _redact_labelled_quoted(text: str) -> str:
    # The replacement needs offsets relative to the match, so do it
    # with a closure over the match object.
    def _sub(pattern: re.Pattern, s: str) -> str:
        def _r(m: re.Match) -> str:
            val_start, val_end = m.span(2)
            g0 = m.group(0)
            return g0[:val_start - m.start()] + MASK + g0[val_end - m.start():]
        return pattern.sub(_r, s)

    text = _sub(_LABEL_QUOTED_DQ_RE, text)
    text = _sub(_LABEL_QUOTED_SQ_RE, text)
    text = _sub(_KEY_EQ_QUOTED_DQ_RE, text)
    text = _sub(_KEY_EQ_QUOTED_SQ_RE, text)
    return text


# Unquoted values that are plain prose, not a secret: "secret: the
# following ..." is a heading, not an assignment. Only the unquoted
# pass uses this guard — a QUOTED value is an assignment by
# construction ("password": "the" is a (terrible) password, and stays
# masked).
_UNQUOTED_PROSE_WORDS = frozenset({
    "the", "a", "an", "this", "that", "these", "those", "is", "are",
    "was", "were", "it", "its", "of", "for", "to", "in", "on", "and",
    "or", "with", "by", "from", "as", "at", "be", "not", "no", "see",
    "note", "following", "below", "above",
})

_PLACEHOLDER_RE = re.compile(r"<[^>]*\s[^>]*>")


def _starts_with_placeholder(rest: str) -> bool:
    """True when `rest` starts with an angle-bracket placeholder
    ("<paste the rotated key here>") — an instruction, not a
    credential. Remediation guidance uses this form
    ("SUPABASE_SERVICE_ROLE_KEY=<paste the rotated key here>") and
    masking only its first whitespace-delimited token ("<paste")
    corrupts the instruction while leaking the rest. A single-token
    bracketed value ("<abc123>") has no whitespace before its closing
    ">" and is NOT a placeholder — it is still masked."""
    if not rest.startswith("<"):
        return False
    return _PLACEHOLDER_RE.match(rest) is not None


def _redact_labelled_unquoted(text: str) -> str:
    # sub with a function that peeks ahead cannot easily consume the
    # value, so implement the unquoted pass as a manual scan.
    out: list[str] = []
    pos = 0
    for m in _LABEL_KEY_RE.finditer(text):
        out.append(text[pos:m.end()])
        rest = text[m.end():]
        # "&" ends an unquoted value (a query separator): without it,
        # masking "?token=<jwt>" would swallow the rest of the query
        # string ("&state=xyz" is harmless and must survive).
        vm = re.match(r"[^\s'\";&,]+", rest)
        if vm and vm.group(0).lower() in ("bearer", "basic", "token", "digest"):
            # "Authorization: Bearer <tok>": the auth-header pass above
            # already masked the token; the scheme word itself is not a
            # secret and must survive (masking "Bearer" would also hide
            # which scheme was used).
            pos = m.end()
        elif vm and vm.group(0).lower().rstrip(".:") in _UNQUOTED_PROSE_WORDS:
            # Prose heading ("secret: the ..."), not an assignment.
            pos = m.end()
        elif vm and _starts_with_placeholder(rest):
            # Angle-bracket placeholder ("<paste the rotated key
            # here>") — an instruction, not a credential.
            pos = m.end()
        elif vm:
            out.append(MASK)
            pos = m.end() + vm.end()
        else:
            pos = m.end()
    out.append(text[pos:])
    joined = "".join(out)
    # Bare `key = value` (equals only — see _KEY_EQ_UNQUOTED_RE).
    # Prose ("key = the value") is left alone, like the labelled pass.
    def _key_eq_repl(m: re.Match) -> str:
        if _starts_with_placeholder(m.string[m.start(2):]):
            # "key = <paste the rotated key here>" — an instruction,
            # not a credential (same placeholder rule as above).
            return m.group(0)
        if m.group(2).lower().rstrip(".:") in _UNQUOTED_PROSE_WORDS:
            return m.group(0)
        return m.group(1) + MASK
    return _KEY_EQ_UNQUOTED_RE.sub(_key_eq_repl, joined)


def _redact_url_userinfo(text: str) -> str:
    def _repl(m: re.Match) -> str:
        scheme, userinfo = m.group(1), m.group(2)
        if ":" in userinfo:
            user, _pwd = userinfo.split(":", 1)
            return f"{scheme}{user}:{MASK}@"
        if len(userinfo) >= 16 or _JWT_RE.search(userinfo) \
                or _is_high_entropy(userinfo):
            return f"{scheme}{MASK}@"
        return m.group(0)
    return _URL_USERINFO_RE.sub(_repl, text)


def redact_text(text: str) -> str:
    """Replace secret values with a masked form. Idempotent.

    Order matters: PEM blocks first; Vulnora-constructed identifiers
    (canonical keys, group keys, osv.dev advisory URLs) are protected
    before any labelled pass — "service-role:<16-hex>:browser-exposed"
    would otherwise match the labelled "service_role" stem. Then
    quoted labelled values (a quoted value may contain commas/spaces
    the unquoted rule would stop at); auth headers before the generic
    labelled pass (so the scheme survives); URL userinfo before the
    generic pass (so the host survives); known formats; and only then
    path protection plus the encoded/generic passes (a path containing
    "password=..." is suspicious and must still be redacted, so paths
    are protected late)."""
    if not text:
        return text
    out = text
    spans: list[str] = []
    # PEM blocks (multiline): mask the whole block, headers included.
    out = _PEM_RE.sub(lambda m: MASK, out)
    # Vulnora-constructed identifiers: protected before any labelled
    # pass (see _protect_spans). Malformed ones fail safe to redaction.
    out = _protect_spans(out, spans, [
        (_CANONICAL_TEXT_RE, _is_safe_canonical_key),
        (_GROUP_KEY_TEXT_RE, _is_safe_group_key),
        (_OSV_URL_TEXT_RE, None),
    ])
    # Labelled values in quotes (JSON, JSON-escaped, single-quoted).
    out = _redact_labelled_quoted(out)
    # Authorization / Bearer / Basic headers (scheme kept, token masked).
    out = _AUTH_HEADER_RE.sub(lambda m: m.group(1) + MASK, out)
    out = _BEARER_RE.sub(lambda m: m.group(1) + MASK, out)
    # Credential-bearing URLs (userinfo / connection strings).
    out = _redact_url_userinfo(out)
    # Token-like path segments of http(s) URLs (e.g. webhook secrets).
    out = _redact_url_path_tokens(out)
    # Labelled values, unquoted.
    out = _redact_labelled_unquoted(out)
    # Known secret formats (JWT, provider keys, ...).
    for pat in _FORMAT_PATTERNS:
        if pat is _PEM_RE:
            continue  # already handled above
        out = pat.sub(lambda m: MASK, out)
    # Protect filesystem paths from the passes below, which cannot
    # tell a long path from a long token.
    out = _protect_spans(out, spans, [(_PATH_TEXT_RE, None)])
    # Encoded secrets (decoded content must itself be secret-like).
    out = _redact_base64(out)
    out = _redact_urlencoded(out)
    # Bare high-entropy / hex tokens (>=32 chars). Stripe publishable
    # keys (pk_live_/pk_test_) are public by design and survive.
    out = _HEX_TOKEN.sub(lambda m: MASK, out)
    out = _GENERIC_TOKEN.sub(
        lambda m: MASK if _is_high_entropy(m.group(0))
        and not m.group(0).startswith(("pk_live_", "pk_test_"))
        else m.group(0), out)
    return _restore(out, spans)


def redact_secret_value(value: str) -> str:
    """For Gitleaks-style findings: never keep the raw secret."""
    return mask_value(value.strip()) if value else MASK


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


# ---------------------------------------------------------------------------
# Structured (key-aware) redaction
# ---------------------------------------------------------------------------
# Field-name components that mark a key secret-bearing. Matching is by
# whole component (split on _/- and camelCase humps, with a trailing
# plural "s" stripped), plus longer compounds matched on the squashed
# name — so "bypass", "secretary", "tokenizer" and "key_name" do NOT
# match, while "passwd", "apiKey", "auth_token", "client_secret",
# "aws_secret_access_key", "access_token", "refresh_token",
# "session_key", "encryption_key", "credentials" DO.
_SECRET_NAME_COMPONENTS = frozenset({
    "secret", "passwd", "password", "pwd", "pass", "token", "auth",
    "authorization", "bearer", "credential", "credentials",
    "session", "cookie",
})
_SECRET_NAME_COMPOUNDS = (
    "apikey", "accesstoken", "refreshtoken", "clientsecret",
    "privatekey", "accesskey", "encryptionkey", "signingkey",
    "sessionkey", "webhooksecret", "secretaccesskey", "authkey",
    "authtoken", "sessionid",
)
# Fields that are NEVER masked by key name, even though the name looks
# secret-bearing: credential_token is the 16-hex HMAC identity token
# (PD-11 §4.10 — explicitly storable, never a raw secret) and key_name
# is the secret's NAME (metadata), not its value. Both are still
# grammar-checked: a value that does not match the expected shape is
# redacted as free text instead of passed through (fail safe).
_CREDENTIAL_TOKEN_RE = re.compile(r"^[0-9a-f]{16}$")
_KEY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _split_key_name(name: str) -> list[str]:
    parts = re.split(r"[._-]+", name)
    out: list[str] = []
    for part in parts:
        out.extend(re.findall(
            r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", part))
    normed: list[str] = []
    for comp in out:
        comp = comp.lower()
        if len(comp) > 3 and comp.endswith("s") and not comp.endswith("ss"):
            comp = comp[:-1]
        normed.append(comp)
    return normed


def is_secret_key(name: str) -> bool:
    """True when a (field/variable) NAME is secret-bearing: it names a
    credential value rather than metadata about one. Used by
    redact_finding_dict for key-aware masking. Bare "key" and
    "key_name" are NOT secret-bearing (a key NAME is metadata);
    "credential_token" IS secret-bearing by name, but
    redact_finding_dict exempts that exact field because its value is
    the HMAC identity token, not a raw secret (see below)."""
    if not isinstance(name, str) or not name:
        return False
    comps = _split_key_name(name)
    # Negated names ("not_secret", "non_secret") describe metadata
    # about secrecy, not a credential value.
    if comps and comps[0] in ("not", "non", "no"):
        return False
    if any(c in _SECRET_NAME_COMPONENTS for c in comps):
        return True
    squashed = re.sub(r"[_-]+", "", name.lower())
    return any(c in squashed for c in _SECRET_NAME_COMPOUNDS)


def _redact_secret_container(value):
    """Redact a dict/list held under a secret-bearing key: dicts go
    through redact_finding_dict whole (so each child key is judged on
    its own name — recursing per-value would lose the key context and
    leak e.g. {"credentials": {"password": "hunter2"}}); bare strings
    in a list are masked wholesale — a list under e.g. "api_keys"
    holds credential material, and a bare value there has no label
    for redact_text to catch."""
    if isinstance(value, dict):
        return redact_finding_dict(value)
    if isinstance(value, list):
        return [_redact_secret_container(v) if isinstance(v, (dict, list))
                else (MASK if isinstance(v, str) and v else v)
                for v in value]
    return value


def redact_finding_dict(obj):
    """Defence-in-depth: recursively redact every string in a finding /
    assessment dict before storage or display. Idempotent.

    Key-aware (Phase 9 §7): a dict key whose name is secret-bearing
    (is_secret_key) has a non-empty string value masked wholesale —
    however short or oddly shaped the value is — and a container value
    is recursed with bare list strings masked. Free-text values are
    redacted with redact_text as before.

    Pass-throughs (all fail-safe, grammar-checked):
    - `canonical_key`: a well-formed structured key
      (_is_safe_canonical_key) — it contains no raw secret by
      construction, and redacting it destroys the key (F-R1).
    - `credential_token`: a 16-hex HMAC token (PD-11 §4.10) — the
      credential identity, never a raw secret. Any other shape is
      redacted as free text instead.
    - `key_name`: an env-var-style name (metadata, not a value). Any
      other shape is redacted as free text instead.
    - `url` inside remediation provenance: an allowlisted advisory URL
      (_is_safe_provenance_url). Any other `url` value is redacted
      normally.
    Free-text fields (titles, descriptions, excerpts) are still
    redacted as before, and any malformed pass-through candidate is
    redacted normally."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_finding_dict(v) for v in obj]
    if isinstance(obj, dict):
        out: dict = {}
        for k, v in obj.items():
            if k == "canonical_key" and isinstance(v, str) \
                    and _is_safe_canonical_key(v):
                out[k] = v
                continue
            if k == "url" and isinstance(v, str) \
                    and _is_safe_provenance_url(v):
                out[k] = v
                continue
            if k == "credential_token" and isinstance(v, str):
                out[k] = v if _CREDENTIAL_TOKEN_RE.match(v) \
                    else redact_text(v)
                continue
            if k == "key_name" and isinstance(v, str):
                out[k] = v if _KEY_NAME_RE.match(v) else redact_text(v)
                continue
            if is_secret_key(k):
                if isinstance(v, str):
                    out[k] = MASK if v else v
                elif isinstance(v, (dict, list)):
                    out[k] = _redact_secret_container(v)
                else:
                    out[k] = v
                continue
            out[k] = redact_finding_dict(v)
        return out
    return obj
