# REDACTION — Privacy & Redaction layer (Phase 9 §7)

Vulnora is privacy-first: scanning happens locally, only findings sync to the
cloud, and a raw secret must never survive into a persisted assessment, a
cache entry, `history.json`, a report/export, a log line, or a progress
message. This document describes the redaction layer that enforces that,
what it covers, and what it cannot catch.

All code lives in `cli/vulnora_cli/privacy.py` unless noted. The public entry
points are `redact_text(text) -> str` (free text) and
`redact_finding_dict(obj)` (structured finding/assessment data, recursive).
`mask_value(value)` returns the fixed placeholder `***REDACTED***`.

## 1. Detectors

Detectors run in a fixed order inside `redact_text` (`privacy.py:487`):
protect harmless identifiers first, then redact secrets, then restore the
protected spans. Order matters — see §4.

### 1.1 Labelled keys (key name + value shape)

A value is masked when its key name looks secret-bearing, regardless of the
value's shape — including short values such as `hunter2` that no entropy
rule would catch (`privacy.py:79–125`, `407–473`).

- **Stems** (prefix-tolerant, dotted separators allowed): `supabase`,
  `service_role`, `api[_-]?key` / `apikey`, `secret`, `password` / `passwd` /
  `pwd`, `token`, `private_key`, `credential`, `access_key`, `auth[_-]?(token|
  key|header)?` / `authorization`, `bearer`, `encryption` / `signing` /
  `session key`, `cookie`, `client` / `webhook_secret`, `x-api-key`.
- **Suffix allowlist** keeps prose safe: the key may be followed only by
  `key|token|value|id|hash|access|path` (repeatable, optional plural `s`).
  So `secret-unresolved:`, `secretary:`, `tokenization:`, `author:`,
  `bypass:` do **not** match.
- **Delimiters**: `:`, `=`, `==`, `=>`, full-width `：` / `＝`; Unicode
  whitespace (NBSP, tabs) tolerated around them.
- **Quoted values** (double or single, JSON-escaped quotes tolerated) are
  masked whole, including commas/spaces/semicolons inside the quotes.
  The key may itself be quoted (JSON `"password": "…"`) or unquoted
  (`password = "…"`, `api_key: '…'`, `const token = "…"`, YAML
  `password: "…"`); the surrounding quotes and delimiter are preserved
  in both cases (H4 fix, 2026-12-02 — an unquoted key with a quoted
  short value previously leaked verbatim, see §8).
- **Unquoted values** stop at whitespace, quote, `;`, `,` or `&` (the `&`
  keeps `?token=<jwt>&state=xyz` from swallowing the next query param).
  A prose stopword guard (`the`, `a`, `this`, `following`, …) prevents
  masking ordinary sentences after a matching stem.
- **Angle-bracket placeholders** (`<paste the rotated key here>`) are
  instructions, not credentials, and survive the unquoted pass: a value
  starting with `<` whose span contains whitespace before its closing
  `>` is left alone (`_starts_with_placeholder`, `privacy.py`). A
  single-token bracketed value (`<abc123>`) has no whitespace and is
  still masked. The same rule applies to bare `key = <…>` assignments.
  Quoted placeholders (`"password": "<paste …>"`) are still masked —
  a quoted value is an assignment by construction (§8).
- **Bare `key =` assignments** (equals only, never colon) are masked, quoted
  and unquoted, with the same prose guard. Bare `key` as a *field name* is
  not secret-bearing — this protects `FindingGroup.key` and similar metadata.

### 1.2 Authorization headers (`privacy.py:179–182`)

`Authorization: Bearer|Basic|Token|Digest <token>` keeps the scheme word
and masks the token; a standalone `Bearer <token>` is masked the same way.

### 1.3 Credential-bearing URLs (`privacy.py:133–178, 190, 474–486`)

- **Userinfo**: `scheme://user:password@host` masks the password, keeps user
  and host; a lone userinfo token (≥16 chars, or JWT/high-entropy) is masked
  whole; a plain short username (e.g. `postgres`) is kept. Covers
  postgres/mysql/mongodb(+srv)/redis/amqp connection strings. Tolerates
  JSON-escaped slashes (`https:\/\/`).
- **Labelled `DATABASE_URL=…`** masks the whole value (§1.1).
- **URL path tokens**: an http(s) path segment ≥20 chars with mixed
  lower+upper+digit and no dot (e.g. a Slack webhook secret) is masked;
  query/fragment are left to the labelled pass, so `?token=` still works.
- **Query params**: handled by the labelled pass (`?token=`, `?api_key=`, …).

### 1.4 Known secret formats (`privacy.py:196–222`)

JWTs (`eyJ…` three segments), PEM blocks (`-----BEGIN … PRIVATE KEY-----`,
whole block masked; `-----BEGIN CERTIFICATE-----` is public and is **not**
masked), and provider prefixes: GitHub `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`,
`github_pat_`, OpenAI `sk-`/`sk-ant`/`sk-proj`, Stripe `sk_live_`/`rk_live_`,
Slack `xox[baprs]-`, SendGrid `SG.<22>.<43>`, Google `AIza…(35)` / `ya29.`,
npm `npm_<36>`, PyPI `pypi-AgEI…`, AWS `AKIA|ASIA|ABIA`.
Publishable keys (`pk_live_`/`pk_test_`) are explicitly **not** matched and
are guarded in the generic and base64 passes.

### 1.5 Encoded / escaped secrets (`privacy.py:240–333`)

- **Base64**: candidates ≥16 chars are decoded (standard + URL-safe); masked
  only if the decoded text is ≥8 printable ASCII chars and itself looks
  secret-like (labelled key, JWT, PEM, credential URL, auth header, known
  format). Long (≥32) base64 blobs are still masked by the generic rule
  regardless of decoded content — the decode-and-check step matters for
  16–31-char blobs. Short prose that happens to be valid base64 survives.
- **URL-encoded**: spans are unquoted and masked only if the decoded text is
  secret-like; encoded harmless paths survive.
- **JSON-escaped**: the quoted-value patterns tolerate `\"`, and credential
  URLs tolerate `\/`.

### 1.6 Generic rules (kept from Phase 5, with guards)

- `≥32`-char high-entropy tokens and `≥32`-char hex strings are masked.
  **Known trade-off**: in free text a hex secret and a content hash are
  indistinguishable, so 64-hex project ids / checksums are masked when they
  appear as bare free text. Structured paths never pass whole records
  through `redact_text` for exactly this reason (§3) — only individual
  free-text fields are redacted.
- Public-key bodies, publishable keys, and ordinary words are guarded out.

### 1.7 Structured (key-aware) redaction (`privacy.py:617–748`)

`redact_finding_dict` recurses dicts/lists. A dict key whose *name* is
secret-bearing (`is_secret_key`, `privacy.py:653`) has a non-empty string
value masked wholesale; containers under such a key recurse via
`redact_finding_dict` as a whole (so `{"credentials": {"password": …}}`
cannot leak through per-value recursion losing key context), with bare list
strings masked.

`is_secret_key` matches by whole component (split on `_`/`-`/`.` and
camelCase humps, trailing plural `s` stripped) plus longer compounds on the
squashed name (`apikey`, `accesstoken`, `clientsecret`, …). Negated names
(`not_secret`, `non_secret`, `no_…`) are excluded. `session` / `cookie`
**are** secret-bearing as field names. `bypass`, `secretary`, `tokenizer`,
`key_name` do **not** match.

**Pass-throughs** (grammar-validated; malformed values fall through to
normal redaction, fail safe):

- `canonical_key` — only if it matches the safe grammar
  (`_is_safe_canonical_key`, `privacy.py:551`).
- `credential_token` — only if it matches `^[0-9a-f]{16}$`
  (`privacy.py:634`). This is the Phase 5 HMAC token (§5).
- `key_name` — only if it matches env-var-name grammar
  `^[A-Za-z_][A-Za-z0-9_]*$` (`privacy.py:635`).
- `url` — only if it is an allowlisted osv.dev advisory URL
  (`_is_safe_provenance_url`, `privacy.py:591`).

## 2. Field coverage (Phases 5–8)

Every structured field family introduced in Phases 5–8 was audited:

| Family | Where secrets could hide | Handling |
|---|---|---|
| Scanner output (`ScannerResult.detail`, `status_string`) | free-text detail strings | Fixed strings by construction; `cache.store` / `lookup` redact `detail` (§3); crash detail redacted at `scanners.py:1405` |
| Evidence (excerpts, titles) | file excerpts, snapshot titles | `redact_finding_dict` on findings; `history._record_from_snapshot` redacts `title` (§3) |
| CVSS metadata | `cvss_*` fields, advisory URLs | Numeric/enum fields, no secret shape; osv.dev URLs pass through only if allowlisted |
| Canonical finding metadata | `canonical_key`, `credential_token`, `key_name` | Grammar-validated pass-throughs (§1.7); anything malformed is redacted |
| Remediation content | suggested patches, guidance text | Built from client-binding names / policy statements from already-redacted evidence, never from raw file values; `_secret` builder sets `suggested_patch=None`; remediation-state notes redacted in `history.save_history` |
| Risk explanations | `risk.explanation`, contributions | Quote no secrets by construction (severity/applicability/reachability/exposure labels only) |
| API responses | stored `data_json` served verbatim | Safe only via import-time redaction (§3, out-of-ownership note) |
| Reports / exports | HTML + JSON exports | `report.render_html` re-redacts before rendering (§3) |
| Snapshots / cache / history | assessment JSON, cache entries, `history.json` | Redacted at write and re-redacted on read (§3) |
| Logs / progress | progress `detail`, scan stdout/stderr tails | `__main__._cli_progress` redacts progress detail; server tails redacted (§3) |

## 3. Write paths audited

Redaction happens **before** persistence/export. Per-key redaction is used
where whole-dict redaction would destroy 64-hex `project_id` / checksums or
long paths (see §1.6 trade-off).

### 3.1 Already safe (pre-existing, verified — no change)

- `cli/vulnora_cli/store.py:52–53, 82, 105` — `save_assessment` redacts
  `scanner_status`, `findings`, `scanner_details`, `resolved`. `finding_groups`
  is **not** redacted: group keys carry only a key name + asset by
  construction (see `_is_safe_group_key`, `privacy.py:356`).
- `cli/vulnora_cli/store.py:144` — `load_assessment` re-redacts payloads on
  read (defence-in-depth for data written before Phase 9).
- `server/db.py:1470–1484` — `redact_assessment_payload` redacts
  findings/resolved/scanner_details/history_recovery on import;
  `save_assessment` (`server/db.py:1511`) stores the redacted payload.
- `server/app.py:1280, 1298` — scan stdout/stderr tails redacted before
  being stored on the job.
- `cli/vulnora_cli/__main__.py:78` — `_cli_progress` redacts progress
  `detail` before display.
- `cli/vulnora_cli/scanners.py:1405` — crash detail redacted.
- `cli/vulnora_cli/state.py` — stores content hashes only, no values.
- `cli/vulnora_cli/risk.py` — explanations quote no secrets by construction.

### 3.2 Fixed in Phase 9 (this workstream)

- `cli/vulnora_cli/report.py:385–398` (`render_html`) — was whole-dict
  `redact_finding_dict(assessment)`, which over-redacted the 64-hex
  `project_id` and long `target`/`project` paths. Now redacts per key:
  `findings`, `resolved`, `scanner_status`, `scanner_details`,
  `finding_groups`, `history_recovery` — mirroring `store.load_assessment` /
  `server/db.redact_assessment_payload`. Group keys survive via
  `_is_safe_group_key` protection.
- `cli/vulnora_cli/history.py:723–727` (`_record_from_snapshot`) — the
  free-text `title` copied from a snapshot entry is now redacted with
  `redact_text`. Closes the in-memory path for legacy / hand-crafted
  snapshots; `save_history` already re-redacts on write
  (`history.py:297–303`).
- `cli/vulnora_cli/cache.py:497–504` (`store`) — `detail` is now redacted
  before the entry is written (findings were already re-redacted).
- `cli/vulnora_cli/cache.py:447–451` (`lookup`) — `detail` is re-redacted
  on read, covering entries stored before this change and hand-crafted
  cache files.

### 3.3 Out of ownership — reported, not fixed

- `cli/vulnora_cli/__main__.py:249` (`cmd_scan`) — prints
  `r.status_string()` (which embeds `ScannerResult.detail`) to the console
  **unredacted**. The persisted copy of the same data is safe
  (`store.py:52` redacts `scanner_status` at save), and detail values are
  fixed strings by construction, but the print path itself has no redaction
  call. Integration: wrap the printed line in `redact_text` (already
  imported at `__main__.py:36`).
- `server/db.py:1470–1484` (`redact_assessment_payload`) — redacts only
  findings/resolved/scanner_details/history_recovery, **not**
  `finding_groups`, `discovery`, `summary`, `change_summary`. Safe by
  construction today (`finding_groups` are key-name + asset only), but any
  future free-text field added to those sections would bypass redaction.
- `server/db.py:1911` (`get_assessment`) and `server/db.py:2118`
  (`list_findings`) — return stored `data_json` verbatim; safe only because
  the import path redacts. No read-time re-redaction.
- `cli/vulnora_cli/store.py` — `save_assessment` does not redact
  `finding_groups` (by design, §3.1); `load_assessment` re-redacts payloads
  only.
- `history.recover_history` — preserves a corrupt `history.json` byte-for-byte
  as `history.json.corrupt.<timestamp>`. A pre-redaction-era corrupt file
  could contain raw secrets; preservation is the point of the function, so
  this is a documented limitation, not a fix.
- `server/scan_jobs.py` — contains no redaction call; it relies on the
  CLI-side redaction of progress detail (`__main__.py:78`).

## 4. What is protected from over-redaction

`redact_text` protects spans before any labelled/format pass runs, and
restores them at the end (`privacy.py:335–398`). Identifier protection runs
**first** — a canonical key such as
`service-role:<16-hex>:browser-exposed` would otherwise match the
`service_role` stem. Path protection runs **late** (after labelled/format
passes), so a path containing `password=…` is still redacted. All
protections are grammar-validated; malformed values fall through to normal
redaction (fail safe).

Protected, in order:

1. **Canonical keys** — well-formed grammar (`_is_safe_canonical_key`).
2. **Group keys** — `secret-unresolved:<env-name>:<asset>` /
   `rls:<table>:<file>`, asset must survive `redact_text` unchanged
   (`_is_safe_group_key`, `privacy.py:356`).
3. **osv.dev advisory URLs** — allowlisted provenance URLs only.
4. **Filesystem paths** — absolute with ≥2 segments; relative with ≥2
   slashes **and** a dot. A match cannot start immediately after a URL
   character (`:`, `/`, word char, `.`, `-`), so a URL's path is never
   protected as a filesystem path: a long token in a non-allowlisted
   URL is still masked by the generic rule (regression fixed in Phase 9
   review — a crafted `https://evil.example/<38-char token>` used to
   pass through redaction unchanged).

Also preserved: rule ids, versions, hashes (as structured fields, not bare
free text), `pk_live_`/`pk_test_` publishable keys, certificate blocks,
plain short usernames in URLs, and ordinary prose (§1.1 stopword guard).

## 5. HMAC secret identity (Phase 5) — audit outcome

**Preserved exactly; `cli/vulnora_cli/identity.py` was not modified.**

- `load_or_create_identity_key`: missing key → created 0600 via `O_EXCL`
  (race-safe). Corrupt key (wrong length / non-hex) → atomically regenerated
  with a warning; the old key is unrecoverable by design, so credential
  findings merged under the old key may split on the next scan. Unreadable /
  unwritable key file → ephemeral in-memory key with a warning; correlation
  is lost for that scan only.
- Rotation invalidates the cache via `identity_key_id` (SHA-256 of the key
  bytes, first 16 hex) in the cache-key material.
- `credential_token` is HMAC-SHA256(key, normalized value), first 16 hex
  only. Raw values exist only as function-local arguments and are dropped.
  No code path exposes a raw secret in a canonical ID or a public report.
- New fail-safe in `redact_finding_dict` (§1.7): `credential_token` passes
  through **only** if it matches `^[0-9a-f]{16}$`; `key_name` passes through
  **only** if it matches env-var-name grammar. Anything else is redacted
  as free text. No documented migration is needed: no existing secret
  finding identity was changed.

## 6. Fixture `.env.local` audit (§7.5)

- `fixtures/vulnerable-nextjs-supabase/.env.local` — **PLACEHOLDER, not
  real.** All four values are fake by shape/hash analysis only (values were
  never printed): the AWS key's SHA-256 prefix matches the known AWS
  documentation example key exactly; the JWTs carry only `iss` + `role`
  payload claims (no `exp`, no `sub`), the `iss` does not end
  `.supabase.co`, the URL host ref is 7 chars (real Supabase refs are 20
  chars), and the signature segments have ≤5 distinct characters
  (repeated-char dummy). Credential types present (types only): Supabase
  URL, Supabase anon JWT, Supabase service-role JWT, AWS access key ID.
  **No rotation needed. Do not modify the fixture.**
- `fixtures/clean-nextjs-supabase/.env.local` — **does not exist** (only
  `.env.example` with empty values). Nothing to audit.
- Git history: `git log -p --all` for both `.env.local` paths returned 0
  lines; no `.env.local` file ever appears in `git log --all --name-only`
  (only `.env.example` files). Both files are gitignored
  (`.gitignore:11`).
- Generated reports: 0 JWT-like strings under
  `fixtures/vulnerable-nextjs-supabase/.vulnora/` (recursive grep).

## 7. Tests

`tests/test_redaction.py` (32 tests) and
`tests/test_redaction_adversarial.py` (~20 tests), plus the 3 pre-existing
`tests/test_privacy.py` tests. Every test asserts on the **output**
(redacted text / stored data), never on configuration. Test secrets are
fake by construction (`hunter2`-style values, synthetic JWTs, the AWS
documentation example key).

Coverage: labelled short secrets; alternate field names (free text +
structured: `passwd`, `apiKey`, `auth_token`, `client_secret`,
`aws_secret_access_key`, …); `is_secret_key` positives/negatives; key-aware
masking + metadata preservation; malformed `credential_token` / `key_name`;
JWT + 13 provider formats; publishable keys surviving; PEM variants +
certificate surviving; auth headers; credential URLs (6 schemes) + query
params; quoted / JSON-escaped values; unquoted delimiter behaviour; prose
preservation; paths / advisory URLs / registry URLs / canonical + group keys
surviving; versions / rule ids; generic + hex rules; idempotency; persistence
— `save_assessment` (secret gone, 64-hex project id survives),
`load_assessment` re-redaction, cache store + lookup detail redaction,
`save_history` (findings + remediation-state note redacted, loads `ok`),
`backfill_history` title redaction, `render_html` (secret gone, target path
+ group key survive, remediation title renders); adversarial — nested JSON,
scanner messages, multiline evidence, tokens in URLs, private-key variants,
unicode/whitespace (NBSP/tab/full-width colon), base64 (labelled/JWT/PEM;
short prose survives), URL-encoded (labelled/credential-URL/JWT; encoded
path survives), JSON-escaped, exception messages, remediation snippets
(patch secret gone, remediation id + osv URL survive), report/export
round-trip, remediation-state note, mixed delimiters, semicolon/comma
quoted vs unquoted, encoded JWT in query. Two regression tests pin
fixes found by running the pre-existing suite against the new layer:
`test_crafted_url_token_is_masked_not_protected_as_path` (a
non-allowlisted URL's long path token must be masked, not shielded by
path protection) and `test_angle_bracket_placeholders_survive_unquoted`
(remediation's `<paste the rotated key here>` instruction survives;
single-token bracketed values are still masked). H4 (2026-12-02) adds
`test_redact_labelled_quoted_value_unquoted_key` (15 parametrized
labelled-quoted-value shapes with short values, plus the JSON-quoted-key
and unquoted cases still passing) and
`test_redact_labelled_quoted_value_in_finding_dict` (description +
evidence excerpt).

## 8. Limitations — what redaction cannot catch

- **Bare ≥32-hex is redacted by design** (§1.6): a hex secret and a content
  hash are indistinguishable in free text. Structured fields are safe; bare
  free-text hashes are not.
- **A bare token as a URL path segment** without mixed case + digit (e.g.
  an all-lowercase 20-char token) is not masked by the path-token detector.
- **Unquoted values containing `;` or `,`**: the tail after the delimiter
  survives, by connection-string convention (the value is assumed to end
  there). Quoted values are masked whole.
- **`\uXXXX`-escaped secrets**: a secret spelled out as Unicode escapes
  (`\u0070\u0061…`) is not decoded before matching.
- **Secrets split across fields**: a secret whose halves live in two
  separate fields (or two findings) is not recognised as one secret.
- **A lone path segment that is a dotted multi-segment path** preserving an
  embedded token: path protection keeps the path intact if it passes the
  grammar check.
- **Pre-existing stored data** written before Phase 9: re-redaction on read
  covers `load_assessment` / cache `lookup`, but raw secrets already in
  `history.json.corrupt.*` files, old server DB rows imported before
  `redact_assessment_payload` existed, or old exports on disk are not
  retroactively scrubbed.
- **`key:` (colon) headings vs `key =` assignments**: bare `key` with a
  colon is not treated as secret-bearing, to protect prose and metadata;
  only `key =` assignments are masked.
- **Quoted placeholders are still masked**: the angle-bracket
  placeholder rule (§1.1) applies only to unquoted values. A quoted
  placeholder (`"password": "<paste the rotated key here>"`) is masked
  whole, because a quoted value is an assignment by construction.
- **Corrupt-history preservation** (§3.3): `history.json.corrupt.*` files
  are kept byte-for-byte and may contain pre-redaction secrets.
- **Out-of-ownership print path** (§3.3): `__main__.py:249` prints a
  status string without redaction.

**Closed gap (H4, fixed 2026-12-02 — no longer a limitation):** a labelled
key followed by a *quoted* short value with the key itself *unquoted*
(`password = "hunter2"`, `api_key: 'abc123'`, `const token = "…"`,
`SECRET_KEY = "django-insecure-abc123"`) previously leaked verbatim into
findings, assessments, `history.json`, the server DB and exports, because
the quoted-value patterns required a quoted (JSON-style) key and the
unquoted pass matched an empty value at the leading quote. The quoted
patterns now accept an unquoted key (key closing quote optional, either
quote char), so these shapes are masked whole with quotes and delimiter
preserved. Regression: `test_redact_labelled_quoted_value_unquoted_key`
and `test_redact_labelled_quoted_value_in_finding_dict` in
`tests/test_redaction_adversarial.py`.
