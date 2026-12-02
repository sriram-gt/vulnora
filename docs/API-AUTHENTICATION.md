# API Authentication (Phase 9 §5)

The Vulnora server binds loopback only (`127.0.0.1`, `vulnora serve` has
no `--host` option) and that binding is the first layer of defence. This
document describes the second layer: token authentication for the
FastAPI service. Implementation: `server/auth.py`, enforced in
`server/app.py`. Tests: `tests/test_auth.py` (28 tests).

## Decision: long-lived token + short-lived browser session

The token is **long-lived with no expiry by default**, with explicit
rotation and revocation. Rationale:

- This is a local, single-user prototype. The realistic attacker is
  another process on the same machine or a malicious website the user
  visits while the server runs. A token that expires every hour does
  not shrink either threat: both attackers, if they can steal the
  token at all, can use it immediately.
- Expiry would add re-auth friction (and a new failure mode: the
  dashboard going dead mid-review) without a matching security gain.
- What *does* bound the risk: the token is 256-bit (un-guessable),
  stored hashed, never leaves the machine (loopback-only server),
  never lives in the browser, and can be rotated/revoked in one call.

Expiry is still supported: a token record may carry `expires_at`
(`auth.create_token(expires_in_seconds=...)`), and an expired token
fails closed. Operators who want rotation-on-a-schedule can rotate
via the endpoint or a cron that restarts the server with a fresh env
token. Session expiry (12 h) exists for the *browser* session, where
a stolen cookie is a realistic, time-bounded risk.

## Token format, storage, lifecycle

| Aspect | Choice |
|---|---|
| Format | `vulnora_` + `secrets.token_urlsafe(32)` — 256-bit entropy, URL-safe, recognisable in logs without being confused with other secrets |
| Storage | SHA-256 hash only, in `server/data/auth.json` (git-ignored via `server/data/`), written atomically (temp file + `os.replace`), file mode `0600`, directory `0700` |
| First run | On server startup (FastAPI lifespan), if no valid token exists, one is minted and the plaintext is printed **once** to stdout. It is never written anywhere else and never logged again |
| Env override | `VULNORA_API_TOKEN`, when set, is authoritative: the file is not consulted. The value is only ever compared in memory, never written to disk by this module. Use it for operator-managed secrets and tests |
| Verification | `hmac.compare_digest` against the stored hash (or the env value). Revoked, expired, absent, or malformed tokens fail closed as "invalid" |
| Rotation | `POST /api/auth/rotate` (authenticated). New token returned **once** in the response; the old token stops working immediately and all dashboard sessions are revoked. Env-managed tokens return 409 `token_env_managed` — rotate by changing the env value and restarting |
| Revocation | `POST /api/auth/revoke` (authenticated). The token and all sessions are revoked. Recovery: restart the server — with no valid token it mints a fresh one and prints it once — or set `VULNORA_API_TOKEN` and restart |
| Test override | `VULNORA_AUTH_FILE` points the file elsewhere (tests use a temp file) |

The token is **never** logged in plaintext, never put in a URL (a
`?token=` query does not authenticate, by design), and never echoed
in an error message.

## Two authentication mechanisms

### 1. Bearer token — CLI and API clients

```
Authorization: Bearer vulnora_<256-bit token>
```

- Used by the CLI and any direct API client. No CSRF check is needed:
  the `Authorization` header cannot be set by a simple cross-origin
  request, and CORS (below) denies the preflight to any origin that is
  not the dashboard dev origin.
- If an `Authorization` header is present it is the *whole* answer: a
  bad bearer token is 401 even if a valid session cookie is also
  present. There is no fallback that could mask a leaked-token probe.

**CLI contract** (for the CLI integration step — the CLI does not yet
call the server): the operator provides the token via the
`VULNORA_API_TOKEN` environment variable (same value the server
prints once at first run), and the CLI sends
`Authorization: Bearer <token>` on every request.
`auth.auth_headers_from_env()` builds exactly that header and raises
if the variable is unset. The CLI must never store the token in a
project file, never print it, and never pass it on a command line
that lands in shell history — env var or a 0600 file under
`~/.vulnora/` only.

### 2. Session cookie + CSRF token — dashboard (browser)

```
POST /api/auth/login   {"token": "vulnora_..."}
→ 200 {"csrf_token": "...", "expires_at": "..."}
  + Set-Cookie: vulnora_session=<id>; HttpOnly; SameSite=Lax; Path=/api; Max-Age=43200
```

- The bearer token is exchanged **once** at login and never stored in
  the browser. The session id is a separate 256-bit random value; only
  its SHA-256 is stored server-side (in-memory dict). Sessions expire
  after 12 h and are revoked on logout, rotation, revocation, and
  server shutdown.
- The dashboard keeps `csrf_token` **in memory** (never
  `localStorage` — a long-lived secret in `localStorage` is readable
  by any script running on the dashboard origin) and sends it as
  `X-Vulnora-CSRF` on every state-changing (non-GET) request.
- `Secure` is intentionally **false**: the prototype serves plain HTTP
  on loopback and a `Secure` cookie would never be sent. The cookie is
  `HttpOnly` + `SameSite=Lax` + `Path=/api`, and the server binds
  `127.0.0.1` only, so the cookie never leaves the machine. If the
  server is ever served over HTTPS, set `secure=True`.
- Session expiry behaviour: an expired/unknown session is
  `401 {"detail": "session invalid or expired; log in again"}`. The
  dashboard must treat that as "show the login prompt", not as a
  generic error, and must discard its CSRF token.

## Endpoints

| Endpoint | Auth | Notes |
|---|---|---|
| `GET /api/health` | Public | Liveness only: no data, no state change |
| `GET /api/auth/status` | Public | `{"auth_configured": bool}` — the dashboard uses it only to decide whether to show a login prompt. It answers nothing about the token |
| `POST /api/auth/login` | Public (rate-limited) | `{"token": "..."}` → session cookie + `{"csrf_token", "expires_at"}`. Wrong token: generic 401. 10 failed logins / 60 s → 429 with `Retry-After: 60` for further failures; a correct token always succeeds, even inside the window |
| `POST /api/auth/logout` | Required | Revokes the caller's session, clears the cookie. Bearer callers: succeeds, nothing to revoke |
| `POST /api/auth/rotate` | Required | Returns the new token **once**; old token dead immediately; all sessions revoked; cookie cleared. Env-managed: 409 |
| `POST /api/auth/revoke` | Required | Revokes token + all sessions; cookie cleared. Env-managed: 409 |
| All other `/api/*` routes | Required | See the route coverage table in `docs/THREAT-MODEL.md` |

CSRF/Origin rules for cookie-authenticated requests: state-changing
requests require the matching `X-Vulnora-CSRF` header (else 403
`csrf token required`) and, when an `Origin` header is sent, it must
be in the allowlist `http://127.0.0.1:5173`,
`http://localhost:5173`, `http://127.0.0.1:8000`,
`http://localhost:8000` (else 403 `origin not allowed`). GETs need
neither: they mutate nothing, and a cross-origin site cannot read the
response (CORS denies it).

## CORS, Host, docs

- CORS: explicit origins only (`http://127.0.0.1:5173`,
  `http://localhost:5173`), `allow_credentials=True` (required for
  the session cookie from the Vite dev origin). No wildcard, ever.
- Host header: the middleware rejects Host values outside
  `127.0.0.1`, `localhost`, `::1` (plus `testserver`, FastAPI's
  in-process TestClient host, which is never reachable over the
  network). The app generates no absolute URLs and does no Host-based
  routing, so Host is not a security boundary here — the check only
  rejects malformed/foreign values.
- OpenAPI/docs routes are disabled (`docs_url=None`,
  `redoc_url=None`, `openapi_url=None`): `/docs`, `/redoc` and
  `/openapi.json` would otherwise publish the full route inventory
  without auth. Trailing-slash variants are 404s, not 307 redirects
  (`redirect_slashes=False`), so there is no unauthenticated
  redirect behaviour to reason about.

## Rate limiting

Deliberately asymmetric, and documented so it is not "fixed" into a
lockout later:

- **Login**: 10 failed attempts per 60 s, then 429 for further
  failures. Login is the only guessing oracle (it accepts a
  candidate token and says yes/no), so it gets the strict limit.
- **Bearer**: 50 failed attempts per 60 s, then 429 for further
  failures. A handful of failures never locks out the legitimate
  user (tested). A 256-bit token cannot be brute-forced, so a
  lockout would only hand an attacker a denial of service against
  the single user. The 50/60 s cap exists to bound log spam and
  pointless guessing, not to make guessing infeasible — the entropy
  already does that.

**Only failed attempts count, and a correct credential is never
rate-limited (M1 fix).** Both limiters verify the credential
*before* consulting the limiter: a correct login token succeeds
even after 10 wrong logins, and a correct bearer token succeeds
even after 55 wrong bearer attempts, while further wrong tokens
still hit 429. The earlier design checked the limiter first, so a
burst of wrong guesses locked the legitimate user out too — which
contradicted the "never lock out" rationale above. A correct
credential succeeding does not reset the failure counter: wrong
tokens after it are still 429 until the window passes.

## Error codes

| Code | Meaning |
|---|---|
| 401 `invalid_token` / `unauthorized` | Missing, malformed, wrong, revoked, or expired bearer token; or missing session |
| 401 `session_expired` | Session unknown or expired — log in again |
| 403 `csrf token required` | Cookie-authenticated state change without a matching `X-Vulnora-CSRF` |
| 403 `origin not allowed` | Cookie-authenticated request from a disallowed Origin |
| 409 `token_env_managed` | Rotate/revoke attempted while `VULNORA_API_TOKEN` is set |
| 429 `too_many_login_attempts` / `too many failed authentication attempts` | Rate limit (see above) |

## What this does NOT protect against (residual)

- **Another process on the same machine** reading the token file
  (0600, owned by the server user) or the server's memory. That is
  outside the prototype's threat model; a multi-user machine needs
  OS-level user separation.
- **A malicious site exploiting the loopback server through the
  user's browser** beyond CSRF/Origin/CORS: mitigated, not
  eliminated — see `docs/THREAT-MODEL.md` ("localhost abuse").
- **Token theft from the operator's own storage** (shell history,
  screenshots of the once-printed token). Rotation exists for
  exactly that case; use it.
