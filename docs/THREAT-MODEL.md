# Threat Model — Server Scan Endpoint (Phase 9 §9)

A fresh threat model of the scan endpoint (`POST /api/scans` and the
background job it creates), conducted after the Phase 9 auth (§5)
and path-confinement (§6) work. Implementation: `server/app.py`,
`server/scan_jobs.py`, `server/auth.py`. Tests:
`tests/test_endpoint_hardening.py` (23 tests),
`tests/test_auth.py`, `tests/test_scan_roots.py`.

Assumption recorded up front (updated after integration): **scanner
sandbox isolation now exists** (`cli/vulnora_cli/sandbox.py`,
Bubblewrap — see `docs/SCANNER-ISOLATION.md`). This document was
first written before the isolation workstream landed and assumed an
un-sandboxed CLI; the endpoint hardening below is backend-agnostic
and composes with the sandbox rather than depending on it. What the
sandbox closes: a malicious scanned repo can no longer read host
credentials or unrelated host files, write into the project, or
reach host-local services through a scanner — those are proven by
`tests/test_isolation.py`. What it does not close on this VM: the
sandbox works as root only (fails as unprivileged `nobody`), and a
symlink swap *during* a scan is mitigated by the read-only project
mount, not eliminated at the filesystem level. The standing rule
still holds where the sandbox is unavailable: do not scan arbitrary
untrusted repositories.

## Route coverage

Every route is authenticated except the three public ones. Enforced
by `tests/test_auth.py::test_route_coverage_static` (inspects every
registered route) and `test_unauthenticated_every_protected_route_returns_401`
(unauthenticated request to every protected route).

| Route | Auth | Notes |
|---|---|---|
| `GET /api/health` | Public | Liveness only; no data, no state change |
| `GET /api/auth/status` | Public | Minimal boolean (`auth_configured`); answers nothing about the token |
| `POST /api/auth/login` | Public | Credential submission; rate-limited (10 failures / 60 s → 429) |
| `POST /api/auth/logout` | Required | Revokes the caller's session |
| `POST /api/auth/rotate` | Required | New token returned once; old token dies; sessions revoked |
| `POST /api/auth/revoke` | Required | Token + sessions revoked; recovery is a server restart |
| `GET /api/assessments` | Required | |
| `GET /api/assessments/compare` | Required | |
| `GET /api/assessments/{aid}` | Required | |
| `GET /api/assessments/{aid}/export/html` | Required | |
| `GET /api/assessments/{aid}/export/json` | Required | |
| `GET /api/findings` | Required | Legacy list capped at 5000 rows (`X-Vulnora-Results-Truncated` when capped); paged shape caps `page_size` at 100 |
| `GET /api/assessments/{aid}/findings/{fid}` | Required | |
| `PATCH /api/assessments/{aid}/findings/{fid}/status` | Required | + project-path confinement (Step 0, pre-existing) |
| `PATCH /api/assessments/{aid}/findings/{fid}/remediation-state` | Required | + project-path confinement (Step 0, pre-existing) |
| `GET /api/projects/{pid}/history-consistency` | Required | |
| `POST /api/projects/{pid}/history-consistency` | Required | Repair: history.json always wins |
| `POST /api/scans` | Required | 202 + job id; 409 when a scan is running |
| `POST /api/website-audits` | Required | Explicit boolean authorization; shared one-scan slot; redacted synchronous report; no local assessment import |
| `GET /api/scan-jobs` | Required | |
| `GET /api/scan-jobs/{job_id}` | Required | |
| `DELETE /api/scan-jobs/{job_id}` | Required | Cancel a running scan (new) |
| `POST /api/assessments/{aid}/import` | Required | + assessment file-size cap; imported JSON is schema-validated, including the top-level fields storage requires (a crafted assessment missing one is 400, not 500) |
| `/docs`, `/redoc`, `/openapi.json` | — | **Disabled**: no unauthenticated route inventory |

No alternate-prefix bypass: there is no static/dashboard serving in
the server, no redirect (`redirect_slashes=False`, trailing-slash
variants are 404), and auth is a dependency on each route — not a
middleware allowlist that a new route could slip past. (A new route
added without `Depends(require_auth)` fails the static coverage
test.)

## Threats, mitigations, residuals

| # | Threat | Mitigation (implemented) | Residual / notes |
|---|---|---|---|
| T1 | Path traversal (`..`, absolute paths) | Canonical-path validation (`resolve()` + `Path.parents` containment) against default-deny roots; a target that *contains* an existing denied directory is rejected too (scanning $HOME would otherwise read $HOME/.ssh) — see `docs/SCAN-ROOTS.md` | None known for the endpoint itself |
| T2 | Symlink escape (incl. nested) | Same canonical validation — `resolve()` follows the links before the containment test; the assessment-import endpoint requires the resolved assessment *file* to be inside the resolved *project root*, never merely inside the resolved assessments dir (a symlinked assessments dir used to defeat it) | Swap *during* the scan (TOCTOU) — mitigated by the sandbox's read-only project mount (a swapped-in symlink target outside the project is not writable through the mount), not eliminated at the filesystem level |
| T3 | Unauthorized scan initiation | Bearer/session auth on `POST /api/scans`; auth runs before body validation (a malformed body cannot bypass it); 401 without a credential | Local-process attacker with the token file is out of scope (see API-AUTH doc) |
| T4 | Concurrent abuse / duplicate scans | One-scan-at-a-time semaphore preserved; second scan is 409 `scan_already_running` naming the running job; job ids are 12-hex random (`secrets`) | In-memory only: a restart loses jobs and the semaphore (pre-existing, documented in `scan_jobs.py`) |
| T5 | CPU exhaustion | CLI wrapper runs under `prlimit --cpu=900:960` (the 900 s scan timeout); each scanner child already has `--cpu=600:660` (Phase 2) | If `prlimit` is absent, the wrapper runs without rlimits — logged, and the cumulative timeout + output caps still bound it |
| T6 | Memory / disk exhaustion via scanner output | Server caps CLI stdout at 1,000,000 chars and stderr at 200,000 chars (tail kept, excess dropped + logged); per-scanner caps (20 MB / 5 MB) pre-exist in `scanners.py`; assessment import capped at 50 MB and 100,000 findings; job log capped at 2000 chars; legacy findings list capped at 5000 rows | A scanner that spews output still costs the CLI process its own (capped) buffers; the caps bound the *server* |
| T7 | Disk exhaustion / full temp | Disk-space pre-flight on `POST /api/scans` (10 MB free floor → 507 `insufficient_disk_space`); the CLI's own temp pre-flight (500 MB floor) is the stricter gate for real scans; project-local `.vulnora/tmp` leftovers are cleaned on every job outcome (success / failure / timeout / cancellation) — but only when every entry is a `tmp*` directory, so user data is never deleted | The 10 MB floor is a fail-fast for a full disk, not capacity planning; `/tmp` is a shared 512 MB tmpfs on this VM |
| T8 | Temp storage / stale files | Per-scanner `TemporaryDirectory` subdirs are removed by the CLI itself; server cleanup covers the fallback dir (T7) | System-TMPDIR leftovers from a killed scanner are the CLI's responsibility (its `TemporaryDirectory` cleanup runs on normal exit; a SIGKILLed scanner can leave one — bounded by tmpfs, cleaned by the OS on reboot) |
| T9 | Job lifecycle: interrupted / killed scan reported as success | Exit-code discipline preserved and extended: 0 → completed, 3 → partial (assessment stored with scanner failure info, never presented as clean), anything else → failed with no assessment; no new assessment file → failed (`scan produced no assessment`); timeout → failed; cancellation → `cancelled`, no import — including a cancel that lands after the CLI exits but before the import, and a cancel whose SIGTERM makes `wait()` return -15 before the poll loop re-checks (the cancel flag is re-checked after `wait()` returns, so it reports `cancelled`, not `failed`); a failed/interrupted scan never becomes a successful clean assessment (tested) | A server crash mid-scan orphans the CLI child (pre-existing; the orphan may write an assessment file that is never imported until an explicit import or re-scan) |
| T10 | Cancellation / termination safety | `DELETE /api/scan-jobs/{job_id}` → 202 `cancelling`; registry flags the job and SIGTERMs the CLI process group; the worker's poll loop escalates to SIGKILL after a 5 s grace period and reaps the child; Phase 2 process-group termination preserved (tested with a real child process: no orphan remains) | A grandchild that ignores SIGTERM and detaches from the process group could still linger — the group kill + reap covers the CLI and its direct scanner tree, which is what the server spawns |
| T11 | Background-worker failure | Worker exceptions are caught, logged, and finish the job `failed` (never a hung `running` job); the semaphore is released in `scan_jobs.start_scan`'s `finally`; temp cleanup runs in the worker's `finally` on every outcome | A worker thread killed by process death (not an exception) still loses the job record — in-memory jobs do not survive a restart (T4) |
| T12 | Auth bypass / localhost abuse | Bearer + session auth on every route; CSRF token + Origin allowlist for cookie state changes; CORS explicit origins only, no wildcard; Host-header validation; no token in URLs, logs, or error bodies; login rate-limited; docs disabled (see route table) | A malicious website cannot read responses cross-origin, but a site the user visits *can* still make the browser send requests to loopback — CSRF/Origin/CORS are the mitigation, and they depend on the browser enforcing them; the dashboard must send the CSRF header (see `docs/API-AUTHENTICATION.md`) |
| T13 | Host resource exposure / malicious scanned repo | Scan-root confinement (T1/T2) + one-scan-at-a-time (T4) + resource limits (T5/T6) + child env stripped of `VULNORA_API_TOKEN` (the CLI subprocess no longer inherits the server credential) + **Bubblewrap sandbox** (`cli/vulnora_cli/sandbox.py`: scanners as nobody uid 65534, read-only project, no network, seccomp, no host credentials — proven by `tests/test_isolation.py`) | **Mitigated on hosts where the sandbox probe passes; residual:** sandbox works as root on this VM only (fails as unprivileged `nobody`); a symlink swap *during* a scan is mitigated by the read-only mount, not eliminated. Where the sandbox is unavailable, scanners fail closed (unavailable, never unsandboxed) and the standing rule holds: do not scan arbitrary untrusted repositories |
| T14 | Request smuggling / oversized input | Request-body cap (1 MiB, Content-Length fast path + streamed counting → 413); URL path cap (2048 → 414); scan-target string cap (4096 → 400); assessment-id / job-id / finding-id regex validation (pre-existing) | Chunked bodies without Content-Length are counted as they stream, but the cap aborts mid-stream — a client that keeps sending after a 413 is disconnected by the server closing the response; uvicorn's own header limits are the remaining backstop |
| T15 | Information disclosure via errors / logs | Error bodies carry codes, not secrets (token never echoed); scanner stdout/stderr tails are redacted (`privacy.redact_text`) before storage in the job log; security headers (`nosniff`, `DENY` framing, `no-referrer`, `no-store`) on every response | Scanner *detail* strings can still name files/paths from the scanned project — that is the product's purpose (findings), and it is only served to authenticated callers |

## Resource limits (summary)

| Limit | Value | Where |
|---|---|---|
| Request body | 1 MiB → 413 | `HardeningMiddleware` (`server/app.py`) |
| URL path | 2048 chars → 414 | `HardeningMiddleware` |
| Scan target string | 4096 chars → 400 | `_check_target` |
| CLI stdout accumulated | 1,000,000 chars (tail kept) | `_run_cli_streaming` |
| CLI stderr accumulated | 200,000 chars | `_run_cli_streaming` |
| Assessment import | 50 MB file, 100,000 findings | `_run_scan_job` / import endpoint / `_validate_assessment` |
| Job log | last 2000 chars | `_run_scan_job` |
| Legacy findings list | 5000 rows (+ header) | `GET /api/findings` |
| Paged findings | `page_size` 1–100 | pre-existing (`store.query_findings`) |
| Scan timeout | 900 s (cumulative) | `_SCAN_TIMEOUT_S` (pre-existing) |
| CLI wrapper rlimits | CPU 900/960 s, fsize 1 GiB, 512 fds (via `prlimit`) | `_prlimit_prefix` |
| Scanner child rlimits | CPU 600/660 s, fsize 100 MB, 256 fds (via `prlimit`) | `scanners.py` (Phase 2, unchanged) |
| Disk pre-flight | 10 MB free → 507 | `POST /api/scans` |
| Login failures | 10 / 60 s → 429 for further failures; a correct token is verified before the limiter and always succeeds | `auth.login_limiter` |
| Bearer failures | 50 / 60 s → 429 for further failures; a correct token is verified before the limiter and always succeeds | `auth.bearer_limiter` |
| Dashboard session | 12 h, HttpOnly + SameSite=Lax | `auth.create_session` |
| Concurrent scans | 1 (second → 409) | `scan_jobs.SCAN_LOCK` |

## What was deliberately NOT changed

- **Sandbox owned by the isolation workstream** (`cli/vulnora_cli/sandbox.py` now exists and is proven by `tests/test_isolation.py`; this document was written before it landed and was reconciled after integration — see the header note and T13).
  The endpoint hardening assumes an un-sandboxed CLI and says so.
- **No change to scanner behaviour** (`scanners.py`, `privacy.py`
  untouched): output caps and rlimits compose with the existing
  Phase 2 limits instead of replacing them.
- **No DB schema change** (`server/db.py` untouched): auth state
  lives in a 0600 JSON file and in-memory sessions, not in SQLite.
- **Dashboard auth UI is a separate workstream** (landed after this
  document: `web/src/components/LoginPage.tsx`,
  `web/src/components/SecurityStatus.tsx`, `GET /api/security-status`).
  The exact contract it implements is in `docs/API-AUTHENTICATION.md` (login shape, cookie,
  CSRF header, expiry/re-auth behaviour, error codes).


## Deployed-page observations (Phase 11)

Website audits do not run the repository scanners and do not use Bubblewrap's
no-network mode. They have a separately bounded transport and intentional
public HTTP(S) egress. The user must attest ownership or permission for the exact URL.

- **Network boundary / SSRF:** require a well-formed ASCII HTTP(S) URL on the
  scheme's default port with no userinfo, query, fragment, credentials or ambiguous
  authority. Reject non-public IP addresses and any DNS answer that violates
  the public-address policy. Connect to the checked numeric peer; preserve the
  requested Host value and HTTPS hostname/SNI and verify against the CA bundle.
  No automatic redirect, proxy, extra path, asset request, retries or other port.
- **Resources:** a bounded DNS worker pool, an 8-second total deadline including DNS
  and response reads, capped HTTP framing (64 KiB), and capped identity-encoded
  text/html body (256 KiB) protect the local process. Keep the shared scan semaphore.
- **Disclosure:** no repository source, authentication token, session cookie or
  request credentials are transmitted. The site will see the ordinary request.
  Treat response headers and body as untrusted; rules are local and emit only
  bounded evidence summaries, not response values or raw HTML. Reports use
  sanitized origin-only target and are not inserted into local repository history.
- **Residuals:** public-IP validation is not a claim of a complete OS egress
  sandbox; a proxying server, special local routing or public service behavior
  is outside the auditor's control. Only use authorized read-only pages; an
  ordinary GET may still have a server-side effect. No runtime exploit testing
  or proof of site-wide security. Failure/partial coverage must not read as clean.

See [Website audit](WEBSITE-AUDIT.md) for commands and coverage.
