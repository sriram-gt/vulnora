# VULNORA Prototype — Validation & Hardening Report

**Date:** 2026-11-29 · **Scope:** the Vulnora codebase in `~/workspace/vulnora` only. No architecture redesign, no new major features, no cloud AI, no DAST, no multi-tenancy, no auto-remediation. This is **not** a production-security claim.

**Phase 10 update:** §§1–10 are the freeze-era record (2026-11-29) plus the Phase 9 verification (§10.6) and are preserved as history. The current baselines, test commands, and limitations are in **§11 (2026-12-02)**. Where §11 and an earlier section disagree, §11 governs for the merged tree.

**Before → after (rerun, see §8):**

| Fixture | Before | After | Δ | Reason |
|---|---|---|---|---|
| Vulnerable (`fixtures/vulnerable-nextjs-supabase/`) | 51 (5 crit / 21 high / 21 med / 4 low) | **53 (7 / 21 / 21 / 4)** | +2 | −1 false-positive check (004), +1 Gitleaks split, +1 `WITH CHECK (true)`, +1 GET-via-service-role |
| Clean (`fixtures/clean-nextjs-supabase/`) | 30 (3 / 12 / 13 / 2) | **30 (3 / 12 / 13 / 2)** | 0 | Unchanged — all 30 are dependency findings for Next 14.2.32 / lodash 4.17.21 |

Latest assessments (freeze rerun, 2026-11-29): vulnerable `3338c6437c37` (53), clean `4b1afe78c8ae` (30). Tests: **41 passed** (`pytest tests/ -q`), up from 28 — see §10 for the freeze corrections.

## Methods

- Raw Trivy/OSV output for both fixtures (`/tmp/trivy-clean.json`, `/tmp/osv-clean.json`, `/tmp/trivy-vuln.json`); OSV.dev/CVE records used to confirm fixed versions — none invented.
- Two read-only subagent audits: (1) vulnerable-fixture finding review, (2) redaction + subprocess audit. The redaction audit seeded fake secrets in temp copies under `/tmp/vulnora-audit/`; this report's author re-verified the leaks end-to-end in `/tmp/vulnora-val/` after the fix.
- Reachability: `grep` over fixture `app/`/`lib/` code, `package.json`, lockfiles, `next.config` presence, `pages/` presence. Where reachability cannot be proven, the table says **Unknown** — never guessed.
- Severity shown is the GHSA score as reported by Trivy; NVD scores are listed where they differ by a full band (see §1).

## 1. Clean-fixture audit — all 30 findings

All 30 are dependency findings, corroborated 1:1 by Trivy **and** OSV-Scanner (raw Trivy = 30, raw OSV = 30). 28 are `next` 14.2.32, 2 are `lodash` 4.17.21. No Vulnora-check, Semgrep or secret findings in the clean fixture. Most Next.js fixes require a **major upgrade to 15.5.x/16.x** — there is no 14.x patch for most; the two exceptions are GHSA-5j59-xgg2-r9c4 (→ 14.2.35) and GHSA-mwv6-3258-q52c (→ 14.2.34). Reachability evidence: `lodash` is declared but imported nowhere in either fixture's app/lib code; `next/image` is used nowhere in either fixture; the clean fixture has no `pages/` directory and no `next.config`; `sharp` is not in either lockfile.

| # | CVE / GHSA | Package | Installed | Fixed | Source | Severity (GHSA / NVD) | Applicability | Actionable |
|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2026-75604 | next | 14.2.32 | 15.5.24, 16.3.3 | trivy+osv | critical (9.1 / —) | **Not applicable in this scanned configuration** — Windows-hosted only, needs Pages + App Router; fixture is App-Router-only, no `pages/`. Reachability: **unproven** (see §2) | Yes — upgrade |
| 2 | GHSA-2464-fhr4-w9xw | next | 14.2.32 | 15.5.28, 16.4.1 | trivy+osv | critical (9.5 / —) | Likely not reachable in this scanned configuration — no `next/image` usage, no image optimisation. Reachability: **unproven** (see §2) | Yes — upgrade |
| 3 | GHSA-2xp9-vwfh-vxw4 | next | 14.2.32 | 15.5.24, 16.3.3 | trivy+osv | critical (9.5 / —) | Likely not reachable in this scanned configuration — no `next.config`, no AVIF, no `next/image`. Reachability: **unproven** (see §2) | Yes — upgrade |

**How to read these three rows (one verdict taxonomy, used in §2 as well):** *Dependency* = confirmed, the installed version is in the affected range. *Applicability* = whether the vulnerable code path is present in this scanned configuration. *Reachability* = whether the vulnerable function was shown to be called by this application — **unproven for all three**; this prototype has no call-graph or runtime evidence for it. *Severity* = the dependency's severity (GHSA CVSS), kept at critical — it is **not** a claim that the vulnerability is confirmed exploitable in this application.
| 4 | CVE-2026-44573 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | high (7.5 / —) | Likely not applicable — Pages Router + i18n middleware bypass; no `pages/`, no i18n config | Yes — upgrade |
| 5 | CVE-2026-44578 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | high (8.6 / —) | Unknown — SSRF via crafted WebSocket upgrade; framework code present | Yes — upgrade |
| 6 | CVE-2026-4800 | lodash | 4.17.21 | 4.18.0 | trivy+osv | high (8.1 / **9.8**) | Not reachable in app code — lodash imported nowhere; still a declared dependency | Yes — upgrade to 4.18.0 or remove |
| 7 | CVE-2026-64641 | next | 14.2.32 | 15.5.21, 16.2.11 | trivy+osv | high (8.2 / 7.5) | Possibly applicable — Server Actions present in fixture | Yes — upgrade |
| 8 | CVE-2026-64645 | next | 14.2.32 | 15.5.21, 16.2.11 | trivy+osv | high (8.3 / 6.1) | Unknown — SSRF in Server Actions | Yes — upgrade |
| 9 | CVE-2026-64649 | next | 14.2.32 | 15.5.21, 16.2.11 | trivy+osv | high (8.3 / 6.5) | Unknown — SSRF via host redirection in Server Actions | Yes — upgrade |
| 10 | CVE-2026-94482 | next | 14.2.32 | 15.5.28, 16.4.1 | trivy+osv | high (8.2 / —) | Possibly applicable — Server Actions present | Yes — upgrade |
| 11 | GHSA-5j59-xgg2-r9c4 | next | 14.2.32 | **14.2.35**, 15.0.7, … | trivy+osv | high (7.5 / —) | Unknown — DoS with Server Components; framework code present | Yes — patch to 14.2.35 (no major upgrade needed) |
| 12 | GHSA-8h8q-6873-q5fj | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | high (7.5 / —) | Unknown — DoS with Server Components | Yes — upgrade |
| 13 | GHSA-h25m-26qc-wcjf | next | 14.2.32 | 15.0.8, 15.1.12, … (no 14.x) | trivy+osv | high (7.5 / —) | Unknown — RSC request deserialisation DoS | Yes — upgrade |
| 14 | GHSA-mwv6-3258-q52c | next | 14.2.32 | **14.2.34**, 15.0.6, … | trivy+osv | high (7.5 / —) | Unknown — DoS with Server Components | Yes — patch to 14.2.34 (no major upgrade needed) |
| 15 | GHSA-q4gf-8mx6-v5v3 | next | 14.2.32 | 15.5.15, 16.2.3 | trivy+osv | high (7.5 / —) | Unknown — DoS with Server Components | Yes — upgrade |
| 16 | CVE-2025-13465 | lodash | 4.17.21 | 4.17.23 | trivy+osv | medium (6.5 / 5.3) | Not reachable in app code — lodash imported nowhere | Yes — upgrade to 4.17.23 or remove |
| 17 | CVE-2025-59471 | next | 14.2.32 | 15.5.10, 16.1.5 | trivy+osv | medium (5.9 / **7.5**) | Likely not reachable — Image Optimizer DoS; no `next/image` usage | Yes — upgrade |
| 18 | CVE-2026-119348 | next | 14.2.32 | 16.4.5, 15.5.29 | trivy+osv | medium (6.3 / —) | Unknown — HTTP response desynchronisation | Yes — upgrade |
| 19 | CVE-2026-27980 | next | 14.2.32 | 16.1.7, 15.5.14 | trivy+osv | medium (6.9 / 7.5) | Likely not reachable — `next/image` disk-cache growth; no `next/image` usage, `sharp` not in lockfile | Yes — upgrade |
| 20 | CVE-2026-29057 | next | 14.2.32 | 16.1.7, 15.5.13 | trivy+osv | medium (6.3 / 6.5) | Likely not applicable — request smuggling in rewrites; no `next.config`, no rewrites configured | Yes — upgrade |
| 21 | CVE-2026-44576 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | medium (5.4 / —) | Unknown — RSC cache poisoning | Yes — upgrade |
| 22 | CVE-2026-44577 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | medium (5.9 / —) | Likely not reachable — Image Optimization API DoS; no `next/image` | Yes — upgrade |
| 23 | CVE-2026-44580 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | medium (6.1 / —) | Unknown — XSS via untrusted script content | Yes — upgrade |
| 24 | CVE-2026-44581 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | medium (4.7 / —) | Unknown — stored XSS via malformed nonce values | Yes — upgrade |
| 25 | CVE-2026-64643 | next | 14.2.32 | 15.5.21, 16.2.11 | trivy+osv | medium (6.3 / 5.3) | Possibly applicable — Server Action ID exposure; Server Actions present | Yes — upgrade |
| 26 | CVE-2026-64646 | next | 14.2.32 | 15.5.21, 16.2.11 | trivy+osv | medium (6.3 / 5.3) | Possibly applicable — memory-consumption DoS in Server Actions | Yes — upgrade |
| 27 | CVE-2026-64647 | next | 14.2.32 | 15.5.21, 16.2.11 | trivy+osv | medium (6.3 / 5.4) | Unknown — info disclosure via server-side request caching | Yes — upgrade |
| 28 | CVE-2026-64648 | next | 14.2.32 | 15.5.21, 16.2.11 | trivy+osv | medium (6.0 / 5.4) | Unknown — info disclosure via server-side fetch cache | Yes — upgrade |
| 29 | CVE-2026-44572 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | low (3.7 / **5.9**) | Unknown — DoS via `x-nextjs-data` header with redirects | Yes — upgrade |
| 30 | CVE-2026-44582 | next | 14.2.32 | 15.5.16, 16.2.5 | trivy+osv | low (3.7 / —) | Unknown — cache poisoning, incorrect response delivery | Yes — upgrade |

**Severity note:** the displayed severity is GHSA-sourced via Trivy and disagrees with NVD by a full band in places — CVE-2026-4800 GHSA 8.1 high vs NVD 9.8 critical; CVE-2025-59471 GHSA 5.9 medium vs NVD 7.5 high; CVE-2026-44572 GHSA 3.7 low vs NVD 5.9 medium. Findings now carry both `cvss_score`/`cvss_source` (GHSA) and `nvd_score`, so the disagreement is visible rather than hidden.

## 2. The 3 clean-fixture criticals — deep dives

All three are kept at critical. None was downgraded or suppressed.

### CVE-2026-75604 / GHSA-p293-qw3h-jr36 — next 14.2.32, fixed 15.5.24 / 16.3.3, CVSS 3.1 9.0–9.1
Unauthenticated RCE via path traversal. **Affected range includes 14.2.32** (13.4.0–<15.5.24), so the dependency vulnerability is confirmed. **Verdict (corrected 2026-11-29, freeze pass — this supersedes the earlier "Likely applicable but unproven" wording, which contradicted §1): Not applicable in this scanned configuration → keep critical (dependency severity).** The exploit requires a Windows-hosted server **and** both Pages Router and App Router without Cache Components. Evidence in this fixture: no `pages/` directory exists (verified), the fixture is App-Router-only, and there is no evidence of Windows hosting in the scanned source. The stated precondition is therefore not met in this configuration. Reachability: **unproven** — no reachable path was evidenced, and this verdict is about this scanned configuration only; it does not prove the code could never be deployed in a configuration that meets the precondition. Exploitability in this application is **not confirmed**. Actionable: upgrade to 15.5.24+ / 16.3.3+.

### GHSA-2464-fhr4-w9xw (reported as CVE-2026-96889 in secondary sources) — fixed 15.5.28 / 16.4.1, CVSS v4 9.5
Unauthenticated RCE in the Image Optimization API when SVG files are processed, via sharp/librsvg on glibc-based Linux; workaround sharp ≥ 0.35.5. **Verdict (corrected 2026-11-29, freeze pass): Dependency confirmed; likely not reachable in this scanned configuration → keep critical (dependency severity).** The clean fixture uses no image optimisation (`next/image` appears nowhere, `sharp` is not in the lockfile), so the vulnerable function is not exercised by fixture code. Reachability: **unproven** — no call-graph or runtime evidence shows the vulnerable function being called by this application. Exploitability in this application is **not confirmed**. Actionable: upgrade to 15.5.28+ / 16.4.1+.

### GHSA-2xp9-vwfh-vxw4 — fixed 15.5.24 / 16.3.3, CVSS v4 9.5
Unauthenticated RCE in the Image Optimization API when AVIF files are processed, via libheif under sharp; exposure is gated by `image/avif` in the `formats` config. **Verdict (corrected 2026-11-29, freeze pass): Dependency confirmed; likely not reachable in this scanned configuration → keep critical (dependency severity).** The clean fixture has no `next.config` and no AVIF usage, so the vulnerable function is not exercised by fixture code. Reachability: **unproven** — no call-graph or runtime evidence shows the vulnerable function being called by this application. Exploitability in this application is **not confirmed**. Actionable: upgrade to 15.5.24+ / 16.3.3+.

## 3. Vulnerable-fixture review (51 → 53 findings)

No exact duplicates (51/51 unique rule ids before the fix). All 41 dependency findings were corroborated Trivy+OSV, 0 severity mismatches between Trivy and OSV (8 differ from NVD by a full band, as in §1). No finding had an empty excerpt. Both Semgrep findings and 6 of 7 Vulnora checks were true positives.

**Issues found and fixed:**

| # | Finding / area | Issue | Fix |
|---|---|---|---|
| 1 | VULNORA-NEXTJS-003 (critical) + Semgrep service-role (high) + Gitleaks jwt (high) | Same service-role secret counted 3× at different severities | Gitleaks now emits one finding per secret (service-role **critical**, anon **high**); Semgrep service-role raised to critical; Trivy secrets corroborate instead of being dropped |
| 2 | Gitleaks jwt | Anon + service-role JWTs collapsed into one finding | One finding per secret, split by file line (fingerprint now includes line when known) |
| 3 | VULNORA-NEXTJS-004 | **False positive, removed.** Double-count with a false premise: fixture middleware is a pass-through (`return NextResponse.next()`), matcher `/notes/:path*` — no auth is claimed by it | Rule removed, with a code comment recording why |
| 4 | Trivy secrets | Silently dropped — Trivy found 2 JWTs in `.env.local` lines 2–3, Vulnora reported 0 of them | Trivy now parses `Secrets` (rule id `jwt`, values already masked by Trivy) so they merge as corroboration |
| 5 | Gitleaks / Semgrep findings | Absolute asset paths (`/home/<user>/…`) leaked username + directory layout | `_rel()` — all assets/evidence paths are repo-relative |
| 6 | VULNORA-NEXTJS-001 | Evidence line was null — code searched single-quoted `'use server'`, fixture uses double quotes | Matches either quote style; evidence quotes the exported functions, line now 1 |
| 7 | VULNORA-NEXTJS-002, SUPABASE-001 | Excerpts were generated strings, not code | Evidence now quotes the actual handler / `CREATE TABLE` line |
| 8 | Gitleaks excerpt | Double-redaction artefact `REDA***REDACTED***` | Gitleaks' own `***REDACTED***` is no longer re-masked; `mask_value` now emits a fixed `***REDACTED***` with no prefix (§4, A3) |
| 9 | `001_init.sql:4` | **Missed detection:** `WITH CHECK (true)` insert policy not flagged | SUPABASE-003 now flags `WITH CHECK (true)` as well as missing `WITH CHECK` |
| 10 | `app/api/notes/route.ts:9–12` | **Missed detection:** unauthenticated GET reading via the service-role client | VULNORA-NEXTJS-002 now flags GET handlers reading via a privileged client |
| 11 | Fixture README flaw #7 | Claimed an `AKIA…` key in `.env.local:4`; the line is literally `AWS_ACCESS_KEY_ID=<redacted>` — no such key exists | README corrected; the two real seeded secrets are the anon and service-role JWTs |
| 12 | Supabase 001/002/003 | 3 findings are distinct layers, but 002/003 are inert while RLS is off | SUPABASE-001 now notes 002/003 are inert while RLS is off |
| 13 | Dependency coverage | `react` and `@supabase/supabase-js` are in `package.json` but absent from the minimal lockfile, so they were unscanned; `lodash` never imported | Recorded as a limitation (§9), not silently fixed — the lockfile is the scanner's input |

## 4. Secret redaction — verified, leaks found and fixed

Two independent audits (a read-only subagent audit, then a re-verification by this pass after the fix) seeded **fake** secrets in temp copies under `/tmp/vulnora-audit/` and `/tmp/vulnora-val/` and grepped JSON reports, HTML reports, SQLite DB, API responses and CLI stdout/stderr. No raw secret remains in any committed fixture or report — all seeds were fake and all temp copies live under `/tmp`.

### Leaks found (before the fix)

- **A1 — CONFIRMED, High.** Bare / unlabelled high-entropy tokens leaked verbatim via Semgrep excerpts (`scanners.py` put raw `extra.lines[:300]` through `redact_text` only). `privacy.py` defined `_GENERIC_SECRET` but **never used it**; the labelled-key pattern only fired on a listed key name. Proof: `grep -c` = 1 for a 40-char token and a 40-char hex string in assessment `48bb3b6f9a15`. Unit probes confirmed `CUSTOM_XYZ=…`, bare hex-40, bare b64-40 all leaked.
- **A2 — CONFIRMED, Medium.** Short secrets (< 8 chars) leaked: the labelled-key pattern required `{8,}`. `DB_PASSWORD=Ab1!`, `SECRET=Ab123`, `API_KEY=Ab12Cd3` all leaked end-to-end; exactly-8-char values were redacted.
- **A3 — CONFIRMED, Medium for short secrets.** `mask_value` kept the first 4 chars — 100% of a 4-char secret, 50% of an 8-char one. Gitleaks' own `--redact` made Vulnora's masking dead code on that path (stored excerpts read `Secret: REDA***REDACTED***`).
- **A4 — propagation, High (as A1/A2).** Once in the JSON, the leak propagated unchanged to HTML, SQLite (`assessments.data_json` + `findings.data_json`, 2 hits each) and the API (`GET /api/assessments/<id>`, `/api/findings`, `/api/assessments/<id>/findings/<fid>` — 1 hit each). `report.py` only `html.escape`d; `db.save_assessment` stored `data_json` verbatim.

### Fixes applied

- `redact_text` now actually applies a generic high-entropy rule (tokens ≥ 32 chars with mixed case + digit, or hex ≥ 32), drops the `{8,}` floor for labelled keys (any non-empty value after a secret key name is redacted), and adds `sk-ant-`/`sk-proj-`, `ASIA`/`ABIA` keys and PEM private-key bodies.
- `mask_value` / `redact_secret_value` now return the fixed string `***REDACTED***` with **no prefix characters**.
- Defence-in-depth: `redact_finding_dict` (recursive) is applied in `store.save_assessment`, `server/db.py:save_assessment`, `report.render_html`, and on every imported assessment — a scanner field the runners did not expect can no longer persist a raw secret.
- `is_secret_key` (previously imported but never called) remains available; the labelled-key pattern now covers its cases directly.

### Re-verification after the fix (this pass, `/tmp/vulnora-val/proj`)

Seeded a fake 40-char token and `DB_PASSWORD=Ab1!` into a temp copy of the vulnerable fixture, scanned, then grepped the new assessment JSON: **0 hits for both seeded values** (and 0 for a hex-40 control). The HTML report for the new assessment `ddef8612d703` contains 0 `eyJ` fragments and 0 double-redaction artefacts; the SQLite DB contains 0 `eyJ` fragments and 6 `***REDACTED***` markers. Gitleaks findings are now clean: service-role critical (`.env.local:3`) and anon high (`.env.local:2`), both `***REDACTED***`.

### Remaining redaction gaps (honest)

- Redaction is pattern-based, not a guarantee: an unlabelled secret shorter than 32 chars, or a secret in a format no pattern covers, can still leak. `privacy.py` still misses some formats (e.g. bare 40-char AWS secret keys without a label are now caught by the generic rule, but PEM bodies were only probed at the header line).
- CLI error paths and `POST /api/scans` error responses were not empirically exercised with a secret in them; by code reading, `__main__.py` prints only the resolved path (no secret) and the server now redacts stderr/stdout excerpts before returning them (§5, B9).

## 5. Subprocess execution & hardening

All `subprocess.run` calls already used list form with no `shell=True` (`scanners.py`, `server/app.py`) — `;`, `$()`, spaces and quotes in a path are inert as shell metacharacters. The issues were elsewhere:

| # | Location | Severity | Issue | Fix |
|---|---|---|---|---|
| B1 | `server/app.py` `POST /api/scans` | High | No auth, no path allowlist: any caller on 127.0.0.1:8000 could scan **any** directory (`/etc`, `$HOME`, `/`) and the CLI writes `.vulnora/assessments/` into the target. No concurrency limit. | Targets are resolved and confined: system dirs (`/etc`, `/proc`, `/sys`, `/dev`, `/root`) denied; optional `VULNORA_SCAN_ROOTS` allowlist (env) enforced when set; one scan at a time (`threading.Semaphore(1)`, 429 if busy). Verified: `POST /api/scans {"path":"/etc"}` → 400 `scan target not allowed`. No auth added — prototype is local-only loopback by design; see §9. |
| B2 | `server/app.py` env | Medium | Env override bug: `{"PATH": …, "PYTHONPATH": …, **os.environ}` — inherited `PATH`/`PYTHONPATH` **overrode** the intended values, and the full server env (possibly holding secrets) went to the scanners. | Explicit keys last (`{**os.environ, "PATH": …, "PYTHONPATH": …}`). |
| B3 | `server/app.py`, `store.py`, `__main__.py` | High | Path traversal + unvalidated import: `aid` interpolated unsanitised into `f"{aid}.json"`; `data["id"]` into report paths; imported JSON stored with no schema validation and no redaction — a pre-made JSON with raw secrets bypassed `privacy.py`; `POST /api/scans` picked the newest `*.json` by mtime (plantable/racy). | `aid`/`id` validated against `^[A-Za-z0-9_-]{1,64}$`; paths resolved + `is_relative_to` checks; imported assessments validated against the `Finding` model and re-redacted; scans import the exact file just written (new files only, fallback to newest). |
| B4 | `scanners.py:resolve_tool` | Medium | `VULNORA_TOOLS` env var and `PATH` (`shutil.which` fallback) trusted unchecked — anyone controlling env/`PATH` could point a scanner name at a malicious binary. | `PATH` fallback removed; only bundled `tools/` and the current venv are trusted. |
| B5 | `scanners.py` Semgrep/Trivy/OSV | Low–Med | Argument injection via crafted path: `str(root)` is a positional argument. CLI resolves to absolute, so not exploitable there; the server passed an unresolved path. | Server resolves the target first; `"--"` inserted before the positional path in all four scanner argv lists. |
| B6 | `scanners.py:_run` | Medium | Timeouts existed (180 s default; Trivy retry 300 s; server 900 s) but no cumulative cap, no CPU/memory/file-size limits, unbounded `capture_output`. | `preexec_fn` resource limits on POSIX (CPU 600 s, file size 100 MB, 256 fds); stdout capped at 20 MB / stderr at 5 MB. **RLIMIT_AS was tried and reverted** — it kills Go scanners (Trivy, Gitleaks, OSV-Scanner reserve > 2 GB virtual address space; both failed with "produced no report" until it was removed). |
| B7 | `scanners.py`, Trivy/OSV | Medium | Network + untrusted-code execution with no isolation: Trivy downloads its DB, OSV queries osv.dev, scanners parse arbitrary repo files as the same user with full filesystem access. | Documented as a prototype limitation (§9). No sandbox/container in this pass. |
| B8 | `discovery.py` + scanners | Low–Med | Symlink handling: CLI resolved the root symlink, but inner symlinks were followed — a symlink inside a project could pull in files outside it (e.g. `~/.aws/credentials` as a `.ts`/`.env` file). | `_iter_files` skips symlinked files and directories (`followlinks=False`). |
| B9 | `server/app.py`, `scanners.py` | Low | Scanner stderr surfaced to clients (`r.stderr[-500:]`) and was persisted (`se[:200]` in `scanner_status`). | Both excerpts are redacted with `redact_text` before return/storage. |

**Bug found while fixing B6 (not in the audit):** the new minimal-env `_run` stripped proxy variables, so OSV-Scanner's query to `api.osv.dev` failed with a TLS error and `run_osv` silently returned **0 findings with status "ok"** — a silent false negative. Fixed by passing through proxy vars only (`HTTP(S)_PROXY`, `ALL_PROXY`, `NO_PROXY` — no secrets) and by making `run_osv` return an error status when it exits non-zero with no vulnerabilities parsed. Verified: `run_osv` on the temp project went from 0 findings to **41**.

## 6. Regression tests added

New file `tests/test_validation.py` (18 tests) plus one updated test in `tests/test_privacy.py`. **28 passed total** (was 10).

| Test | Issue covered |
|---|---|
| `test_redact_bare_high_entropy_token`, `test_redact_bare_hex40` | A1 |
| `test_redact_unlabelled_short_token_not_overredacted` | A1 — no over-redaction of ordinary words |
| `test_redact_short_labelled_secret` | A2 |
| `test_mask_value_has_no_prefix`, `test_redact_is_idempotent` | A3 |
| `test_fingerprint_splits_same_rule_different_lines`, `test_fingerprint_still_merges_dependency_findings` | §3 #2 (per-secret split; Trivy+OSV still merge) |
| `test_no_nextjs_004_finding` | §3 #3 |
| `test_server_action_finding_has_line_and_function_evidence` | §3 #6 |
| `test_get_route_via_privileged_client_is_flagged` | §3 #10 |
| `test_with_check_true_is_flagged` | §3 #9 |
| `test_supabase_001_excerpt_is_actual_code` | §3 #7 |
| `test_clean_fixture_get_not_flagged` | §3 #10 (no false positive on the clean fixture) |
| `test_load_assessment_rejects_traversal` | B3 |
| `test_discovery_skips_symlinked_files` | B8 |
| `test_redact_finding_dict_recurses` | A4 defence-in-depth |
| `test_server_rejects_bad_assessment_id` | B3 |
| `test_mask_value` (updated) | A3 — old expectation `AKIA***REDACTED***` replaced |

## 7. Before / after rerun table

| Metric | Before (2026-11-29, pre-pass) | After (2026-11-29, post-fix) |
|---|---|---|
| Vulnerable total | 51 (5 / 21 / 21 / 4) | **53 (7 / 21 / 21 / 4)** |
| Vulnerable by scanner | gitleaks 1, semgrep 2, trivy+osv 41 merged, vulnora-check 7 | gitleaks 2, semgrep 2, trivy 41, vulnora-check 8 (OSV 41 corroborates; Trivy secrets now corroborate Gitleaks) |
| Clean total | 30 (3 / 12 / 13 / 2) | **30 (3 / 12 / 13 / 2)** — unchanged |
| Clean by scanner | trivy+osv 30 | trivy 30 (OSV 30 corroborates) |
| Tests | 10 passed | **28 passed** |
| Gitleaks secrets | 1 finding (anon+service-role collapsed, high) | 2 findings (service-role critical, anon high) |
| Scanner status | all "ok" (but OSV could silently return 0 — see §5) | all "ok", with error status on non-zero exit + no findings |

Count changes explained: −1 VULNORA-NEXTJS-004 (false positive, removed with evidence), +1 Gitleaks per-secret split, +1 `WITH CHECK (true)`, +1 GET-via-service-role. Net +2.

## 8. Dashboard verification

- FastAPI started on `127.0.0.1:8000`; `/api/health` → `{"status":"ok","version":"0.1.0","mode":"local-prototype"}`.
- Both new assessments imported via `POST /api/assessments/{aid}/import`.
- `GET /api/assessments` returns **newest first by mtime**: `d643ce435c14` (clean, 30, created 2026-11-29T18:23:35Z) before `ddef8612d703` (vulnerable, 53, 18:23:25Z). The earlier alphabetical-vs-mtime bug did not regress (`store.list_assessments` sorts by mtime).
- `GET /api/findings?assessment_id=ddef8612d703` → **53** findings; `?assessment_id=d643ce435c14` → **30** findings — matching the latest assessments, not earlier scans.
- `npm run build` in `web/` passes (39 modules, built in ~2 s).
- Negative checks: traversal `aid` (`..%2F..%2Fetc%2Fpasswd`) → 404; `POST /api/scans` on `/etc` → 400.

## 9. Remaining limitations (verified behaviour vs. limitations)

**Verified:** all 30 clean findings corroborated Trivy+OSV with fixed versions from OSV.dev records; the 3 criticals are kept at critical as dependency severity, with applicability/reachability as resolved in §1–§2 (CVE-2026-75604: not applicable in this scanned configuration; the other two: likely not reachable in this scanned configuration; reachability unproven for all three — none is presented as a confirmed exploitable vulnerability); redaction now holds for the seeded-token and short-secret probes across JSON, HTML, SQLite and API; subprocesses use list form, no `shell=True`; scanner timeouts, resource limits and path confinement are in place; dashboard counts match the latest assessments.

**Limitations (not fixed in this pass):**
- **No sandbox/container isolation** — scanners parse arbitrary repo files as the CLI user with full filesystem access; Trivy downloads its DB and OSV queries the network. Real use needs a container/seccomp profile, read-only repo mount, and a non-root user.
- **No auth on the API** — the prototype binds loopback only; `POST /api/scans` is now path-confined and single-scan, but anyone who can reach 127.0.0.1:8000 can trigger a scan of an allowlisted directory.
- **Redaction is pattern-based, not a guarantee** — unlabelled short secrets and formats no pattern covers can still leak; see §4.
- **Reachability is not proven for most dependency findings** — the table marks them Unknown; a reachability/call-graph analysis is out of scope for the prototype.
- **Dependency coverage is lockfile-bound** — `react` and `@supabase/supabase-js` are in `package.json` but absent from the minimal lockfiles, so they were unscanned.
- **Proxy credentials are passed to scanner children** — `_run` forwards `HTTP(S)_PROXY`/`ALL_PROXY` (which in this environment contain an egress-proxy credential) because OSV/Trivy need network; that is the environment's own egress mechanism, not a Vulnora secret, but it is a deliberate trust decision.
- **No cumulative scan budget / concurrency beyond one scan** — repeated API scans can still consume significant CPU/time; no per-user rate limiting.

## 10. Freeze corrections (2026-11-29)

No features added, no redesign. Six corrections only.

### 10.1 CVE-2026-75604 — contradictory verdict resolved

**The contradiction:** §1 (audit table) said "Not applicable in this config — Windows-hosted only, needs Pages + App Router; fixture is App-Router-only, no `pages/`", while §2 (deep-dive) said "Verdict: Likely applicable but unproven → keep critical". Both could not be true: the deep-dive itself stated the precondition was not met in the fixture, then kept the "likely applicable" label.

**Evidence re-checked (from the assessment JSON already in the repo, no new verdict invented):** installed `next` 14.2.32 is in the affected range (13.4.0–<15.5.24), fixed in 15.5.24 / 16.3.3, GHSA CVSS 9.1. The exploit precondition is a Windows-hosted server with **both** Pages Router and App Router. The clean fixture has no `pages/` directory (verified: `os.path.exists(...)` is False), is App-Router-only, and there is no evidence of Windows hosting in the scanned source.

**Resolved verdict (one taxonomy, now used in §1 and §2 for all three criticals):**
- *Dependency:* confirmed — the installed version is in the affected range.
- *Applicability in this scanned configuration:* **Not applicable** for CVE-2026-75604 (precondition not met); **likely not reachable** for GHSA-2464-fhr4-w9xw and GHSA-2xp9-vwfh-vxw4 (no `next/image`, no `sharp` in the lockfile, no `next.config`, no AVIF).
- *Reachability:* **unproven for all three** — this prototype has no call-graph or runtime evidence.
- *Exploitability in this application:* **not confirmed** for all three.
- *Severity:* kept at critical — severity describes the dependency vulnerability (GHSA CVSS), not confirmed exploitability here.
- *Actionable:* yes — upgrade (15.5.24+ / 16.3.3+ for 75604 and 2xp9; 15.5.28+ / 16.4.1+ for 2464).

§1 rows 1–3 and §2 deep-dives were rewritten to this wording; §9's verified line was updated to match. The wording "Likely applicable but unproven" no longer appears as a verdict anywhere — it is quoted only to record what was superseded (in §2 and in this §10.1). Regression tests: `tests/test_freeze.py` asserts the table and deep-dive agree for CVE-2026-75604 and that all three deep-dives state reachability unproven and exploitability not confirmed.

### 10.4 Phase 7 migration — CVE-2026-75604 verdict as structured data (2026-12-01)

The §10.1 verdict above is now also stored as structured data on the
finding itself (`risk.applicability` / `risk.reachability` /
`risk.score`, model `risk-model-v1`), not only as prose in this
document. The migration invents no additional evidence; the original
evidence and reasoning in §1/§2 are preserved verbatim above, and
the structured record cites this section as its human-verified
source.

**Evidence decision (documented in `docs/RISK-MODEL.md` §5):
re-derive live at risk-computation time.** Discovery now records
`has_pages_dir`, `pages_files`, `next_config_present` and
`app_router_only` from the scanned tree on every scan, and the risk
engine applies the verdict only when the live evidence matches:

- No `pages/` directory (live check) → applicability
  `not_applicable_in_config`, evidence `no-pages-dir`,
  `app-router-only` (recorded only when discovery confirms the
  project is App-Router-only), `no-windows-hosting-evidence`;
  reachability `unproven`; risk **50.0 (high)** from severity critical
  (100 − 40 − 10). Severity stays **critical**.
- A `pages/` directory exists → applicability `unknown` (the Pages
  half may be met; Windows hosting is still not evidenced).
- No discovery available → applicability `unknown`; the verdict is
  cited as external human evidence and explicitly NOT applied from
  prose alone.

The Windows half of the precondition has no observable signal in
scanned source and is recorded as absent-evidence, never as a proven
fact. Sibling verdicts GHSA-2464-fhr4-w9xw and GHSA-2xp9-vwfh-vxw4
("likely not reachable") were deliberately NOT migrated to
`unreachable`: they rest on ad-hoc grep evidence not stored
per-finding, and absence of a usage grep is not proof of
unreachability. They stay `unproven` reachability, like every other
dependency finding. Regression tests:
`tests/test_risk.py::test_cve_75604_*` (all three branches) and the
live-scan test `tests/test_risk_integration.py::test_live_cve_75604_migrated_verdict`.

### 10.2 Dashboard / report wording — dependency vs applicability vs reachability vs confidence

`web/src/api.ts` gained `reachabilityFor(f)`, derived only from fields already on the finding (category, package/installed_version, evidence files) — no new scanner data:
- Dependency findings → "Dependency vulnerability confirmed — <package> <version> is in the affected range" / "Reachability: unproven".
- Findings evidenced in app code → "Application applicability: evidenced in scanned code" / "Reachability: code path present in source; exploitability not proven (no dynamic test in this prototype)".
- `FindingDetail` now shows a "How to read this finding" box with the four separate lines (dependency vulnerability / application applicability / reachability / confidence) and, for dependency findings, the banner: "This is a dependency vulnerability with unproven reachability — not a confirmed exploitable vulnerability in this application."
- `AssessmentDetail` adds a Reachability column and the same severity explainer above the table; `Dashboard` adds the explainer under the severity totals.
- The HTML report (`report.py`) adds the same explainer in its header. CLI/HTML severity scores were **not** changed — only the wording around them.

### 10.3 Scanner-isolation warning

**Freeze-era wording (2026-11-29), identical in all three places:** **"Scanner isolation is NOT implemented in this prototype. Do not scan arbitrary untrusted repositories."**
- CLI: printed first by every `vulnora scan` run (verified in the rerun output below).
- HTML report: banner in the report header.
- Dashboard: amber banner at the top and again in the scan-trigger area.

**Phase 9 (2026-12-01) — superseded on supported hosts.** Scanners now run inside a Bubblewrap sandbox (uid 65534, read-only project, no network, seccomp) wherever the sandbox probe passes, and the CLI prints the live probe result instead of the unconditional warning; the dashboard shows the live status from `GET /api/security-status`. The warning survives in its accurate form whenever the sandbox is unavailable or the dev-only unsafe mode is on. Adversarial tests (`tests/test_isolation.py`, 26 tests) prove the enforcement on this VM. The sandbox works as root on this VM only; OSV is unavailable on this VM (no offline DBs; DB host returns 403), so cold scans are partial. Full detail: `docs/SCANNER-ISOLATION.md`, `PLAN-PHASES.md` §Phase 9.

### 10.4 Loopback-only verification

**Fix:** `vulnora serve` no longer accepts a `--host` option at all — `cli/vulnora_cli/__main__.py` hardcodes `host="127.0.0.1"` in `uvicorn.run`, so no code path in the prototype can bind any other address. `web/vite.config.ts` now sets `host: "127.0.0.1"` explicitly for both `server` and `preview` (previously unset, defaulting to localhost). A repo-wide grep finds no `0.0.0.0` in any code file (`cli/`, `server/`, `web/src/`, `vite.config.ts`).

**Test (2026-11-29, this machine):** server started with the documented command (`uvicorn app:app --app-dir server --host 127.0.0.1 --port 8000`).
- `ss -tlnp`: `LISTEN 127.0.0.1:8000` only.
- `curl http://127.0.0.1:8000/api/health` → `{"status":"ok","version":"0.1.0","mode":"local-prototype"}`.
- `curl http://198.19.0.2:8000/api/health` (the machine's external IP) → connection failed (curl exit 1): not reachable.
- `curl http://0.0.0.0:8000/api/health` → failed: not reachable.
- CORS remains restricted to `http://127.0.0.1:5173` and `http://localhost:5173` (`server/app.py`).

**Remaining note (Phase 9, 2026-12-01) — superseded.** Token authentication now sits on top of loopback binding: every data route requires a bearer token or a session (12 h HttpOnly cookie + in-memory CSRF token); only `/api/health` and `/api/auth/status` are public. Anyone who can read the server's token file or the once-printed token on this machine can still use the API — that is the documented local-trust boundary, not a bypass. See `docs/API-AUTHENTICATION.md` and `PLAN-PHASES.md` §Phase 9.

### 10.5 Rerun results (freeze pass)

| Metric | Before freeze (validation pass) | After freeze rerun |
|---|---|---|
| Vulnerable total | 53 (7 / 21 / 21 / 4), id `ddef8612d703` | **53 (7 / 21 / 21 / 4)**, id `3338c6437c37` — counts unchanged |
| Clean total | 30 (3 / 12 / 13 / 2), id `d643ce435c14` | **30 (3 / 12 / 13 / 2)**, id `4b1afe78c8ae` — counts unchanged |
| Tests | 28 passed | **41 passed** (13 new in `tests/test_freeze.py`) |
| CLI scan output | no isolation warning | Isolation warning printed first on both scans |
| HTML reports | no warning/explainer | Regenerated for both new assessments; warning + dependency explainer present (grep-verified, 1 hit each) |
| Dashboard / API | counts matched latest assessments | `/api/assessments` newest-first by mtime (`4b1afe78c8ae` 30, `3338c6437c37` 53); `/api/findings?assessment_id=3338c6437c37` → 53; `?assessment_id=4b1afe78c8ae` → 30 |
| Web build | passed | `npm run build` passes (tsc + vite, 1.39 s) |
| Clean criticals | CVE-2026-75604, GHSA-2464-fhr4-w9xw, GHSA-2xp9-vwfh-vxw4 | Same three, same packages/versions, in the new clean assessment |

### 10.6 Phase 9 verification (2026-12-01)

Security hardening, branch `feature/security-hardening` (base `2014b4d`, merged Phase 8 main). Full record: `PLAN-PHASES.md` §Phase 9; per-area docs `docs/SCANNER-ISOLATION.md`, `docs/API-AUTHENTICATION.md`, `docs/SCAN-ROOTS.md`, `docs/THREAT-MODEL.md`, `docs/REDACTION.md`, `docs/DEPENDENCY-INTEGRITY.md`.

| Check | Result |
|---|---|
| Backend full suite | **812 passed, 0 failed** (590.43 s, exit 0; 1 pre-existing Starlette/`httpx` deprecation warning) — final serialized run after the review fixes (766 pre-review + 46 review-fix regressions) |
| Frontend tests + build | **68 passed (13 files)**; production build passed 1.88 s (JS 266.92 kB / 79.19 kB gzip, CSS 32.15 kB / 7.08 kB gzip). One transient failure on the first independent frontend run (1 failed / 67 passed, test name lost to truncated output) — not reproduced in 4 subsequent runs (68/68 each). |
| Vulnerable fixture, warm CLI scan | 51 (5/21/21/4), bands 8/18/21/4, exit 0 (all scanners cached), assessment `dd32d03f676c` |
| Vulnerable fixture, cold (`--no-cache`) CLI scan | 51 (5/21/21/4), bands **8/17/22/4** (CVE-2026-75604 drops high → medium, 50.0 → 45.0, by the D6 confidence mechanism — the only permitted move), exit 3 — partial, OSV only (sandboxed OSV unavailable: no offline DBs on this VM), assessment `a6750765fd03` |
| Clean fixture | 0, exit 3 cold (OSV only, assessment `bc09a73d9805`) / exit 0 warm (assessment `b464175d44c9`) |
| Cache equivalence | Warm == `--no-cache` finding IDs (51); remediation identical modulo OSV attribution (41 findings differ only by OSV provenance/sources/limitations/applicability clause; recommended versions + verification states identical); risk identical modulo the D6 confidence drop (41 findings −5 cold, disclosed via `coverage_limited` + limitation) |
| Isolation adversarial tests | **29 passed** (`tests/test_isolation.py`) + **7 passed** (`tests/test_vulnora_dir.py`, new) — sentinel/SSH/env unreadable, no repo write, symlink escape blocked, socket invisible, seccomp denies ptrace, loopback + metadata unreachable, resource limits enforced, fail-closed; H2 denied-root refusal (ancestor + within directions) and H3 `.vulnora` symlink refusal (exit 2, zero files outside) |
| Auth / scan roots / endpoint | **28 + 25 + 23 passed** (`test_auth` / `test_scan_roots` / `test_endpoint_hardening`) + 12 (`test_scan_jobs`) + 3 (`test_security_status`) — unauthenticated 401 on every protected route, rotation/revocation/CSRF/Origin, traversal + nested-symlink escapes blocked, TOCTOU re-validation, caps + cancellation + cleanup; M1 correct credential never rate-limited; L1 cancelled reports `cancelled`; L4 import validates required fields (400 not 500) |
| Redaction adversarial tests | **70 passed** (34 + 33 + 3) — nested JSON, URLs, PEM blocks, encoded/escaped, exceptions, remediation snippets, reports/exports; H4 quoted short values (`password = "hunter2"`) now masked (16 new tests) |
| Integrity | **21 passed** (`tests/test_integrity.py`) + 45 (`tests/test_cache.py`) — all four binaries hash-verified against vendor checksum files; H1 cache version query now hash-verifies before any exec (fake binary never runs, version `"unknown"`); L5 missing binary is `ok=False, not_found`; M3 Semgrep PATH fallback deleted |
| Independent security review (§13) | **0 Critical; 4 High (H1–H4) + 3 Medium + 5 Low — all fixed with regression tests**; reproductions re-run by the coordinator (H1 fake binary not executed, H2 `$HOME` refused, H3 symlinked `.vulnora` exit 2 with zero files outside, H4 all 8 quoted shapes masked); live auth smoke: unauthenticated/wrong/query-token 401, login 200 + CSRF, `security-status` live (sandbox available, seccomp on, integrity all four verified), scan `/etc` 400/403, scan `$HOME` 400, logout 200 then old cookie 401 |
| Fixture secret audit (§7.5) | `.env.local` is placeholder/fake — no rotation needed, fixture unmodified, never in Git history |
| `git diff --check` | clean |

**Integration defect found and fixed (not a test edit):** a cold CLI scan failed Semgrep with "no report produced" (50 findings). Root cause: `resolve_tool` returned the venv path verbatim from `sys.executable`; invoked as `../.venv/bin/python`, the path contains `..`, which the sandbox cannot exec (only real paths are bound). Fix: canonicalise tool paths with `Path.resolve()`; failure details now carry a redacted stderr snippet. Regression tests added. After the fix the same cold scan gives Semgrep ok, 51 findings, partial only for OSV.

**Remaining limitations (Phase 9):** sandbox works as root on this VM only; OSV unavailable on this VM; Inter font file present locally but absent from GitHub `main` (system-font fallback on a fresh checkout — never substitute a fake); in-memory scan jobs lost on restart; PDF print-only.

## Reproduction commands

> Freeze-era commands (2026-11-29), preserved as history. For the
> current tree use §11.8 instead.

```bash
cd ~/workspace/vulnora
.venv/bin/python -m pytest tests/ -q                                   # 41 passed
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/vulnerable-nextjs-supabase   # prints isolation warning first; 53 findings
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/clean-nextjs-supabase       # 30 findings
PYTHONPATH=cli .venv/bin/python -m vulnora_cli report 3338c6437c37 --project fixtures/vulnerable-nextjs-supabase
PYTHONPATH=cli .venv/bin/python -m vulnora_cli report 4b1afe78c8ae --project fixtures/clean-nextjs-supabase
PYTHONPATH=cli:server .venv/bin/python -m uvicorn app:app --app-dir server --host 127.0.0.1 --port 8000
curl -s http://127.0.0.1:8000/api/assessments
curl -s "http://127.0.0.1:8000/api/findings?assessment_id=3338c6437c37" | python3 -c "import json,sys;print(len(json.load(sys.stdin)))"
ss -tlnp | grep 8000   # expect 127.0.0.1:8000 only
cd web && npm run build
```

## 11. Phase 10 update (2026-12-02, merged tree `754f45d`)

Phase 10 (testing, benchmarking & release) is in progress on branch
`feature/testing-benchmarking-release`. This section records what was
verified for Phase 10 and what is still pending at integration. It
does not rewrite §§1–10: those are the freeze-era record plus the
Phase 9 verification, and they stand as history. Where this section
disagrees with an earlier one, this section governs for the merged
tree.

### 11.1 True baseline — the 812/0 figure is superseded

The Phase 9 record (§10.6, `PLAN-PHASES.md` §Phase 9) says the
backend suite was **812 passed, 0 failed** on the Phase 9 feature
branch (2026-12-01). Re-running the suite on the **merged tree**
gives a different result:

| Suite | Merged tree, 2026-12-02 | Phase 9 feature branch, 2026-12-01 |
|---|---|---|
| Backend (`pytest tests/ -q`) | **806 passed, 6 failed** | 812 passed, 0 failed |
| Frontend (`cd web && npm run test`) | **68 passed (13 files)** | 68 passed (13 files) |
| Production build (`cd web && npm run build`) | **clean** — JS 266.92 kB / 79.19 kB gzip, CSS 32.15 kB / 7.08 kB gzip (re-verified by the docs workstream: build passed in 7.28 s; build wall time varies with machine load, 1.88–7.28 s observed, so only the sizes are pinned) | clean, 1.88 s, same sizes |

All 6 backend failures are the **same class: OSV-cache expiry**.
Each failing test asserts exit 0 / full coverage (or a warm-scan
property) on a fixture whose OSV cache entry aged past its 24-hour
TTL (`VULNORA_OSV_CACHE_TTL_HOURS`, default 24); the cache cannot
refresh on this VM because live OSV is impossible here (the offline-
DB host returns 403 — see §11.6). The failing tests are:

- `test_stage5_state_fixture_migration`
- `test_first_phase4_scan_on_vulnerable_fixture_is_existing_not_new`
- `test_warm_scan_all_existing_first_seen_preserved`
- `test_delete_secret_file_resolves_its_findings`
- `test_recovery_warning_in_cli_output_and_assessment`
- `test_live_tmp_copy_scan_html`

Fixing them is Phase 10 §6 work (workstream 3) via the existing
OSV-only-partial helpers. **No fixture, finding, severity, or
product behaviour is implicated** — the product correctly reports
these scans as partial (exit 3, OSV only); it is the tests that
assert full coverage. The 812/0 figure must not be quoted as the
current state anywhere; `README.md` and `PLAN-PHASES.md` now cite
806/6. **Update (coordinator final run on the finished branch tree,
2026-12-02): the 6 sites are fixed and the full suite is 855 passed,
0 failed (941.52 s); frontend 68 passed; production build clean.**

### 11.2 Fixture assertions — layered counts (raw 97/56 → post-dedup 54 → canonical 51)

Do not quote a single fixture number. There are three layers:

| Layer | Vulnerable | Clean | What it is |
|---|---|---|---|
| **Raw scanner findings** | **97** warm (2 gitleaks + 2 semgrep + 43 trivy + 41 osv + 9 vulnora-check) / **56** cold (OSV unavailable: 2+2+43+0+9) | **0** | `scanner_details` in the assessment JSON (verified on a fresh cold scan 2026-12-02, assessment `aa258d20dec4`). |
| **Post-per-scanner-dedup (Phase 0 frozen baseline)** | **54** (8 critical / 21 high / 21 medium / 4 low) | **0** | The Phase 0 audit count (`PLAN-PHASES.md` §0.1). OSV's 41 findings are all Trivy duplicates (verified by set difference on the stored 2026-12-01 assessment `63bd981f4b88`); Trivy's 2 secret findings duplicate Gitleaks' 2 JWTs in `.env.local`. |
| **Canonical (Phase 5+, enforced)** | **51** (5 / 21 / 21 / 4) | **0** | What the dashboard, reports, and API show. Canonical per-scanner (`summary.by_scanner`): gitleaks 2, semgrep 2, trivy 43, vulnora-check 8 — OSV's 41 corroborate into Trivy findings; the 2 Trivy secret findings merge into Gitleaks. |

The 54 → 51 difference is exactly the Phase 5 service-role
collapse (4 counted findings on one credential — Gitleaks `jwt` in
`.env.local`, Semgrep service-role-in-code in
`lib/supabase-client.ts`, Vulnora `VULNORA-NEXTJS-003` in `.env.local`
and in `lib/supabase-client.ts` — → one canonical finding; the
anon-key canonical was already a singleton after the dedup step, so
it absorbs nothing). The raw 97/56 must remain explainable/traceable; the
canonical 51 is the enforced count. `PLAN-PHASES.md` §Phase 10
previously said E2E tests should "assert the §0.1 counts (54/0)";
that wording was stale for the canonical layer and is corrected
there to the layered assertion.

**Independent cold scans run for this update** (fresh fixture
copies in `/tmp`, `--no-cache`, `VULNORA_MIN_TMP_MB=10`, 2026-12-02):

| Fixture | Result | Assessment | Exit | Scanner statuses |
|---|---|---|---|---|
| Vulnerable (`/tmp/ws6-vuln`) | **51** (5/21/21/4), risk bands **8/17/22/4** | `fd5317ff86f4` | 3 (partial, OSV only) | gitleaks ok 2, semgrep ok 2, trivy ok 43, osv-scanner **unavailable** 0, vulnora-check ok 9 |
| Clean (`/tmp/ws6-clean`) | **0** | `62992c651382` | 3 (partial, OSV only) | osv-scanner unavailable; all other scanners ok, 0 findings |

CVE-2026-75604 on the cold run: severity **critical**, risk **45.0
(medium)**, applicability `not_applicable_in_config`, reachability
`unproven`, confidence `single-source` — the D6 mechanism (OSV
corroboration unavailable, so the finding scores single-source
instead of corroborated). This is the documented behaviour, not a
model defect; do not "fix" the risk model. With a valid OSV cache
(warm scan) the same finding is 50.0 (high) and the bands are
**8/18/21/4** (Phase 9 record, §10.6). Both variants are correct;
which one a run shows depends only on OSV-cache validity.

**Clean fixture history (for traceability):** freeze-era clean was
30 findings (Next 14.2.32 / lodash 4.17.21, §§1–2 above); since the
2026-11-30 dependency upgrades (Next 15.5.29) it scans **0**. The
§§1–2 audit table describes the old dependency tree and is
preserved as history; it does not describe the current clean
fixture.

### 11.3 Cache verification

Verified in Phase 9 (§10.6) and unchanged since: warm == `--no-cache`
finding IDs (51); remediation identical modulo OSV attribution;
risk identical modulo the D6 confidence drop (41 findings −5 cold,
disclosed via `coverage_limited` + the limitation text). Cache
format is **v3** (Phase 7); OSV entries expire after a 24-hour TTL
(`VULNORA_OSV_CACHE_TTL_HOURS`); Trivy entries invalidate exactly
when the vulnerability DB updates (`UpdatedAt` is part of the key).
**Re-verified in Phase 10** (`tests/test_cache_regression.py`,
14 passed): cold (`--no-cache`) == warm == cold again on
substantive findings + risk; `--cache-info` / `--clear-cache`;
invalidation on tree change, Gitleaks config change, rules change,
scanner version change, and Trivy DB change; `store()` refuses
non-ok results; stale format version invalidated; OSV TTL 24 h
default + env override + live expired-entry behaviour; full-scan
fallback on missing and corrupt `state.json`; incremental
new → resolve → reappear with a real Gitleaks JWT finding;
partial-coverage never resolves unobserved findings;
remediation state persists across rescans and flips
completed → reopened exactly on reappearance.

### 11.4 Determinism verification

Determinism of parallel scans (identical finding-id sets across
runs; parallel ids == sequential ids) was verified in Phase 1
(`PLAN-PHASES.md` §Phase 1) and has not regressed in any later
phase's fixture results (51/0 stable from Phase 5 through the §11.2
runs). **Re-verified in Phase 10 as an automated test**
(`tests/test_determinism_real.py`, 7 passed): 3 consecutive real
scans byte-identical on substantive content (IDs, canonical IDs,
severity, evidence, risk scores/bands, remediation, scanner
statuses; raw 56 → 51 merged; bands 8/17/22/4 partial variant);
`--max-workers 1` vs `5` produce identical merged assessments.
Fields that legitimately vary (assessment id / `created_at` /
`previous_assessment_id`, `first_seen` / `last_seen`, `lifecycle`,
`remediation_state_updated_at`, risk `assessed_at` / `computed_at`,
remediation `verified_at`, cache section, durations,
`change_summary` / `lifecycle_summary`) are documented in the test
module docstring and stripped in comparisons.

### 11.5 Security boundary verification

The security boundaries below were verified in Phase 9 (§10.6 and
`PLAN-PHASES.md` §Phase 9) and are **not re-verified in this
section** — the docs workstream ran no security tests and no full
suite; the figures are cited from the Phase 9 record, which stands
unless the Phase 10 independent review (workstream 8) finds
otherwise:

- Isolation adversarial tests: 29 passed (`tests/test_isolation.py`)
  + 7 passed (`tests/test_vulnora_dir.py`) — sandbox as `nobody`
  (uid/gid 65534), read-only project, no network, seccomp, fail-closed.
- Auth / scan roots / endpoint hardening: 28 + 25 + 23 passed, plus
  12 (`test_scan_jobs`) + 3 (`test_security_status`) — unauthenticated
  401 on every protected route, rotation/revocation/CSRF/Origin,
  traversal + nested-symlink escapes blocked, TOCTOU re-validation.
- Redaction adversarial tests: 70 passed — nested JSON, URLs, PEM
  blocks, encoded/escaped, remediation snippets, reports/exports.
- Integrity: 21 passed (`tests/test_integrity.py`) + 45
  (`tests/test_cache.py`) — all four binaries hash-verified against
  vendor checksum files.
- Independent security review (§13 in the Phase 9 record): 0
  Critical, 4 High + 3 Medium + 5 Low, **all fixed with regression
  tests**.
- Live auth smoke (Phase 9): unauthenticated/wrong/query-token 401,
  login 200 + HttpOnly cookie + 43-char CSRF, scan `/etc` 400 with
  CSRF / 403 without, scan `$HOME` 400.

Spot-checks performed for this update (code reading only, 2026-12-02):
the six Phase 9 security docs were checked against the
implementation and **no concrete inaccuracy was found** —
`vulnora_` token prefix + 256-bit generation + SHA-256-only storage
in `server/data/auth.json` (0600) + 12 h HttpOnly session cookie +
in-memory CSRF (`server/auth.py`); denied dirs `/etc /proc /sys
/dev /root` plus `$HOME/.ssh/.gnupg/.aws` (`server/app.py`
`_DENIED`/`_denied_dirs`); sandbox uid/gid 65534, `--cap-drop ALL`,
`--unshare-net` (`cli/vulnora_cli/sandbox.py`); `tools/checksums.json`
manifest present; `requirements-semgrep-hashed.txt` pins exactly 31
packages with hashes (Semgrep 1.79.0); threat model T1–T15 all
present (`docs/THREAT-MODEL.md`); sandbox root-only limitation
stated in `docs/SCANNER-ISOLATION.md`. If the Phase 10 independent
review contradicts any of this, the review governs.

### 11.6 Environment requirements

- **Scanners (verified on this VM, 2026-12-02):** Gitleaks 8.30.1,
  Semgrep 1.79.0 (pip), Trivy 0.76.2, OSV-Scanner 2.7.1,
  Bubblewrap 0.9.0. Binaries are SHA-256-verified against
  `tools/checksums.json` before execution; a mismatch makes the
  scanner unavailable, never silently run.
- **OSV is unavailable on this VM and cannot be provisioned here:**
  sandboxed OSV runs offline-DB only and no offline DBs are cached;
  the DB host returns 403. Every cold scan is therefore partial
  (exit 3, OSV only). The finding total is still 51 because Trivy
  corroborates the same CVEs, but cold scans lack OSV provenance
  and OSV-attributed remediation detail; warm scans keep the cached
  OSV results. Any host that provisions the OSV DBs gets full
  coverage (exit 0) and the 8/18/21/4 band variant.
- **Sandbox host dependence:** the Bubblewrap sandbox works as root
  on this VM only; as an unprivileged user it fails and scans fail
  closed (scanners unavailable, never unsandboxed). The CLI prints
  the live probe result at the start of every scan; the probe is
  the arbiter on any host. Docker/Podman/firejail are absent on
  this VM. Do not scan arbitrary untrusted repositories when the
  sandbox is unavailable or in the dev-only unsafe mode
  (`VULNORA_UNSAFE_NO_SANDBOX=1`, never the default).
- **Disk:** `/tmp` is a 512 MB tmpfs against the 500 MB pre-flight
  floor (`VULNORA_MIN_TMP_MB`, default 500). Set
  `VULNORA_MIN_TMP_MB=10` for fixture scans and tests on this VM;
  leftover pytest scratch can otherwise spuriously fail real-scan
  tests until cleaned.
- **Server:** binds `127.0.0.1:8000` only (no `--host` option
  exists); token-authenticated; scan roots default-deny
  (`VULNORA_SCAN_ROOTS` unset → `$HOME` only).

### 11.7 Known limitations (carried forward, unchanged)

Sandbox as root on this VM only; OSV unavailable on this VM;
Inter font file present locally but absent from GitHub `main` as
last verified 2026-12-01 (dashboard falls back to system fonts on
a fresh checkout — never substitute a fake font file; re-verify at
release); in-memory scan jobs lost on restart; PDF is print-to-PDF
only; `GET /api/assessments/{id}` has no top-level `total` (the
frontend works around it with a tested fallback); no call-graph or
runtime evidence (dependency reachability always unproven);
credential liveness unknowable; redaction is structured, not a
guarantee (see §4 and `docs/REDACTION.md` §8); dependency coverage
is lockfile-bound; `BENCHMARKS.md` does not exist yet (workstream
4 — the harness `scripts/benchmark.py` landed during this update,
but no benchmark numbers are published yet); CI workflows exist as
untracked files (`.github/workflows/ci.yml`,
`.github/workflows/real-scanners.yml`, workstream 5) but no green
run on the release commit has been recorded yet; the visible
`prototype` header label in the
dashboard is still present (`web/src/components/AppHeader.tsx`) —
its removal is workstream 7's UI addendum, not yet landed at time
of writing.

### 11.8 Reproduction commands (Phase 10)

```bash
cd ~/workspace/vulnora
git branch --show-current            # expect feature/testing-benchmarking-release; never main
.venv/bin/python -m pytest tests/ -q   # true baseline 2026-12-02: 806 passed, 6 failed (OSV-cache-expiry class, §11.1)
cd web && npm run test               # 68 passed (13 files)
cd web && npm run build              # clean; JS 266.92 kB / 79.19 kB gzip

# Fixture scans (fresh copies; never scan the fixtures in place — scans write .vulnora/ into the target)
rm -rf /tmp/vuln-v /tmp/vuln-c && cp -r fixtures/vulnerable-nextjs-supabase /tmp/vuln-v && cp -r fixtures/clean-nextjs-supabase /tmp/vuln-c
VULNORA_MIN_TMP_MB=10 PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan /tmp/vuln-v --no-cache   # expect 51 (5/21/21/4), bands 8/17/22/4, exit 3 partial OSV-only
VULNORA_MIN_TMP_MB=10 PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan /tmp/vuln-c --no-cache   # expect 0, exit 3 partial OSV-only
# Warm scan (second run on the same copy) reuses the cache; expect exit 0 only if the OSV cache is valid (≤24 h old)
VULNORA_MIN_TMP_MB=10 PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan /tmp/vuln-v              # expect 51, bands 8/18/21/4 if OSV cache valid

# Scanner versions
bwrap --version; tools/gitleaks --version; tools/trivy --version | head -1; tools/osv-scanner --version; .venv/bin/semgrep --version
```


## 12. Phase 11: authorized deployed-page audit

Development verification on 2026-12-26, using the integrated Phase 11 changes
against the Phase 10 baseline `b5de2f4`:

- 308 Python tests passed (including 85 subtests): website transport, headers,
  static HTML, CLI/reporting and authenticated API, plus selected existing
  authentication, endpoint-hardening, scan-root, checks, discovery, normalization,
  redaction and risk regressions.
- 82 frontend tests passed across 14 test files. The TypeScript/Vite production
  build succeeded. Existing React Router warnings and optional Inter font warning
  remain.
- Local Chromium browser verification used synthetic same-origin API responses
  for consent, partial findings, and responsive layouts. Transport tests used
  synthetic responses and controlled local TLS connections, not public targets.
- CLI help and refusal of missing authorization or loopback targets passed;
  Python compilation and diff whitespace validation passed.
- The five new website test modules are included in the existing CI test groups.

No external website was contacted for verification. These results are not a
full release or production-security certification: live authorized deployments,
the separate real-scanner integration suite, and remote CI are not verified by
these runs. See [Website audit](docs/WEBSITE-AUDIT.md) for coverage boundaries.


## 13. Phase 12: web application testing and confidence

Development verification against merged Phase 11 baseline `fd8499e`:

- 374 Python tests and 166 subtests passed across website transport, headers,
  markup, CLI/reporting, API, controlled web fixture and selected existing
  authentication, scan-root, endpoint, checks, discovery, normalization,
  redaction and risk regressions.
- Seven tests exercise the real audited request through a local HTTPS fixture
  (actual TLS hostname check and HTTP parser) via the CLI and authenticated API.
  Hardened and review-needed pages, redirects, non-HTML, unavailable responses,
  wrong certificate hostname and authorization refusal are exercised.
  The strengthened review fixture validates new Phase 12 rule IDs and an
  inclusive severity gate; its rerun passed all seven tests.
- All 88 frontend tests passed across 14 files with two Vitest workers. The
  first heavily parallel run had one timeout in the unchanged FindingDetail
  remediation test; the limited-worker rerun passed that test and the entire suite.
- The production dashboard was tested in local Chromium at 390 px and 1280 px
  with intercepted synthetic same-origin API fixtures: consent, severity filtering,
  complete JSON download and reset, no horizontal overflow or target requests.
- The backend test-group guard passed (48 files, each included once).
- No external deployment was contacted, no forms submitted and no browser
  subresources requested from a target. These results are not confirmation
  of live Vercel deployment behavior, exhaustive vulnerability detection or
  a production security guarantee.

- The TypeScript/Vite production build passed (the existing optional Inter font warning remains).


## 14. Phase 13: passive audit hardening and report trust

Development verification against merged Phase 12 baseline `3f519f8` (2026-12-28):

- **244 website tests and 207 subtests passed** in the final integrated tree,
  independently rerun using Python 3.12, FastAPI 0.169.1 and the existing
  controlled HTTPS fixture. This covers bounded framing, safe cookie
  projection, static HTML checks, explicit authorization, API request
  limits, report validation and CLI failure/exit semantics.
- A broader selected backend run reported **501 passed, 7 failed** and
  207 subtests passed. All seven failures were reproduced on pristine
  Phase 12 in the same environment: one assumes the checkout is inside
  the home scan root; six depend on available real-scanner/cache state
  (the Bubblewrap probe was unavailable). No isolation bypass was enabled.
- **112 frontend tests passed** across 14 files (44 website tests), and the
  TypeScript/Vite production build succeeded. A real-browser smoke run was
  not completed because Chromium was unavailable. Existing optional font
  and third-party deprecation warnings remain.
- Python compilation, installable package, CLI help, missing-consent
  refusal, dependency consistency and CI test-group inventory (48/48)
  passed. Independent review found no remaining blocker in the changed
  paths.

The website tests use synthetic data and controlled loopback HTTPS only.
The work does not contact public deployments, execute page content or add
requests beyond the original authorized single GET. Full real-scanner
verification and hosted CI are separate from these local results; this
is not a production-security certification.

## 15. Phase 14: Dashboard and experience

2026-12-28, merged Phase 13 base `b0706721f6b8176c39bb3e87f91946a25fabaf84`.

The integrated changes are frontend and documentation only. API client, report
validation, backend, scanner code, dependencies and CI workflows are unchanged.

- Final `npm test -- --maxWorkers=1 --no-file-parallelism`: **127 passed,
  15 test files**. This run used the existing test timeouts. Earlier parallel
  runs had CPU-contention timeouts. A history fixture also found a reversed
  chronological comparison link; the implementation now sorts by scan time
  and passes the existing assertion, rather than changing that assertion.
- TypeScript compilation and Vite production build: passed (65 transformed
  modules). CI test inventory: 48 backend test files each referenced once.
- Chromium 158: 36 screen-state/viewport checks (12 each at 320px, 390px
  and 1440px), no detected axe-core 4.14.1 WCAG A/AA violations, exactly
  one main heading and no document-level horizontal overflow. Verified
  keyboard navigation, skip link, mobile menu dismissal and focus restoration.
- Controlled website fixture: authorization required for each single API
  submission, severity filtering and full redacted JSON download are local,
  clearing results works, and there are no unexpected or external requests.
  The local scan refusal state remains visible. No public sites were contacted.
- Independent Chromium smoke used the actual loopback FastAPI backend and
  a temporary SQLite database with a stored assessment fixture: protected
  401, login, HttpOnly session cookie, no bearer token in browser storage,
  navigation, and logout all passed. No new scan was run.
- Exhaustive manual accessibility, cross-browser and live deployment
  verification are not claimed. Hosted CI is separate from this local result.
