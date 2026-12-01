# Vulnora

**Build with AI. Verify with Vulnora.**

Vulnora is a local-first application security auditor for individual developers and indie SaaS builders. Point it at a project on your own machine and it finds vulnerabilities, insecure configurations, and leaked secrets — with evidence for every finding and no source code ever leaving your machine.

> **Warning: Scanner isolation is NOT implemented in this version. Do not scan arbitrary untrusted repositories.**
>
> Scanners run as your user, with full filesystem access. Only scan projects you trust.

**Status:** under active development — Phases 0–4 complete (see [PLAN-PHASES.md](PLAN-PHASES.md)). The frozen 2026-11-29 snapshot and its validation are recorded in [VALIDATION.md](VALIDATION.md). This is not a production-security claim.

---

## What it does

- **Scans local projects** with established tools — no reinvented scanners:
  - [Gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 — leaked secrets
  - [Semgrep CE](https://semgrep.dev/) 1.79.0 — code patterns, using **Vulnora-owned rules only** (`rules/`)
  - [Trivy](https://github.com/aquasecurity/trivy) 0.76.2 and [OSV-Scanner](https://github.com/google/osv-scanner) 2.7.1 — known dependency vulnerabilities, corroborated against each other
- **Adds Vulnora's own checks** for the first supported stack, **Next.js + Supabase**:
  - Server Actions and API routes without authentication
  - `NEXT_PUBLIC_` exposure of service-role keys and secrets
  - Middleware-only authentication
  - Supabase Row Level Security disabled, `USING (true)` policies, and policies missing `WITH CHECK`
- **Normalises everything into one finding schema** — every finding carries its scanner source, rule, file and line evidence, severity, and provenance. A finding is either from a real scanner run or an explicitly labelled Vulnora check. Nothing is faked.
- **Redacts secrets before storage or display** — stored reports never contain a raw secret value.
- **Shows results in a dashboard** — React + TypeScript + Vite + Tailwind, dark interface, with projects, assessments, findings, and per-finding evidence and remediation guidance.

## How to read a finding

Severity and exploitability are **not the same thing**, and Vulnora keeps them separate:

| Field | What it means |
|---|---|
| **Dependency vulnerability** | The installed version is in the affected range for a known CVE/GHSA. |
| **Application applicability** | Whether the vulnerable code path is present in *this* scanned configuration. |
| **Reachability** | Whether the vulnerable function was shown to be called by this application. Usually **unproven** — there is no call-graph or runtime analysis in this version. |
| **Confidence** | How the finding was established: verified, corroborated by two scanners, single-source, or hypothesis. |

Severity is the vulnerability's severity (GHSA/CVSS where available). A critical dependency finding is therefore **not a confirmed exploitable vulnerability** in your application — the dashboard and reports label this explicitly on every dependency finding.

## Quick start

```bash
# 1. Clone and install Python dependencies
git clone https://github.com/sriram-gt/vulnora.git
cd vulnora
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# 2. Scanner binaries
# tools/ is not committed to the repo. Install the scanners yourself:
#   gitleaks 8.30.1, osv-scanner 2.7.1, trivy 0.76.2
# Semgrep comes from pip (see requirements.txt).
# Binaries are resolved in order: $VULNORA_TOOLS, tools/ in the repo, then $PATH.
# If a scanner is missing, the assessment records it as
# scanner-unavailable / Not Verified — never faked.

# 3. Scan a project (prints the isolation warning first)
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/vulnerable-nextjs-supabase
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/clean-nextjs-supabase

# 4. Local report (JSON + HTML)
PYTHONPATH=cli .venv/bin/python -m vulnora_cli report <assessment-id> --project fixtures/vulnerable-nextjs-supabase

# 5. Backend + dashboard — loopback only
PYTHONPATH=cli .venv/bin/python -m vulnora_cli serve
# FastAPI on http://127.0.0.1:8000 — binds 127.0.0.1 only; there is no --host option

cd web && npm install && npm run dev
# Vite on http://127.0.0.1:5173 — proxies /api to :8000
#
# Dashboard pages (all numbers come from the API; nothing is mocked):
#   /            Overview — latest assessment: severity + risk-band
#                distributions, scanner coverage, recent assessments.
#   /findings    Every finding from every stored assessment, filterable
#                by severity and source scanner.
#   /assessments Assessment history, grouped by project, newest first:
#                status (completed / PARTIAL), scanner coverage, risk
#                distribution, lifecycle counts, remediation changes,
#                and a comparison picker for projects with 2+ scans.
#   /reports     Exports per assessment: HTML, JSON, and Print / PDF.
#   /compare     Assessment comparison (also reached from /assessments):
#                introduced / resolved / not-observed findings, severity
#                and risk changes, remediation changes, scanner-coverage
#                differences. Risk scores are compared only when both
#                assessments share one risk-model version.
#   /scans       Start a scan and watch it live: stage-based progress
#                (no percentages) plus per-scanner status as each
#                scanner reports. A second scan while one runs is
#                rejected (409) naming the running job.
#   /settings    Server status (live /api/health), stored-data counts,
#                and the real CLI cache commands. No decorative settings.
#
# Scan jobs (Phase 8 Milestone 3): POST /api/scans returns 202 with a
# job id immediately; poll GET /api/scan-jobs/{job_id} for the stage
# (queued / starting / scanning / importing / done / failed) and the
# per-scanner state. Jobs are in-memory only — a server restart loses
# them (GET is then 404); an assessment a killed scan managed to write
# can still be imported with POST /api/assessments/{aid}/import.
#
# Frontend tests: cd web && npm run test   # Vitest + Testing Library

# 6. Tests
.venv/bin/python -m pytest tests/ -q   # 597 passed (Phase 8 review, 2026-12-01: 591 + 6 review-fix regressions)
cd web && npm run build
```

## Scan reliability

A failed scanner never masquerades as a clean scan. Every scanner reports a
structured status, and the assessment records it.

**Exit codes for `vulnora scan`:**

| Code | Meaning |
|---|---|
| `0` | All requested scanners completed successfully. |
| `2` | Invalid invocation, or an unusable scan environment (pre-flight failure: no usable temp directory). No assessment is written. |
| `3` | Assessment completed, but one or more requested scanners failed. The assessment **is** saved with all valid findings, and the summary is marked `PARTIAL` with a warning: `WARNING: N of M scanners failed. Results are incomplete. Review scanner_status.` |

`--no-fail-on-error` restores exit `0` for scripts that need the old behaviour (the warning is still printed).

**Scanner statuses** (per scanner, in `scanner_status` and the structured
`scanner_details` in the assessment JSON): `ok`, `unavailable` (binary
missing — the other scanners still run), `timeout`, `failed`, `invalid_output`
(empty, malformed, or wrongly structured report), `not_applicable` (OSV with
no lockfile — expected, not a failure). A missing binary never aborts the
assessment. `incomplete_scanners` lists the scanners whose results are
incomplete; the dashboard/server return `partial: true` for such assessments.

**Useful flags and environment variables:**

| Flag / variable | Default | Meaning |
|---|---|---|
| `--max-workers N` / `VULNORA_MAX_WORKERS` | 4 (1–8) | Concurrent scanners. |
| `--scan-timeout SECONDS` / `VULNORA_SCAN_TIMEOUT` | 600 s | Cumulative scan budget. Still-running scanner processes (and their children) are terminated at the deadline and marked `timeout`; completed scanners' findings are preserved. |
| `VULNORA_MIN_TMP_MB` | 500 | Minimum free space the temp directory must have. |

**Temporary storage:** before any scanner runs, the CLI checks that the system
temp directory exists, is writable, and has enough free space. If it is
unusable, the scan falls back to a repo-local `<project>/.vulnora/tmp`
(which is verified the same way) and reports which directory is in use. If
neither is usable the scan fails fast with exit `2`.

**Retries:** transient network failures (OSV API, Trivy database download)
are retried at most twice, with exponential backoff (about 2 s, then 4 s,
plus jitter). Missing binaries, timeouts, and persistent malformed reports
are never retried. Retry counts are recorded per scanner in
`scanner_details`.

**OSV exit codes:** OSV-Scanner exits `1` when vulnerabilities are found —
that is a normal successful outcome, not a failure. Any other non-zero exit
(e.g. `127` on a network failure, which writes a valid-looking *empty*
report) marks OSV `failed` while preserving any valid findings parsed.

## Scanner cache

Repeated scans of an unchanged project reuse validated scanner results
instead of re-running the scanners. The cache lives in the scanned
project's own `<project>/.vulnora/cache/` directory — local only, never
uploaded, never shared between projects.

**How it works:** each scanner's result is stored under a cache key that
is a content hash of everything that can change that scanner's results.
A second scan with identical inputs serves all five results from the
cache (a warm scan takes ~0.3 s on the fixtures, vs ~4–6 s cold). The
assessment records per-scanner `cached` / `cache_status` in
`scanner_details` and a top-level `cache` summary (`hit` / `miss` /
`invalidated` / `disabled`), and the CLI prints `[cached]` next to a
cached scanner — a cached result is never reported as freshly executed.

**Cache key composition (per scanner):**

| Scanner | Key includes |
|---|---|
| Gitleaks | Source-tree content hash, config (`.gitleaks.toml` if present), version, arguments |
| Semgrep | Source-tree content hash, Vulnora-owned rules (`rules/`), version, arguments |
| Trivy | Source-tree content hash, lockfiles, vulnerability-database `UpdatedAt`, version, arguments |
| OSV-Scanner | Lockfiles/manifests, version, arguments (plus the TTL below) |
| Vulnora checks | Checked files' content, discovery result, check-implementation hash |

Keys are content hashes, never modification times. Only a result with
status `ok` is ever stored — failed, timed-out, unavailable, and
`invalid_output` results are never cached, and a cache miss is never
zero findings: the scanner simply runs.

**Freshness:** Trivy entries are invalidated exactly when the
vulnerability database updates (its `UpdatedAt` is part of the key); if
the DB metadata cannot be read at all, Trivy results are not cached.
OSV is network-backed, so an unchanged lockfile does not prove the
intelligence is unchanged: OSV entries expire after a conservative TTL
of **24 hours** (`VULNORA_OSV_CACHE_TTL_HOURS` to change it).

**Cache format is v2 (Phase 5).** After the upgrade the first scan is
cold — v1 entries are invalidated, never served — and the second scan
is warm with finding IDs identical to `--no-cache`. `--cache-info`
reports the format version.

**Controls:**

| Flag | Meaning |
|---|---|
| `--no-cache` | Disable cache reads and writes for this scan. |
| `--clear-cache` | Delete the project's local cache and exit without scanning. |
| `--cache-info` | Print cache statistics (entry count, size, format version, per-scanner entries, last activity) and exit without scanning. |

**Privacy:** cached entries hold only already-redacted normalized
findings — never raw scanner output and never unredacted secrets. A
cache failure (corrupt entry, interrupted write, unreadable directory)
never prevents a normal scan: the entry is discarded and the scanner
runs. Writes are atomic (temp file + rename) and lock-guarded, so
concurrent scans cannot leave a partial entry.

**Known limitations:** superseded entries are kept (reverting a file
re-hits the old key) and accumulate until `--clear-cache` or cleanup;
a missing scanner binary changes the version component of the key, so
a stale entry is never served for a scanner that can no longer run.
Scanners never report findings from Vulnora's own `.vulnora/`
directory (assessments, reports, cache) — it is out of scope, the same
way discovery skips it.

## Finding history & incremental scanning

Every project gets a stable identity — `sha256("vulnora-project-v1|repository|" + resolved path)` — and a per-project history in `<project>/.vulnora/history.json`. Findings are identified by a content fingerprint (`rule|asset|line`), so `first_seen` is set once and never rewritten, `last_seen` updates only on a successful observation, and a finding that disappears after a sufficiently covered rescan is marked `resolved` (kept in history, never deleted) instead of vanishing. The automated lifecycle (`new` / `existing` / `resolved` / `reappeared`) is separate from the human disposition (`open` / `acknowledged` / `false-positive` / `resolved`), which belongs to the project — a status change is visible in every assessment view of that finding, and a scan never overwrites it.

**How a scan decides what to do:** each scan takes a content-hash snapshot of the tree (`.vulnora/state.json`) and diffs it against the previous one. Semgrep runs scoped over changed + added files only when the Vulnora-owned rule pack passes its documented file-locality audit (`rules/FILE-LOCALITY-AUDIT.md` — all 5 rules file-local); scoped results are never cached and never resolve findings outside the target set. Gitleaks, Trivy, and OSV always run full (or cache-hit), and the Vulnora checks always run whole. Any uncertainty — missing or corrupt state, hashing failure, a changed rule pack — falls back to a full scan. A finding resolves only when every scanner that produced it completed `ok` and covered its asset; a failed, timed-out, or omitted scanner never resolves anything, and a failed scan is never reported as clean.

**History safety:** history writes are atomic (temp file + rename) under a stable `.vulnora/history.lock` (`flock`, never on `history.json` itself). A corrupt history file is preserved as `history.json.corrupt.<timestamp>`, never deleted; recoverable dispositions are restored from assessment snapshots, unrecoverable ones are marked explicitly `"unknown"` (never silently reset to `open`), and only `vulnora history acknowledge-recovery --project <path> --finding <id> --status <value>` can re-set one — one finding per invocation. Ordinary disposition changes go through the API:

```
PATCH /api/assessments/{aid}/findings/{fid}/status   {"status": "acknowledged"}
GET  /api/projects/{project_id}/history-consistency  # + POST to repair from history.json
```

`history.json` is authoritative; the server's SQLite is a projection of it. The PATCH endpoint validates the project path and identity first (403/409), writes `history.json` first, and only then updates SQLite — a failure returns 5xx and never reports success.

**Reconciliation (Phase 8 Milestone 1).** Imports and scans report how the projection sync went in the response (`projection_sync: {"status": "ok" | "failed" | "skipped", ...}`) instead of silently succeeding when the sync failed — e.g. `history_corrupt` when `history.json` cannot be read at import time (the assessment is still stored; the projection is repaired later). `GET /api/projects/{project_id}/history-consistency` reports per-finding mismatches, checksum mismatches, and `assessment_not_merged` — a stored assessment whose findings `history.json` never learned about, the signature of an import interrupted after the assessment rows committed but before the history merge. `POST` to the same path repairs by re-merging any such stored assessments into `history.json` with the import-time merge and then re-deriving the projection from `history.json` (never the reverse), and returns a `repair` report of what it did. Findings served by the API carry `projection_stale: true` while the projection disagrees with `history.json`. Full detail: `docs/STORE-RECONCILIATION.md`.

## Finding normalization & groups

One underlying issue, one finding — without losing information. A
finding keeps its per-scanner fingerprint id (`rule|asset|line`), and
a **canonical id** groups the findings that are the same issue seen
by different scanners:

- **Canonical merge.** Findings for the same issue merge into one
  canonical finding (id = `sha256(canonical key)[:16]`) that unions
  *all* fields: every contributing rule id, every source scanner,
  the complete evidence union, severities and CVSS per source, fixed
  versions, remediations, and CWEs. The display severity is the
  highest member severity, and a severity disagreement between
  sources is recorded explicitly (`severities_by_source`,
  `severity_disagreement`) instead of being averaged away. Every
  member id stays recoverable in `merged_from`, and old member ids
  stay resolvable: history keeps an `id_aliases` map (mirrored in
  the server's `finding_id_aliases` table, keyed by
  `(old_id, project_id)`), and a PATCH on an old id returns 200 on
  the canonical finding with `resolved_from` naming the old id.
- **Secret identity.** Secrets merge only when they are provably the
  same credential: a 16-hex HMAC token derived from the credential
  value with a project-local key (`.vulnora/identity.key`, mode
  `0600`, never uploaded, committed, or included in any payload).
  Two different credentials sharing a key name never merge, and a
  secret whose credential cannot be resolved is never merged on
  key-name alone — the report says so explicitly ("Credential
  identity unresolved — not merged"). No raw secret value, HMAC
  preimage, or key material appears in any assessment, report, or
  server payload; only the 16-hex token is stored.
- **Finding groups.** Overlapping but distinct checks are grouped,
  not merged — e.g. the RLS checks on one table (disabled RLS vs
  `USING (true)` vs missing `WITH CHECK`) form one group whose
  members keep their own severity, disposition, and lifecycle, and
  still count individually in the total. Groups are listed in the
  assessment JSON (`finding_groups`) and in the HTML report.
- **Evidence is never truncated in storage.** The stored finding
  carries the complete deduplicated evidence union (no cap, no
  `evidence_truncated` field). Only the HTML report limits
  presentation: the first 10 excerpts render inline and the rest sit
  behind a plain `<details>Show all N excerpts</details>` expand.
  Evidence carried forward from an earlier scan is marked
  "(carried forward — not observed this scan)".

**The 54 → 51 change (Phase 5, 2026-12-01).** Before Phase 5 the
vulnerable fixture reported 54 findings because one exposed
Supabase service-role credential was counted four times (Gitleaks
`jwt` + Trivy `jwt` + Semgrep service-role + Vulnora
`VULNORA-NEXTJS-003`). Those four are now one canonical finding
(5 critical, 21 high, 21 medium, 4 low = 51 total); the clean
fixture is unchanged at 0. Nothing was deleted or suppressed: the
merged finding carries all four contributing rules, all four
sources, and the full evidence union, and the per-scanner raw counts
are unchanged. A finding that disappears from the total because it
merged is still recoverable in full from `merged_from`.

## Remediation intelligence

Every finding now carries a structured remediation
(`remediation_detail`), computed after the canonical merge from the
union of member evidence — one remediation per underlying issue,
never conflicting duplicates from several scanners.

- **Dependency findings** name the exact package, ecosystem (npm),
  lockfile-confirmed installed version, and the smallest appropriate
  safe upgrade among the fixed versions recorded in the scan, with
  the declared constraint and its compatibility status. Examples
  from the vulnerable fixture: CVE-2025-29927 → upgrade `next`
  14.0.0 to **14.2.25** (verified); CVE-2026-119348 → **15.5.29**
  (partially verified — a major upgrade, compatibility unproven),
  not the display maximum 16.4.5. No fixed version is ever invented;
  findings without one say so explicitly (`no_known_fix`).
- **Verification** is a structured state, not a claim:
  `verified` (authoritative fix + cross-source agreement +
  lockfile-confirmed installed version + compatible upgrade),
  `partially_verified`, `unverified`, `no_known_fix`,
  `not_applicable`. Configuration findings can reach at most
  `partially_verified` — a templated suggestion is never promoted to
  verified. Every remediation carries provenance (source, advisory
  id, URL, verification timestamp, version info). A best-effort npm
  registry check answers only "does this version exist" and never
  changes the verification state.
- **Configuration / application findings** get rule-specific
  guidance with the affected file and line: each RLS finding gets
  its own remediation (enable RLS vs tighten a permissive predicate
  vs add `WITH CHECK`); service-role exposure gets rotation +
  server-side handling; the anon key is public by design, so its
  remediation says so and makes RLS the fix. Suggested patches come
  only from canonical patterns or file content actually read at scan
  time, are always labelled untested, and are never applied by
  Vulnora.
- **Remediation state** (`not_started / in_progress / completed /
  dismissed / reopened`) is tracked per canonical finding across
  scans in `history.json` and the server projection. It survives
  rescans, is never overwritten by a recommendation refresh, and is
  distinct from finding resolution: a finding disappearing does not
  complete its remediation, and marking a remediation completed does
  not resolve the finding. A completed remediation whose finding
  reappears under complete coverage is reopened explicitly. Change
  it with `vulnora history remediation-state --project <path>
  --finding <id> --state <value>`, with PATCH
  `/api/assessments/{aid}/findings/{fid}/remediation-state`, or from
  the dashboard FindingDetail page. The HTML report and FindingDetail
  show the remediation, its verification, versions, provenance,
  patch, limitations, and current state.

## Risk engine

Every canonical finding now carries a deterministic risk assessment
(`risk`, model `risk-model-v1`), computed post-merge from the union
of member evidence — one risk record per underlying issue. Risk is
**separate from severity**: severity stays the vulnerability's
severity (GHSA/CVSS where available) and is never changed by risk.

- **Formula (documented in [docs/RISK-MODEL.md](docs/RISK-MODEL.md)):**
  `score = severity base (critical 100 / high 75 / medium 50 / low 25
  / info 5) + applicability (applicable 0 / unknown −5 /
  not-applicable-in-config −40) + reachability (proven 0 / unproven
  −10 / unreachable −50) + confidence (verified 0 / corroborated 0 /
  single-source −5 / hypothesis −15) + exposure (high +10 / medium +5
  / low 0 / unknown 0)`, clamped 0–100, bands critical ≥75 / high ≥50
  / medium ≥25 / low ≥10 / minimal <10. Every factor's contribution
  is stored on the assessment, so the score is reproducible by hand.
- **Applicability** (`applicable / not_applicable_in_config /
  unknown`) is about this scanned configuration, with evidence — never
  applicable merely because a package exists, never inapplicable
  without concrete evidence. **Reachability** (`proven / unproven /
  unreachable`) is proven only by positive evidence; dependency
  reachability stays `unproven` because there is no call-graph or
  runtime evidence in this version — `unreachable` is never assigned.
  **Confidence** stays categorical and is never a percentage.
  **Exposure** uses only evidence already available (browser-exposed
  credential, unauthenticated endpoint, RLS disabled); unknown
  exposure is unknown, never low.
- **CVE-2026-75604 migrated:** the VALIDATION.md §2 verdict is now
  structured data — applicability `not_applicable_in_config`
  (re-derived live: no `pages/` directory, App-Router-only),
  reachability `unproven`, risk **50.0 (high)**, severity kept
  **critical**. See VALIDATION.md §10.4 and docs/RISK-MODEL.md §5.
- **CVSS provenance** is now preserved per authority (GHSA/NVD/OSV):
  score, version (parsed from the vector — a V4 score is never stored
  as V3), and vector string. Conflicting scores are flagged
  structurally (`cvss_disagreement`, spread ≥ 1.0); missing CVSS is
  unavailable, never invented.
- **Coverage:** a partial scan never resolves a finding or marks anything safe, and never changes severity, applicability, reachability or exposure. The one factor it can move is confidence — a finding that would have been corroborated by the failed scanner is scored single-source instead, a drop bounded to 5 points, always disclosed via `coverage_limited` and the limitation (D6, decided 2026-12-01).
  Unknown evidence never makes a finding artificially low-risk.
- Risk is stored on the history record (resolved findings carry the
  risk they had when last observed), summarised per assessment as
  `by_risk_band`, and shown in the HTML report (Risk column + risk
  block, next to the unchanged Severity column) and the dashboard
  Finding detail page, from real backend data. Old assessments render
  "Risk not assessed" instead of a fabricated score. No AI, no
  exploitation, no call-graph scanner was added; the cache format
  moved 2 → 3 for the parse-time CVSS fields (risk itself is
  post-merge and never cached).

## Findings & risk in the dashboard (Phase 8, Milestones 4–5)

- **Findings page — one row per canonical finding.** Findings for the
  same underlying issue are grouped into a single row (latest
  assessment wins), expandable to show every contributing scanner's
  evidence, its own severity and rule, and the original member
  finding IDs. Each row shows severity and, separately, risk band +
  risk score (risk-model-v1, from the backend engine — the frontend
  never recalculates risk), plus a remediation-state indicator.
- **Server-side query.** `GET /api/findings` with any of `page`,
  `page_size`, `sort_by`, `sort_dir`, `q`, `severity`, `risk_band`
  (incl. `unassessed`), `scanner`, `category`, `applicability`,
  `reachability`, `remediation_state`, `assessment_id` returns a
  paged envelope `{items, total, page, page_size, total_pages,
  by_severity, by_risk_band}` — filtering, search, sorting and
  pagination all run in SQL, and the risk distribution on the page
  is rendered from the server's facet counts over the same filtered
  set. Called with only `assessment_id` / `severity` it still
  returns the legacy plain list. Navigating to an old member ID
  resolves through the alias map to the canonical finding.
- **Finding detail** shows title/description, canonical ID, member
  IDs, severity, risk score + band + applicability + reachability +
  confidence + exposure + contributions + explanation + model
  version, CVSS per authority, evidence, affected asset + location,
  scanner provenance, first/last seen, lifecycle/disposition,
  remediation recommendation + verification + recommended versions,
  remediation state + its append-only history, and limitations.
  Fields the backend did not return read "not available" — nothing
  is invented. Severity is never replaced by risk, and the page
  keeps the explainer that severity is not equivalent to
  exploitability or practical risk. Remediation-state changes go
  through the real PATCH endpoint and the page re-fetches the
  server-confirmed state.
- Reports/exports and assessment history comparison are Phase 8
  Milestones 6–7 (below); the premium UI redesign is Phase 8
  Milestones 8–9 (below).

## Reports, exports & comparison (Phase 8, Milestones 6–7)

- **Reports page (`/reports`).** One row per stored assessment with
  HTML, JSON and Print / PDF exports. Every export is generated from
  the same stored assessment the dashboard shows — the HTML export
  is the existing CLI report renderer (`cli/vulnora_cli/report.py`
  `render_html`) run server-side (`GET /api/assessments/{aid}/export/html`),
  the JSON export is the assessment JSON itself
  (`GET /api/assessments/{aid}/export/json`, same data as
  `GET /api/assessments/{aid}`), so the export cannot drift from the
  dashboard: same finding counts, same risk bands, same scanner
  coverage. Every export contains assessment metadata, project info,
  scanner status + coverage, finding summaries, canonical finding
  groups, severity + risk distributions, applicability/reachability,
  confidence/exposure, CVSS provenance, remediation details +
  lifecycle, evidence and limitations, with all honesty labels
  preserved — including an explicit PARTIAL banner naming the failed
  scanners when coverage was incomplete, and the lifecycle summary
  (new/existing/resolved/reappeared/coverage-gap) plus the findings
  resolved by that scan.
- **PDF is print-to-PDF, honestly.** There is no separate PDF file
  and no generated PDF is faked: the HTML report carries a print
  stylesheet (`@media print`, white background, dark text) and the
  page and the report itself say to use the browser's Print → Save
  as PDF. The limitation is stated where the action is: the PDF
  requires the browser's print flow.
- **Assessment history.** `GET /api/assessments` now also returns
  `project_id`, `by_risk_band`, `lifecycle_summary`,
  `incomplete_scanners`, `scan_mode`, `previous_assessment_id` and
  `remediation_changes` (events carrying that assessment's id in the
  projection's append-only histories). The Assessments page shows
  per assessment: date/time, project, overall status
  (completed/partial), scanner coverage, finding counts, risk
  distribution, new/existing/resolved/reappeared counts and
  remediation-state changes. The assessment detail page shows the
  lifecycle summary, the remediation-state changes that assessment
  carries, and the same three export links.
- **Comparison (`GET /api/assessments/compare?a=…&b=…`, `/compare`).**
  Two assessments of the same project, the earlier one the baseline
  (a reversed request is swapped and the response says so). It
  identifies findings introduced, findings resolved, findings whose
  severity changed, findings whose risk changed, applicability /
  reachability changes, remediation changes (from the projection's
  append-only event histories in the window between the two scans),
  and scanner-coverage differences. Two honesty rules are enforced
  in the endpoint, not just the UI: a finding absent from the later
  scan is "resolved" only when that scan had full coverage of its
  sources (every contributing scanner completed ok **and** the scan was full, not
  incremental — or the later assessment's own `resolved` array names
  it); otherwise it is "not_observed" with the reason named
  (failed scanner, or incremental scan). And risk scores are compared
  only when both assessments carry the same risk-model version set;
  when they differ the response says `risk_scores_comparable: false`,
  names both versions in `risk_model_warning`, and reports no score
  comparison at all. Full detail: `docs/REPORTING.md`.

## Premium UI & accessibility (Phase 8, Milestones 8–9)

Visual only — no data, control, label or honesty wording changed.
The design system lives in `web/src/index.css` as Tailwind v4
`@theme` tokens plus a small set of component classes
(`.vn-card`, `.vn-btn-primary`, `.vn-btn-ghost`, `.vn-field`,
`.vn-link`, `.vn-table`, `.vn-banner-warn`, `.vn-banner-danger`,
`.vn-panel-risk`).

- **Surfaces:** AMOLED black page (`#04050a`), deep navy cards
  (`#0b1220`), crisp 1px borders, 12px card / 8px control radii,
  one subtle shadow. The only glass is the sticky nav's backdrop
  blur; there are no decorative gradients and no neon.
- **Accents:** electric blue primary (`#38bdf8`), violet secondary
  (`#a78bfa`, used for the risk panel and risk-band bars).
  Severity colours: critical `#f87171`, high `#fb923c`, medium
  `#fde047`, low `#60a5fa`, info `#94a3b8`. Distribution bars are
  coloured by the same severity/band hues as their badges.
- **Typography:** system sans stack (the dashboard works offline
  against a loopback server, so no webfont is fetched); monospace
  for code, CVEs, hashes, paths and ids.
- **Layout:** sticky nav with a filled-pill active item; dense
  readable pages (`16px` gutters at 360px, `24px` tablet, `32px`
  desktop); one shared table style with row hover; every wide
  table scrolls horizontally inside its own container instead of
  overflowing the page; finding-detail definition lists stack to
  one column below `640px`.
- **Accessibility:** a skip link (first tab stop) to the `<main>`
  landmark; a visible 2px electric-blue `:focus-visible` ring on
  every focusable element; `prefers-reduced-motion` restrains all
  animation/transition durations; every text colour in the system
  meets WCAG AA (≥ 4.5:1) on the dark surfaces — the old
  slate-500 (`#64748b`, 3.6:1) is no longer used for text anywhere.
  Frontend tests in `web/src/test/Accessibility.test.tsx` assert
  the skip link, the focus/reduced-motion rules, the token
  definitions, the computed contrast ratios, and that no
  interactive element is `aria-hidden`.
- **What did not change:** every metric, chart, button, filter and
  status is still backed by the same real data; PARTIAL banners,
  coverage warnings, the D6 limitation text and "not available"
  states keep their exact wording.

## Verified results

Scanned 2026-12-01, after Phase 7 (fixture copies in /tmp, `VULNORA_MIN_TMP_MB=10`):

| Fixture | Findings | Breakdown |
|---|---|---|
| Vulnerable (`fixtures/vulnerable-nextjs-supabase/`) | **51** | 5 critical, 21 high, 21 medium, 4 low — assessment `41f4fe36920e` (warm, 5 cache hits; `--no-cache` assessment `924fc39cc1a8` identical apart from timestamps). Risk bands: 8 critical, 18 high, 21 medium, 4 low, 0 minimal, 0 unassessed. CVE-2026-75604: severity critical, risk 50.0 (high). |
| Clean (`fixtures/clean-nextjs-supabase/`) | **0** | — assessment `76cc276df9c3` |

The clean fixture now scans clean (0 findings) because its dependencies were upgraded in the 2026-11-30 baseline (Next 15.5.29). The freeze-era numbers (vulnerable 53, clean 30 with 3 critical dependency findings in `next` 14.2.32) are recorded in [VALIDATION.md](VALIDATION.md) §1–§2. No scan result is a claim that an application is secure — see [VALIDATION.md](VALIDATION.md) and [PLAN-PHASES.md](PLAN-PHASES.md).

Full audit tables, the per-critical deep dives, and the before/after results are in [VALIDATION.md](VALIDATION.md).

## Limitations — read before you use it

- **No scanner isolation.** Scanners parse arbitrary repo files as the CLI user with full filesystem access; Trivy downloads its database and OSV queries the network. Do not scan untrusted repositories.
- **No API authentication.** The server binds loopback only (`127.0.0.1:8000`, verified: reachable on loopback, not on the machine's external IP), and `POST /api/scans` is path-confined and single-scan — but anyone on this machine who can reach `127.0.0.1:8000` can trigger a scan. Loopback binding is not authentication.
- **Redaction is pattern-based, not a guarantee.** Unlabelled short secrets and formats no pattern covers can still leak (see VALIDATION.md §4).
- **Reachability is not proven for most dependency findings.** They are marked Unknown / unproven; no call-graph analysis in this version. Risk never claims a finding is exploitable or safe — see [docs/RISK-MODEL.md](docs/RISK-MODEL.md).
- **Risk is a deterministic model, not a measurement.** It combines severity, applicability, reachability, confidence and exposure from evidence already available; it has no call-graph, runtime, deployment, hosting or network data, so dependency reachability is always unproven and dependency exposure always unknown.
- **Dependency coverage is lockfile-bound.** Packages in `package.json` but absent from the lockfile are unscanned.
- **Local only.** No DAST, no cloud AI, no auto-remediation, no multi-tenancy, no Postgres/Redis/Celery — all deferred, as in [PLAN.md](PLAN.md).

## Project layout

```
vulnora/
  cli/vulnora_cli/   CLI: discovery, scanner runners, Vulnora checks,
                     normalisation, privacy, report, store, history,
                     incremental state, remediation intelligence,
                     risk engine
  docs/              Risk model document (docs/RISK-MODEL.md) and
                     store-reconciliation record (docs/STORE-RECONCILIATION.md)
  server/            FastAPI backend over SQLite (loopback only)
  web/               React + TypeScript + Vite + Tailwind dashboard
  rules/             Vulnora-owned Semgrep rules only
                     (never Semgrep registry rules — see VALIDATION.md)
  fixtures/          Seeded vulnerable and clean Next.js + Supabase samples
  tests/             pytest — 597 tests (Phase 8 review, 2026-12-01)
  PLAN.md            Plan, acceptance criteria, and deferred list
  VALIDATION.md      Validation & hardening report (§1–§10)
  PLAN-PHASES.md     Phased plan (Phases 0–10) with measured results
  PLAN-PHASE4-AUDIT.md  Phase 4 architecture audit + final spec (§14 governs)
```

## Documentation

- [PLAN.md](PLAN.md) — scope, architecture decisions, and what was deferred
- [VALIDATION.md](VALIDATION.md) — the full validation report: clean-fixture audit table, critical-finding deep dives, redaction and subprocess hardening, and the freeze corrections

