# VULNORA — Release Checklist (Phase 10, §11)

**Purpose:** the step-by-step gate for cutting a Vulnora release. Work
through it in order; every item is checkable — a command to run and
the result that passes it. **Do not sign off a release with any
unchecked item, and do not wave an item through on memory.** If a
check fails, stop, fix it, and re-run the check from the top of its
section.

**Who this is for:** anyone other than the original developer. You
need: a checkout of the repo, Python 3.12 with the project's `.venv`,
Node/npm for `web/`, and the scanner binaries in `tools/` (see §0).
You do **not** need GitHub write access until §6.

**Current status (updated at integration, 2026-12-02):** this
checklist is complete as a document. The backend suite is now
**855 passed / 0 failed** on the finished branch tree (coordinator
final run, 941.52 s; the 806/6 OSV-cache-expiry blockers are fixed),
`BENCHMARKS.md` exists with measured results, frontend 68 passed
and the production build is clean. The remaining release blocker is
that **no green CI run has been recorded yet** (workflows exist at
`.github/workflows/`; a real GitHub run is required). Do not sign
off until that is resolved and re-verified below.

**Conventions:** all commands run from the repo root
(`~/workspace/vulnora` or your checkout) unless stated otherwise.
`VULNORA_MIN_TMP_MB=10` is required on the dev VM because `/tmp` is
a 512 MB tmpfs against the 500 MB pre-flight floor; on a machine
with a normal `/tmp`, omit it. Never scan the fixtures in place —
copy them to `/tmp` first (scans write `.vulnora/` into the target).

---

## 0. Preconditions — the release candidate

- [ ] **Correct branch and clean tree.**
  ```bash
  git branch --show-current        # expect: feature/testing-benchmarking-release (or the release branch named in the release notes)
  git status --short               # expect: empty — no uncommitted changes, no untracked files except those the release notes name
  git log --oneline -1             # record the HEAD commit hash in the release notes
  ```
  Never cut a release from `main` directly, and never release with
  uncommitted changes — the artifact must be reproducible from the
  recorded commit.
- [ ] **Scanner binaries present and versioned.**
  ```bash
  bwrap --version                  # expect: bubblewrap 0.9.0
  tools/gitleaks --version         # expect: 8.30.1
  tools/trivy --version | head -1  # expect: 0.76.2
  tools/osv-scanner --version      # expect: 2.7.1
  .venv/bin/semgrep --version      # expect: 1.79.0
  ```
  If a binary is missing or a different version, stop: fixture
  counts are pinned to these versions, and a scanner upgrade that
  changes counts must be reviewed deliberately, not absorbed.
- [ ] **No secrets in the tree.**
  ```bash
  git grep -n "eyJ" -- fixtures cli server web rules tests docs | grep -v "REDACTED" | head   # expect: no raw JWT material outside test fixtures that build values by concatenation
  grep -rn "sk-live\|sk_live" --include="*.py" --include="*.ts" --include="*.tsx" --include="*.md" . | head   # expect: no hits (test vectors that must look like keys are built by string concatenation — see tests/test_redaction.py)
  git log --all --oneline -- fixtures/vulnerable-nextjs-supabase/.env.local   # expect: empty — the fixture .env.local (placeholder/fake secrets) was never committed
  ls server/data/auth.json 2>/dev/null && echo "TOKEN FILE PRESENT — must not be committed or shipped" || echo "no token file in tree (good)"
  git check-ignore server/data/auth.json tools/gitleaks tools/trivy tools/osv-scanner  # expect: all ignored (binaries and token file are never committed)
  ```
  The vulnerable fixture's `.env.local` contains placeholder/fake
  secrets only (AWS docs example key, dummy JWTs) — that was
  verified in Phase 9 (§7.5) and the file is git-ignored. If any
  check above finds a real secret, stop and rotate it before
  proceeding.

---

## 1. Functionality — the product works end to end

Run each check; the expected result is stated with it.

### 1.1 CLI scanning

- [ ] **Vulnerable fixture, cold scan** (fresh copy, `--no-cache`):
  ```bash
  rm -rf /tmp/rel-vuln /tmp/rel-clean
  cp -r fixtures/vulnerable-nextjs-supabase /tmp/rel-vuln
  cp -r fixtures/clean-nextjs-supabase /tmp/rel-clean
  VULNORA_MIN_TMP_MB=10 PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan /tmp/rel-vuln --no-cache
  ```
  Expect: **51 findings (5 critical / 21 high / 21 medium / 4 low)**,
  risk bands **8 / 17 / 22 / 4** (the OSV-unavailable variant),
  **exit 3, PARTIAL, osv-scanner only**. Record the assessment id
  from the output. On a host with OSV offline DBs provisioned,
  expect exit 0 and bands 8 / 18 / 21 / 4 instead — either variant
  is correct, but the variant must match the host's OSV state; a
  cold scan that exits 0 with OSV missing, or exits 3 for any other
  scanner, is a failure.
- [ ] **Clean fixture, cold scan:**
  ```bash
  VULNORA_MIN_TMP_MB=10 PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan /tmp/rel-clean --no-cache
  ```
  Expect: **0 findings**, exit 3 (partial, OSV only) on this VM.
  Any finding on the clean fixture is a release blocker.
- [ ] **Warm scan / cache equivalence:** run the vulnerable scan
  again on the same copy (no `--no-cache`). Expect the same 51
  finding IDs as the cold scan. Compare with:
  ```bash
  VULNORA_MIN_TMP_MB=10 PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan /tmp/rel-vuln --no-cache  # note the assessment id
  VULNORA_MIN_TMP_MB=10 PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan /tmp/rel-vuln            # warm; note the assessment id
  # then compare finding ids between the two assessment JSONs in /tmp/rel-vuln/.vulnora/assessments/
  ```
  IDs must be identical. (Warm bands are 8/18/21/4 only if the OSV
  cache is valid, i.e. ≤ 24 h old; see §3.5.)
- [ ] **CLI reports:** for the cold vulnerable assessment id
  `<aid>`:
  ```bash
  PYTHONPATH=cli .venv/bin/python -m vulnora_cli report <aid> --project /tmp/rel-vuln
  ```
  Expect: JSON + HTML written, counts match the scan (51), no raw
  secret material in either file:
  ```bash
  grep -c "eyJ" /tmp/rel-vuln/.vulnora/reports/<aid>.* 2>/dev/null; grep -r "eyJ" /tmp/rel-vuln/.vulnora/assessments/<aid>.json | wc -l  # expect: 0
  ```
- [ ] **History / lifecycle:** rescan `/tmp/rel-vuln` (warm) and
  confirm the second assessment reports `existing=51, new=0`
  (first_seen preserved), and that a finding's disposition set via
  the API survives the rescan (see §1.3).
- [ ] **Remediation state:** pick one canonical finding id from the
  assessment and set its remediation state, then rescan and confirm
  the state survives:
  ```bash
  PYTHONPATH=cli .venv/bin/python -m vulnora_cli history remediation-state --project /tmp/rel-vuln --finding <fid> --state in_progress
  ```
  A completed remediation whose finding reappears under complete
  coverage must reopen (`reopened`) — spot-check the rule in
  `docs/`/code if the fixture cannot exercise it; do not claim it
  without evidence.
- [ ] **Risk engine spot-check:** in the cold assessment JSON,
  CVE-2026-75604 must be severity `critical`, risk **45.0
  (medium)**, applicability `not_applicable_in_config`,
  reachability `unproven`. On a warm scan with a valid OSV cache it
  is 50.0 (high). Any other value is a defect — do not "fix" the
  model to make a number match; investigate.

### 1.2 API

Start the server exactly as documented (it prints its token once —
save it somewhere safe, never in the repo):

```bash
PYTHONPATH=cli .venv/bin/python -m vulnora_cli serve
# or: PYTHONPATH=cli:server .venv/bin/python -m uvicorn app:app --app-dir server --host 127.0.0.1 --port 8000
```

- [ ] **Loopback-only binding:** `ss -tlnp | grep 8000` shows
  `127.0.0.1:8000` only. There is no `--host` option; if the server
  is reachable on any other address, stop.
- [ ] **Auth:** unauthenticated `GET /api/assessments` → **401**;
  `GET /api/health` → 200 (public, liveness only);
  `POST /api/auth/login` with the token → 200 with an HttpOnly
  session cookie and a CSRF token. A token in a query string must
  be rejected (401) — tokens go in `Authorization: Bearer` only.
- [ ] **Scan via API:** `POST /api/scans` with a valid session +
  CSRF on `/tmp/rel-vuln` returns 202 with a job id; polling the
  job reaches `done`; the imported assessment matches the CLI
  counts (51). A second scan while one runs → **409
  `scan_already_running`**.
- [ ] **Scan roots:** `POST /api/scans {"path": "/etc"}` → **400
  `scan target not allowed`**; `{"path": "$HOME"}` (or your home
  directory) → **400** as well. Targets outside
  `VULNORA_SCAN_ROOTS` (unset → `$HOME` only) are rejected.
- [ ] **Findings API:** `GET /api/findings?assessment_id=<aid>`
  returns 51 items (one row per canonical finding); pagination,
  severity and risk-band filters work; navigating to an old member
  id resolves through the alias map to the canonical finding.
- [ ] **Disposition PATCH:** `PATCH
  /api/assessments/<aid>/findings/<fid>/status
  {"status": "acknowledged"}` → 200, and the disposition is visible
  in `history.json` and survives a rescan.
- [ ] **History consistency:** `GET
  /api/projects/<project_id>/history-consistency` reports
  consistent (no mismatches, no `assessment_not_merged`).
- [ ] **Exports:** `GET /api/assessments/<aid>/export/html` and
  `/export/json` return the same counts as the dashboard shows;
  the HTML export carries the PARTIAL banner naming osv-scanner
  for a cold assessment. PDF is print-to-PDF only — confirm the
  report says so where the action is; there is no generated PDF
  file to check.

### 1.3 Dashboard

```bash
cd web && npm install && npm run dev   # Vite on http://127.0.0.1:5173, proxies /api to :8000
```

- [ ] **Build:** `cd web && npm run build` passes; JS bundle
  **266.92 kB / 79.19 kB gzip**, CSS 32.15 kB / 7.08 kB gzip
  (sizes are pinned; build wall time varies and is not pinned).
- [ ] **Login page** appears when unauthenticated; login with the
  server token succeeds; logout invalidates the session (old
  cookie → 401).
- [ ] **Every page loads from real API data, no mocks:** Overview
  (severity + risk-band distributions), Findings (one row per
  canonical finding, severity and risk shown as separate columns),
  Assessments (history, lifecycle counts, comparison picker),
  Finding Detail (evidence, risk block, remediation + state),
  Reports (HTML/JSON/Print-PDF exports), Scans (live job progress,
  no fabricated percentages), Settings (live server status).
  Spot-check at least one number on each page against the API
  response for the same assessment.
- [ ] **Security status:** the dashboard shows the *live* sandbox
  probe result from `GET /api/security-status` (not a hardcoded
  claim). If the sandbox is unavailable, the dashboard must say so
  and scans must be partial — never silently unsandboxed.
- [ ] **No fake UI:** no non-functional buttons, no placeholder
  charts, no hardcoded counts. The `prototype` header label is
  removed when the UI addendum (Phase 10) lands — check
  `web/src/components/AppHeader.tsx`; if the label is still there,
  the release notes must say the UI addendum is outstanding.
- [ ] **Accessibility smoke:** skip link is the first tab stop,
  focus ring visible, no console errors on page load.

---

## 2. Security — the Phase 9 guarantees still hold

These are release blockers, not aspirations. Evidence for each is a
test suite or a live probe, cited below.

- [ ] **Scanner isolation matches the actual platform guarantees.**
  Run the isolation suite and confirm green (see §3.3), and confirm
  the CLI prints the live sandbox probe result at the start of a
  scan. The guarantee is: scanners run as `nobody` (uid/gid 65534),
  read-only project mount, no network, seccomp, fail-closed. It
  holds **only where the sandbox probe passes** — on this VM, as
  root only. The release notes and README must state the
  host-dependence in exactly those terms; never claim isolation on
  a host where the probe fails. Full detail:
  `docs/SCANNER-ISOLATION.md`.
- [ ] **Loopback-only binding** — verified live in §1.2 (`ss`
  output). No `0.0.0.0` in any code file:
  ```bash
  grep -rn "0\.0\.0\.0" cli/ server/ web/src/ web/vite.config.ts | head   # expect: no hits
  ```
- [ ] **Auth enabled, no bypass.** Every data route requires a
  bearer token or a session; only `/api/health` and
  `/api/auth/status` are public. Verify with the §1.2 auth checks
  (unauthenticated 401 on every protected route) and confirm the
  token file is `server/data/auth.json`, mode 0600, git-ignored,
  storing only the SHA-256 hash. Rotation revokes the old token and
  all sessions immediately. Detail: `docs/API-AUTHENTICATION.md`.
- [ ] **Scan roots restricted.** Default-deny: `VULNORA_SCAN_ROOTS`
  unset → `$HOME` only. Verify the §1.2 `/etc` and `$HOME` 400s.
  Detail: `docs/SCAN-ROOTS.md`.
- [ ] **Redaction verified.** Run the redaction suites (see §3.3)
  and the §1.1 `eyJ` grep over a fresh assessment, its HTML report,
  and the server DB. Redaction is structured, not a guarantee —
  the release notes must carry the honest limits
  (`docs/REDACTION.md` §8): unlabelled short secrets and formats
  no detector covers can still leak.
- [ ] **No secrets committed.** §0 checks all pass, including the
  git-history check on the fixture `.env.local`.
- [ ] **Binaries verified.** All four scanner binaries hash-verify
  against `tools/checksums.json` before execution (see §3.3
  integrity tests). A mismatch must make the scanner unavailable,
  never silently run.
- [ ] **Dependency hashes checked.** Semgrep installs only from
  the hash-pinned file:
  ```bash
  .venv/bin/pip install --require-hashes -r requirements-semgrep-hashed.txt --dry-run 2>&1 | tail -3   # expect: no hash-mismatch error (31 packages)
  grep -c "^[a-zA-Z0-9_.-]*==" requirements-semgrep-hashed.txt   # expect: 31
  ```
  Detail: `docs/DEPENDENCY-INTEGRITY.md`.
- [ ] **Temp files cleaned.** After the §1 scans and the test
  suite, confirm no assessment/report/token artefacts were left in
  the repo or in shared `/tmp` beyond the copies you made:
  ```bash
  git status --short   # expect: empty (your /tmp copies are outside the repo)
  ls /tmp/rel-vuln /tmp/rel-clean 2>/dev/null && echo "remove your /tmp scan copies when done" || echo "clean"
  ```
  Server temp files are cleaned on every scan outcome (success,
  failure, cancellation); user data is never deleted by cleanup.
- [ ] **No unresolved critical/high defects.** The Phase 9
  independent review closed 0 Critical / 4 High / 3 Medium / 5 Low
  (all fixed with regression tests). Confirm no new Critical or
  High defect is open from the Phase 10 independent review; any
  open High blocks the release, any open Critical blocks it
  absolutely. Record the review's verdict and date in the release
  notes.

---

## 3. Testing — everything green, on the release commit

**Gate: every suite below must be green on the release commit.
Final verification (coordinator run on the finished branch tree,
2026-12-02): backend 855 passed / 0 failed (941.52 s); frontend
68 passed; production build clean.**

- [ ] **Backend full suite:**
  ```bash
  .venv/bin/python -m pytest tests/ -q
  ```
  Expect: **all passed, 0 failed**. Record the exact counts and
  the wall time. If any test fails, the release is blocked until it
  passes or is deliberately fixed/waived in writing by the
  maintainer — never by editing the test to match a broken
  behaviour, and never by repairing a fixture to make a test pass.
- [ ] **Frontend tests + build:**
  ```bash
  cd web && npm run test    # expect: 68 passed (13 files) — update this number only from a real run
  cd web && npm run build   # expect: clean; JS 265.64 kB / 78.82 kB gzip (Phase 10 verified)
  ```
- [ ] **Real-scanner E2E tests** (Phase 10): the E2E suite runs the
  real scanners against both fixtures and asserts the layered
  counts (raw 97 warm / 56 cold → post-per-scanner-dedup 54 →
  canonical 51 vulnerable, 0 clean) plus the per-scanner
  breakdowns. Confirm the E2E tests exist, pass, and fail if a
  scanner version changes counts.
  ```bash
  .venv/bin/python -m pytest tests/test_e2e_real_scanners.py -q
  ```
- [ ] **Fixture baselines** (§1.1): vulnerable 51 canonical
  (5/21/21/4); layered raw 97 warm / 56 cold, post-dedup 54
  (8/21/21/4); clean 0. Risk bands 8/18/21/4 warm, 8/17/22/4
  cold (OSV unavailable). CVE-2026-75604: 50.0 warm / 45.0 cold,
  severity critical in both.
- [ ] **Determinism:** repeated scans produce identical finding-id
  sets; parallel ids == sequential ids. Confirm the Phase 10
  determinism tests pass (see `VALIDATION.md` §11.4):
  `tests/test_determinism_real.py` — 7 passed (3 consecutive real
  scans byte-identical on substantive content; `--max-workers 1`
  vs `5` identical).
- [ ] **Cache equivalence:** warm == `--no-cache` finding IDs (51);
  remediation identical modulo OSV attribution; risk identical
  modulo the D6 confidence drop. Confirm the cache tests pass and
  spot-check with the §1.1 warm/cold comparison.
  Re-verified in Phase 10: `tests/test_cache_regression.py` —
  14 passed (cold == warm == cold again; invalidation on tree /
  config / rules / version / Trivy DB change; OSV TTL; full-scan
  fallback; incremental new → resolve → reappear).
- [ ] **Security tests:** isolation, auth, scan roots, endpoint
  hardening, redaction, integrity suites all green:
  ```bash
  .venv/bin/python -m pytest tests/test_isolation.py tests/test_auth.py tests/test_scan_roots.py tests/test_endpoint_hardening.py tests/test_redaction.py tests/test_redaction_adversarial.py tests/test_integrity.py tests/test_security_status.py -q
  ```
  Expect: all passed (Phase 9 counts: isolation 29 + 7, auth 28,
  scan roots 25, endpoint hardening 23, redaction 70, integrity 21
  — update from the actual run; a count change without an
  explanation is a failure).
- [ ] **`git diff --check`** clean (no whitespace errors).
- [ ] **No test-only weakening:** confirm no test was changed to
  assert less than the product promises (in particular: no
  finding-content assertion weakened, no fixture repaired, no
  severity changed to make a count match). The Phase 9 integration
  notes record the legitimate test updates (OSV-partial contract,
  auth fixtures); any Phase 10 test change needs the same written
  justification.

---

## 4. Documentation — current, honest, reproducible

- [ ] **README.md** — "Verified results" cites the true baseline
  (backend counts from the §3 run, frontend 68, build sizes),
  the layered fixture counts (raw 97 warm / 56 cold, post-dedup 54,
  canonical 51, clean 0),
  both risk-band variants with the reason, the scanner breakdown,
  scanner versions, and the verification environment (OSV
  unavailable on this VM, `/tmp` floor). No stale "Phase 9 in
  progress" wording remains, and 812 is cited only as the labelled
  Phase 9 feature-branch record (never as the current suite result):
  ```bash
  grep -n "Phase 9 (security hardening) in progress" README.md   # expect: no hits (the old status line)
  grep -n "812 passed, 0 failed" README.md  # expect: no hits (the historical record says "812 passed" on the feature branch, in a sentence labelled as such)
  ```
- [ ] **VALIDATION.md** — §11 records the release's exact test
  commands, real-scanner results, fixture assertions, cache and
  determinism verification, security boundary verification,
  environment requirements, and known limitations. The release's
  numbers are written there, with assessment ids, before the
  release is cut.
- [ ] **BENCHMARKS.md** — contains **real measured results** from
  the benchmark harness on the release commit (per-scanner and
  full-scan timings, Trivy DB warm/cold separately), not estimates
  or carried-forward numbers. Measured 2026-12-02 (this VM,
  sandbox on): cold full-scan medians vulnerable 15.9 s
  (12.9–20.7, n=3, 51 findings), clean 8.4 s (8.2–8.6, n=2 recheck,
  0 findings), shadcn-ui/taxonomy 67.7 s (51.7–83.7, n=2,
  180 findings); warm vulnerable 5.2 s, clean 1.9 s; Trivy DB
  provisioning 29.99 s; Trivy cold-DB fails closed to `unavailable`.
  Harness: `scripts/benchmark.py`. Raw results:
  `scripts/benchmark-results/benchmark-20261202T180056Z.json`.
- [ ] **CI** — the CI config exists (workstream 5:
  `.github/workflows/ci.yml`, `real-scanners.yml`,
  `benchmarks.yml`, shared setup action, `docs/CI.md`). No green
  run on the release commit has been recorded yet — a real GitHub
  run is required to verify bwrap provisioning, Trivy DB download,
  and suite timeouts on hosted runners. Do not claim CI coverage
  until a real run is green. See `docs/CI.md` § "What cannot be
  verified without a real GitHub run".
- [ ] **Reproducible install** — a fresh clone follows README
  Quick start steps 1–2 and reaches a working scan without
  undocumented steps. Spot-check: the hashed Semgrep install path
  (`--require-hashes`) works in a fresh venv; the Inter font file
  situation is stated honestly (present locally; absent from
  GitHub `main` as last verified 2026-12-01 — re-verify at
  release; never substitute a fake font file).
- [ ] **Explicit security limitations** — the release notes and
  README state, in plain language: sandbox host-dependence
  (root-only on this VM, probe is the arbiter); OSV unavailable on
  this VM (cold scans partial); redaction is not a guarantee;
  reachability unproven (no call-graph); risk is a deterministic
  model, not a measurement; no DAST, no cloud AI, no
  auto-remediation; in-memory scan jobs lost on restart; PDF is
  print-to-PDF only; absence of findings is never a claim that an
  application is secure.
- [ ] **PLAN-PHASES.md** — Phase 10 marked complete with the
  release's measured results (only after the release is cut, not
  before), and no phase is marked complete that is not.

---

## 5. Release integrity — the artifact is what you tested

- [ ] **Correct branch/tag:** the release is cut from the branch
  recorded in §0 (never `main` directly). If a tag is created,
  record the exact tag name and the commit it points to, and
  confirm `git show <tag> --oneline` matches the §0 HEAD hash.
- [ ] **No uncommitted changes:** `git status --short` empty at
  tag time (re-run it immediately before tagging, not an hour
  earlier).
- [ ] **No secrets in history or artifacts:**
  ```bash
  git log --all -p --oneline -S "vulnora_" -- server/ | head   # expect: no plaintext token in history
  git log --all --oneline -- fixtures/vulnerable-nextjs-supabase/.env.local server/data/  # expect: empty
  # and re-run the §0 secret greps on the tagged tree
  ```
  If a secret is found in history, stop — history must be handled
  deliberately (rotation + a documented decision), never silently
  rewritten.
- [ ] **Correct version info:** the version string the server
  reports (`GET /api/health` → `version`) and the dashboard shows
  matches the release version. If they disagree, the release is
  not cut until they agree.
- [ ] **Release notes written** and containing, at minimum: the
  commit hash and tag; backend/frontend test counts from the §3
  runs; fixture results (51/0 + both risk-band variants) with
  assessment ids; scanner versions; the OSV-partial environment
  note; the security limitations from §4; the independent review
  verdict; and every known limitation that is still open (jobs
  in-memory, PDF print-only, `GET /api/assessments/{id}` missing
  top-level `total`, Inter font status, `prototype` label status).
- [ ] **Isolation warning matches the actual guarantees:** the
  CLI's live probe line, the dashboard security status, and the
  release notes all describe the same sandbox state for the
  release host. If the sandbox is unavailable on the release host,
  the notes say scans are partial and untrusted repos must not be
  scanned — never the reverse.
- [ ] **Cleanup:** stop the server and dashboard started for
  verification, remove your `/tmp/rel-vuln` and `/tmp/rel-clean`
  copies, and delete any verification token/log/cookie files you
  created. Confirm `git status --short` is still empty afterwards.

---

## Sign-off

| Role | Name | Date | Result |
|---|---|---|---|
| Verifier (ran §§0–5) | | | ☐ Pass / ☐ Blocked — reason: |
| Maintainer (reviewed blockers) | | | ☐ Approved for release / ☐ Not approved |

**Blockers known at time of writing (2026-12-02, updated at
integration):** the backend suite is **855 passed / 0 failed** on
the finished branch tree (coordinator final run, 941.52 s) — the
806/6 OSV-cache-expiry blockers are fixed. `BENCHMARKS.md` exists
with measured results. CI workflows exist (`.github/workflows/`)
but no green run recorded — a real GitHub run is required. The Inter
font file is present locally but absent from GitHub `main`
(re-verify at release). Do not sign off until each is resolved and
re-verified above.
