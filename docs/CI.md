# Continuous Integration (Phase 10 §9)

CI is three GitHub Actions workflows plus one shared setup action. This
document is the contract: what runs where, what is pinned, what a skip
means, and what CI deliberately cannot verify.

## Workflows at a glance

| Workflow | File | Trigger | Jobs | Timeout / job |
| --- | --- | --- | --- | --- |
| CI | `.github/workflows/ci.yml` | push, pull request | test-group-coverage, backend-unit, backend-integration, frontend, build, verification-summary | 5 / 30 / 30 / 15 / 15 / 10 min |
| Real-scanner verification | `.github/workflows/real-scanners.yml` | pull request, push to `main`, nightly 03:00 UTC, manual dispatch | e2e-real-scanners, security-boundaries, verification-summary | 45 / 30 / 10 min |
| Benchmarks | `.github/workflows/benchmarks.yml` | manual dispatch, weekly Sun 04:00 UTC — **never on push/PR** | benchmarks | 60 min |

Shared setup lives in `.github/actions/setup-vulnora/action.yml`;
helper scripts live in `.github/scripts/`.

## Test groups — how the backend suite is split

The repo has **no pytest markers** separating unit from integration
tests (`pyproject.toml` defines no markers and there is no
`conftest.py`), so CI splits the backend suite **by file**, along the
only boundary the codebase actually enforces: does the file boot the
server / exercise scan jobs and endpoints, or does it invoke the real
scanners / the sandbox?

| Group | Job | Files |
| --- | --- | --- |
| Backend unit | `backend-unit` (ci.yml) | 22 files: `test_cache`, `test_canonical_history`, `test_checks`, `test_discovery`, `test_freeze`, `test_history`, `test_identity`, `test_incremental`, `test_integrity`, `test_normalization`, `test_normalize`, `test_parallel`, `test_privacy`, `test_recovery`, `test_redaction`, `test_redaction_adversarial`, `test_remediation`, `test_remediation_state`, `test_remediation_state_overlay`, `test_report_phase6`, `test_risk`, `test_vulnora_dir` |
| Backend integration | `backend-integration` (ci.yml) | 15 files: `test_auth`, `test_endpoint_hardening`, `test_findings_query`, `test_reliability`, `test_reporting`, `test_risk_integration`, `test_scan_jobs`, `test_scan_roots`, `test_security_status`, `test_server_phase4`, `test_server_phase5`, `test_server_phase6`, `test_server_phase7`, `test_store_reconciliation`, `test_validation` |
| Real-scanner E2E | `e2e-real-scanners` (real-scanners.yml) | `test_e2e_real_scanners`, `test_determinism_real`, `test_cache_regression` |
| Security boundaries | `security-boundaries` (real-scanners.yml) | `test_security_boundaries`, `test_isolation` |

The full backend suite takes ~10 minutes locally; the split keeps the
fast jobs fast and keeps the slow, environment-sensitive groups from
blocking them. The frontend job runs `npm test` (vitest) in `web/`;
the build job runs the production build (`npm run build`: `tsc` +
`vite`), byte-compiles `cli`/`server`, and smoke-tests `pip install .`
+ `vulnora --help`.

**Coverage guard.** `.github/scripts/check_test_groups.py` runs first
in `ci.yml` and fails the run if any `tests/test_*.py` file on disk is
run by no CI job, or by more than one. When you add a test file, add
it to exactly one pytest invocation in `.github/workflows/*.yml` —
the guard will tell you if you forget. Do not mention a test file path
in a workflow comment: comments are stripped before parsing, so a path
there would be silently ignored. (Follow-up, not done here: give the
suite real `unit`/`integration` pytest markers and select by marker
instead of by file list.)

## Pinned versions

| Tool | Pin | Where the pin lives |
| --- | --- | --- |
| Python | 3.12 | `setup-python` in the setup action and the build job (`requires-python = ">=3.11"` in `pyproject.toml`; 3.12 is the version verified locally) |
| Node.js | 24 | `setup-node` in the frontend/build jobs (locally verified: Node v24.22.1) |
| GitHub Actions | `actions/checkout@v4`, `actions/setup-python@v5`, `actions/setup-node@v4`, `actions/cache@v4`, `actions/upload-artifact@v4`, `actions/download-artifact@v4` | workflow files |
| Gitleaks | 8.30.1 | `tools/checksums.json` (manifest is authoritative) |
| Trivy | 0.76.2 | `tools/checksums.json` |
| OSV-Scanner | 2.7.1 | `tools/checksums.json` |
| Semgrep | 1.79.0 | `requirements-semgrep-hashed.txt` (hash-pinned; `requirements.txt` says `semgrep>=1.100`, which the setup action deliberately excludes — the hashed file wins) |

**Scanner install is fail-closed.** The scanner binaries are not
committed (`.gitignore` excludes `tools/*` except `checksums.json`),
so CI downloads them via `.github/scripts/install_scanners.py`. The
script reads versions and SHA-256 hashes from `tools/checksums.json`,
verifies the downloaded artifact hash *before* extraction and the
extracted binary hash *before* use, and verifies the version probe
output — and exits non-zero on any mismatch, missing entry, non-`verified`
status, or download failure. There is no `latest` URL, no PATH
fallback, and no way to run an unverified binary. A pinned-version bump
is a change to `tools/checksums.json`, reviewed like any other change;
the Trivy DB cache key is versioned the same way.

## Skip policy — a skipped test is never a passed verification

This is the rule the whole design serves. It is enforced in three layers:

1. **Tests run by explicit file name.** A test file that does not
   exist yet (the concurrent Phase 10 workstreams land theirs
   separately) makes pytest fail loudly (exit code 4), not skip.
   There is no `--ignore` of a missing file and no conditional
   "run it if present" step anywhere.
2. **JUnit + summary.** Every pytest job writes `--junitxml` and
   uploads logs (30-day retention). The `verification-summary` job in
   each test workflow downloads the reports and runs
   `.github/scripts/summarize_junit.py`, which writes one table row
   per group into the run summary and lists **every skipped test by
   name with its reason**. Skips are counted in their own column,
   never folded into "passed". The script exits non-zero if any test
   failed/errored, and exits 2 if no JUnit file exists at all (the
   tests never ran — that is not a pass).
3. **Whole-group policy.** The summary job also fails if any needed
   job's result is `skipped` or `cancelled`. Individual test skips do
   not fail the run by themselves: some are legitimate and
   environment-conditional (e.g. a Trivy-DB-conditional test, or an
   OSV-DB-conditional test). But a skip is always visible, named, and
   counted — and if a skip is caused by a missing capability on the
   runner, that is a runner problem to fix, not a green check to
   accept. **Release rule: no release claim may rest on a run whose
   summary lists skipped real-scanner or security tests without a
   recorded reason and a follow-up.**

## Supported runner — sandbox is required, never optional

The Phase 9 sandbox is bubblewrap (`bwrap` 0.9.0, see
`docs/SCANNER-ISOLATION.md`). GitHub-hosted `ubuntu-24.04` runners do
not guarantee `bwrap`, so the workflows handle it explicitly:

* The setup action attempts `sudo apt-get install -y bubblewrap`
  (only when `install-bwrap: "true"`), then grants `bwrap`
  user-namespace use with a narrow AppArmor profile for
  `/usr/bin/bwrap` only (Ubuntu 24.04 sets
  `kernel.apparmor_restrict_unprivileged_userns=1`, so without it an
  unprivileged runner user gets `bwrap: setting up uid map:
  Permission denied` / `bwrap: loopback: Failed RTM_NEWADDR`, even
  though the binary is installed — this was the PR #10 check
  failure), and then **probes** with a real `bwrap --unshare-user
  --unshare-net` run. The probe is the arbiter; a successful apt
  install that still leaves no working `bwrap` counts as
  unavailable. The system-wide `sysctl=0` fallback runs only if the
  profile cannot be loaded, on the ephemeral runner only.
* In `real-scanners.yml` and `benchmarks.yml`, a job **fails** if the
  probe reports unavailable. It never falls back to unsandboxed
  execution, and it never reports the run as passed. A runner that
  cannot provide a working sandbox is an **unsupported runner** for
  those workflows — the fix is to provide a runner with `bwrap` and
  working unprivileged user namespaces, not to weaken isolation.
* In `ci.yml` the unit/integration jobs also install `bwrap`
  (`install-bwrap: "true"`) and need a live sandbox: those groups
  contain real-scan tests (53 of them in the unit group alone), and
  without a sandbox they fail for scanner-unavailable, not skip.
  The product itself is fail-closed
  (`cli/vulnora_cli/sandbox.py`): without a working sandbox, scanners
  report "unavailable" and scans are partial — nothing ever runs
  unsandboxed to make a test pass. Tests that need a live sandbox
  skip with a reason, and the summary reports those skips by name
  (see "Skip policy").

PR #10, second check failure (2026-12-03): the AppArmor fix above
landed, but all four test jobs still failed — the pipefail fix had
unmasked failures that were previously hidden as green. Three causes,
all fixed in the same round:

* `ci.yml` unit/integration never set `install-bwrap`, so the
  AppArmor step was skipped there and the probe reported the sandbox
  broken: 53 unit tests failed. Fixed by setting
  `install-bwrap: "true"` on both jobs.
* Semgrep lives in the hostedtoolcache Python under `/opt`, which the
  sandbox hides (`HIDDEN_DIRS`); the sandbox only bound the repo
  `.venv`, which does not exist on a runner. Semgrep failed inside
  the sandbox with "No such file or directory". Fixed in
  `sandbox.py`: the sandbox now binds the install prefix of the
  resolved semgrep executable read-only (`semgrep_python_prefix()`),
  so the script, its interpreter, stdlib and site-packages are
  visible. Regression tests in `tests/test_isolation.py`.
* The Trivy DB was never downloaded on a fresh runner: the workflows
  only restored it from cache, and on a cold cache nothing created
  it, so Trivy reported unavailable. Fixed in the setup action,
  which now downloads the DB (`trivy image --download-db-only`)
  when `~/.cache/trivy/db/trivy.db` is missing; the workflows
  restore the cache first so warm runs skip the download.

PR #10, third check failure (2026-12-03): round 2 fixed the
environment — failures fell from 53 to 19 (unit) and 20 to 10 (E2E) —
but the suite still depended on untracked files that existed only on
the developer machine and were never committed, so a fresh checkout
produced a different finding set:

* `fixtures/vulnerable-nextjs-supabase/.env.local` (git-ignored,
  the fake fixture secrets): without it Gitleaks finds 0 secrets,
  the service-role/anon canonicals never form, and the severity
  split shifts (6, 20, 21, 4) instead of (5, 21, 21, 4).
* `fixtures/vulnerable-nextjs-supabase/.vulnora/identity.key`
  (git-ignored): the pinned canonical IDs are HMACs under this key,
  so a fresh copy generating a random key produces different IDs.
* The stored assessment `.../.vulnora/assessments/815c6d0ee1f0.json`
  (git-ignored) read by `test_remediation.py`.

Fixed by making the fixture self-contained: `tests/conftest.py`
seeds `.env.local` and `identity.key` (exact bytes, write-if-missing)
into the source fixture once per pytest invocation, and the stored
assessment is a committed golden file at
`tests/fixtures/stored-vulnerable-assessment.json` (byte-identical,
redacted, no raw secrets). Rule going forward: **a test must never
depend on an untracked file in the working tree** — fixture state
belongs in `tests/conftest.py` (small, deterministic) or in
`tests/fixtures/` (golden files), never in a developer's `.vulnora/`
or `.env.local`. A few tests also inherit the fixture copy's
backfilled assessments/cache from earlier scans; if those ever fail
on a fresh checkout, the fix is the same rule — seed the state or
generate it in the test — not a rollback.

Note the local finding recorded in `docs/SCANNER-ISOLATION.md`: in
some nested environments the sandbox only works when the CLI runs as
root. GitHub-hosted runners are not nested the same way, but if the
probe reports unavailable there, the policy above applies unchanged.

PR #10, fourth check failure (2026-12-04): the round-3 fix landed
in the fresh-checkout simulation with 12 failures left (848 passed),
in four groups — and one of them was a real product bug, not a test
gap:

* **Semgrep rule ids depended on the invoker's cwd (4 tests).**
  Semgrep builds `check_id` from the `--config` path, relativized
  against its own cwd when the config dir sits under it, otherwise
  the full absolute path dot-joined. Vulnora passes an absolute
  `RULES_DIR` and never sets the scanner's cwd, so the same rule
  reported as `rules.vulnora-...` from the repo root but as
  `home.hatch.workspace.vulnora.rules.vulnora-...` from anywhere else
  — and the finding id (sha256 of rule_id|asset|line) changed with
  it. Real users always invoke `vulnora scan` from their own repo,
  never from the install root, so the long form is the real-world
  norm and the pinned `rules.` form was the accident. Fixed in the
  parser (`cli/vulnora_cli/scanners.py`): `_normalize_semgrep_check_id`
  normalizes every `check_id` to the repo-relative `rules.<rule-id>`
  form before it is stored, so `rule_id`, evidence
  `scanner_rule_id`, the canonical rule, and (via member rule ids)
  `contributing_rule_ids` normalize together. No pinned member id
  changes; regression tests in `tests/test_reliability.py` prove it
  from a fabricated long-form report. Cache format bumped 3 → 4
  (`cli/vulnora_cli/cache.py`): a pre-fix entry written by a scan
  invoked outside the repo root carries long-form ids and must never
  be served warm.
* **Backfill/cache residue (6 tests + the determinism test).** Seven
  tests passed only because fixture copies inherited the source
  fixture's git-ignored `.vulnora/assessments/` and `cache/` residue
  (old snapshots, warm entries, an expired OSV entry). Rewritten to
  generate their own state: constructed legacy assessments from the
  committed golden file, planted expired OSV entries (via the
  product's own `Cache.store` under the product's own key), a
  synthetic stale pile (41 OSV-sourced coverage gaps + 13
  Trivy-only resolvable), a warm-up scan, and — for the server-DB
  test — a DB built via migrations from the golden assessment when
  the git-ignored dev DB is absent. No assertion was weakened; the
  lifecycle numbers the residue used to produce (resolved 13,
  coverage_gap 41) are reproduced exactly by the constructed state.
  Rule going forward (extends the round-3 rule): **a test must never
  depend on residue a fixture copy inherits** — strip it
  (`_strip_inherited_state`-style) or generate the state in the test.
* **Server DB residue (1 test).** `test_migrations_real_db_copy`
  copied the git-ignored dev `server/data/vulnora.db`; it now builds
  the DB via migrations when the real file is absent.
* **Simulation artifact (1 test, untouched).** `test_t34` runs
  `git check-ignore` and needs a `.git` directory; a git-archive
  fresh copy has none, but the runner's checkout does, so it passes
  there. Do not "fix" it by weakening the test.

Fresh-checkout verification of the round-4 commit (git archive +
real `.venv`/`tools` copies, shebangs rewritten): direct scan from
outside the repo root gives exactly 51 (5/21/21/4), PARTIAL with OSV
the sole incomplete scanner, Semgrep rule ids in the short `rules.`
form, both pinned member ids present. Full backend suite on the
fresh checkout: **1 failed, 861 passed, 1 warning** — the single
failure is test_t34, the known simulation artifact above. The first
fresh run also caught one more residue-dependent test the main-repo
run could not see (`test_delete_secret_file_resolves_its_findings`,
`new` == 2 vs 1: the Semgrep member read `new` because a scan only
observes it inside the canonical, which creates no standalone
history record); fixed by constructing that record in the test
itself (follow-up commit `15003f2`), after which the fresh suite
reached the 1-failure result above.

PR #10, fifth check failure (2026-12-06): the round-4 fix landed
and the backend unit tests went green, but integration (180 failed
of 299) and security (5 of its 7 failures) still failed — every API
request returned an empty 500, including /api/health. The cause was
not Vulnora code and not the sandbox:

* **FastAPI 0.165.1 + opentelemetry-api 1.46.0 incompatibility.**
  FastAPI 0.165.1's built-in telemetry (enabled by default) calls
  `opentelemetry.logs.get_logger()` with three positional arguments,
  but opentelemetry-api 1.46.0 accepts only `name` positionally (the
  rest are keyword-only) → `TypeError: get_logger() takes 1
  positional argument but 3 positional arguments` on EVERY request,
  inside `FastAPI.__call__` before any route or middleware runs.
  Reproduced locally with the runner's exact versions (fastapi
  0.165.1 + otel 1.46.0); fastapi 0.165.2 returns 200 with the same
  otel 1.46.0 (0.165.2 drops the get_logger call). The runner
  installed 0.165.1 because the pin was open-ended
  (`fastapi>=0.110`). Fixed by pinning `fastapi>=0.165.2` in BOTH
  places the pin lives — `requirements.txt` and `pyproject.toml`
  (the pin is duplicated; changing one without the other leaves the
  other install path on the open floor). No opentelemetry pin.
* **E2E timeout test assumed a 1 s Semgrep budget is slow enough.**
  `test_failure_scanner_timeout_real` ran a cold Semgrep scan with
  `--scan-timeout 1` and expected rc == 3; on the runner Semgrep
  finishes in ~0.8 s, so rc == 0. The CLI floor is 1 s by design
  (clamped to [1, MAX_SCAN_TIMEOUT]), so the budget is now driven
  through the resolution seam (`resolve_scan_timeout` monkeypatched
  to 0.2 s in the test) — four poll cycles of the 0.05 s drain loop,
  4x below the fastest observed Semgrep runtime — while the CLI path
  stays fully real and every timeout assertion is unchanged.
* **Denied-path tests assumed ~/.ssh exists.** `~/.ssh` does not
  exist on the GitHub runner (/home/runner/.ssh), so the "not a
  directory" check fired before the denied-dir refusal in
  `test_real_cli_scan_refuses_each_denied_directory`,
  `test_home_ssh_denied`, and
  `test_real_authenticated_scan_of_denied_path_is_400` (the last
  passed for the wrong reason there — a 400 either way). All three
  now use a fake home containing .ssh, patched via both Path.home
  and $HOME, following
  `test_scan_home_is_rejected_when_it_contains_denied_dirs`. The
  product's denied-path check order is unchanged — test fix only.
* **Docker-socket test asserted host state.**
  `test_container_socket_invisible` asserted `/run/docker.sock`
  does not exist on the host; it does exist on the GitHub runner
  host. The host-side assertions are deleted; the
  sandbox-invisibility loop (no socket visible inside the sandbox)
  is the assertion and is unchanged.

## Known environment constraints (not test gaps)

* **OSV offline DBs cannot be provisioned.** There is no checked-in
  OSV database to download, and the upstream DB host returns 403 from
  this VM. Every cold scan is therefore partial (exit 3) with OSV as
  the **sole** incomplete scanner, and the real-scanner tests accept
  partial only on that condition. If any other scanner is incomplete,
  or OSV is incomplete for a different reason, the tests fail. Do not
  "fix" this by skipping OSV tests or by treating any partial scan as
  acceptable.
* **Trivy DB.** Trivy needs its vulnerability DB; the workflows cache
  `~/.cache/trivy` across runs (keyed on the pinned Trivy version).
  On a cold cache the setup action downloads the DB from upstream
  (`trivy image --download-db-only`, ~20 s, ~140 MB) when
  `~/.cache/trivy/db/trivy.db` is missing, which makes the first run
  slower. The sandboxed Trivy run uses `--skip-db-update` and reads
  the cached DB read-only — the sandbox never reaches the network.
* **Temp space.** The suite's pre-flight check needs adequate temp
  space. Locally `/tmp` is a 512 MB tmpfs against a 500 MB floor,
  which spuriously fails real-scan tests when pytest scratch
  accumulates. CI sets `VULNORA_MIN_TMP_MB=10` (the same override the
  tests themselves use) so the floor never fails a healthy runner for
  the wrong reason. Do not raise the floor or delete the check to make
  a red run green; if a runner is genuinely short on temp space, give
  it more space.
* **Registry checks.** `VULNORA_REGISTRY_CHECK` is deliberately left
  at its default in CI: the remediation registry probe hits the live
  npm registry, and any flakiness there is a product signal, not CI
  noise. Tests that need determinism set it to `0` themselves.

## Secrets and logs

No workflow uses a secret or a token, and no step echoes credentials.
If a future job needs one, it must come from a GitHub secret, be
passed only to the step that needs it, and never be printed — GitHub
masks secrets in logs, but masking is a backstop, not a policy. The
repo's own redaction tests (`test_redaction`, `test_redaction_adversarial`)
cover secret-free output; CI adds nothing that could leak one.
Artifacts are test logs and (for benchmarks) benchmark results only —
never assessments, findings, or fixture copies.

## Benchmarks

`benchmarks.yml` runs on manual dispatch and weekly (Sunday 04:00
UTC) only — never on push or PR, because benchmarks are slow and
environment-sensitive. It runs the harness at `scripts/benchmark.py`
(`python3 scripts/benchmark.py --out benchmark-results/benchmark.json`;
defaults: 3 cold + 2 warm full scans per fixture, 2 isolated runs per
scanner, 2 cold runs on a cloned large repo, plus a Trivy cold-DB
section) and **fails loudly if the harness file is missing**. Results
are uploaded as the `benchmark-results` artifact (retained 90 days;
test logs are retained 30 days). Publishing results into
`BENCHMARKS.md` per release is a manual release step, not something CI
does by committing.

## What cannot be verified without a real GitHub run

This was validated locally as far as local validation goes (see
"Validation" below), but the following can only be proven by an actual
run on GitHub-hosted runners — the first green run on a PR is part of
landing this work, not an afterthought:

* Whether `bwrap` installs and the sandbox probe passes on
  `ubuntu-24.04` GitHub-hosted runners (and whether the sandbox works
  when the runner user is not root).
* Whether the Trivy DB download + cache restore works on a cold runner.
* Whether the full backend suite fits in the 30-minute job timeouts
  on runner hardware (locally ~10 minutes; runner hardware differs).
* Whether `npm ci` + `vitest` + production build behave identically
  on the runner's Node 24.
* Whether the `test-group-coverage` guard and the summary jobs behave
  under real `needs`/`artifacts` conditions (e.g. a job that fails
  before uploading its JUnit file).
* The two remaining concurrent-workstream test files
  (`test_determinism_real`, `test_cache_regression`) do not exist yet
  at the time of writing: the workflows reference them by their
  documented names, the coverage guard warns about them, and the
  pytest job will fail loudly until they land. That is intentional —
  see "Skip policy". (`test_e2e_real_scanners` and
  `test_security_boundaries` landed while this CI work was in
  progress; the guard already verifies them as covered, and the E2E
  file confirms the OSV-partial assumption documented above.)

## Validation performed locally

* `python3 -m py_compile` / `ast.parse` on all three helper scripts;
  `install_scanners.py` run against the local `tools/` binaries —
  all three hash-verified, version probes OK, no downloads needed.
* `check_test_groups.py` run: all 40 on-disk test files referenced
  exactly once; the 2 not-yet-landed files (`test_determinism_real`,
  `test_cache_regression`) reported as warnings only.
* `summarize_junit.py` run against synthetic JUnit XML (including a
  skipped test and a missing-file case): summary table correct,
  skips listed by name, exit 2 on missing input.
* All workflow files and the composite action parsed with Python
  `yaml.safe_load`; job/step structure, `needs` references, and
  action pins checked by review (no `actionlint` available in this
  environment — see below).
* `actionlint` 1.7.7 run against `.github/workflows/*.yml`: clean,
  exit 0. (Do NOT point actionlint at
  `.github/actions/setup-vulnora/action.yml`: it is a composite action,
  not a workflow, and actionlint misreads it as a workflow missing
  `on:`/`jobs:` — that is an actionlint limitation, not a defect in
  the action. The action file was validated by YAML parsing plus
  review instead.)

## Changing CI

* **New test file:** add it to exactly one pytest invocation in
  `.github/workflows/*.yml`; the coverage guard enforces the rest.
* **New pinned version:** change `tools/checksums.json` (scanners),
  `requirements-semgrep-hashed.txt` (Semgrep), or the `python-version`
  / `node-version` in the workflows — and update the "Pinned versions"
  table above in the same change.
* **New job:** give it a `timeout-minutes`, upload its logs with
  `if: always()`, and add it to the workflow's `verification-summary`
  `needs` list so a silently skipped job fails the run.
