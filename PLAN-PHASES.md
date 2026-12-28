# VULNORA — Phased Plan (Phases 0–10)

Written 2026-11-30 as the Phase 0 audit deliverable, on local branch
`feature/parallel-scanners` at `1600181` ("Sync with GitHub bc7b244").
This file plans the work. It does **not** change scope: the prototype freeze
(2026-11-29, see `VALIDATION.md`) still stands, and no phase below is
approved for implementation until the user approves it. `PLAN.md` remains
the frozen prototype plan; this file is the forward plan.

## Status (updated 2026-11-30)

- **Phase 0 — COMPLETE.** Audit done 2026-11-30; baselines measured and recorded below (§0, §0.1, §0.2). Audit findings in the "Phase 0 audit" section are unchanged.
- **Phase 1 — COMPLETE.** Implemented and validated 2026-11-30 on branch `feature/parallel-scanners` (local commit `96c00c1`); user-approved as complete. Actual results:
  - Tests: **50 passed, 0 failed** (`pytest tests/ -q`, 41 original + 9 new in `tests/test_parallel.py`).
  - Vulnerable fixture: **54 findings (8 critical / 21 high / 21 medium / 4 low)** — identical in every parallel and sequential run; per-scanner raw Gitleaks 2, Semgrep 2, Trivy 43, OSV 41, Vulnora checks 9; post-dedupe Gitleaks 2, Semgrep 2, Trivy 41, Vulnora 9. Parallel and sequential assessments identical (finding ids and full merged content).
  - Clean fixture: **0 findings** in every run, all scanners `ok`.
  - Benchmarks (wall clock, Trivy DB warm, real CLI, 2 runs each): vulnerable **4.21 s / 4.13 s parallel vs 5.97 s / 5.54 s sequential** (Phase 0 baseline 6.69 s); clean **3.30 s / 3.55 s parallel vs 4.50 s / 4.37 s sequential** (Phase 0 baseline 4.20 s). About 1.4× on these small fixtures. Independent re-run by the main agent: vulnerable 54 in ~5.0 s, clean 0 in ~3.5 s.
  - Determinism: 3 parallel runs produce identical finding-id sets; parallel ids == sequential ids.
  - Failure handling verified end-to-end (Gitleaks binary temporarily removed, then restored): scan completed, total still 54, failure visible in `scanner_status`.
  - Implementation: `ThreadPoolExecutor` + `prlimit` (not processes or `preexec_fn`); `--max-workers` flag > `VULNORA_MAX_WORKERS` env > default 4, clamped to [1, 8]; canonical-order re-assembly before `dedupe()`.
- **Corrected baselines going forward:** vulnerable **54 (8/21/21/4)**, clean **0**, tests **50 passed** (was 41 before Phase 1). The directive's "51" was the pre-validation count; see §0.1.
- **Phase 2 — COMPLETE.** Implemented and validated 2026-11-30 on branch `feature/scanner-reliability`; user-approved as complete. Actual results:
  - Tests: **96 passed, 0 failed** (`pytest tests/ -q`, 50 pre-existing + 46 new in `tests/test_reliability.py`); suite re-run 10× consecutively with no failures after the final fix (see the real bug below).
  - Vulnerable fixture: **54 findings (8/21/21/4)** in every run (parallel and sequential), identical finding ids and merged content; clean fixture: **0 findings**, all scanners `ok`.
  - Benchmarks (wall clock, Trivy DB warm, real CLI): vulnerable parallel **4.69 s** vs sequential **6.93 s**; clean parallel **3.74 s / 3.49 s** vs sequential **4.49 s**. Same ~1.4× as Phase 1 — no speed sacrificed, none gained; reliability work adds ~0.1–0.5 s of per-scanner overhead at most.
  - Failure handling verified end-to-end with real binaries: Gitleaks removed → exit 3, `WARNING: 1 of 5 scanners failed`, assessment saved with 54 findings (Trivy corroborates the JWTs), `incomplete_scanners: ["gitleaks"]`; `--no-fail-on-error` restores exit 0 with the warning still shown. `--scan-timeout 1` on the vulnerable fixture → all 4 scanners `timeout`, Vulnora checks still complete (9 findings), exit 3, wall 2.19 s, no orphaned processes.
  - Server verified live: `POST /api/scans` on clean returns 200 `partial: false`; with Gitleaks missing returns 200 `partial: true`, 54 findings, `incomplete_scanners: ["gitleaks"]`, assessment retrievable via `GET /api/assessments/{id}`.
  - **Real bug found and fixed during testing:** a scanner killed by the cumulative-deadline path was reported `ok` — `_run` returned the raw `-15` (SIGTERM) return code, which no runner recognised. Fixed with `_classify_returncode` (a signal death is a `timeout` when the deadline has passed, `failed` otherwise) plus a shared `_result_from_error` mapper; covered by `test_classify_returncode` and the deadline tests, which flaked until the fix and then passed 6/6 in the timing subset and 10/10 full-suite runs.
  - **OSV exit-code deviation (documented, evidence-based):** the authorization's §G as literally written ("any non-zero OSV exit = failed") is wrong for OSV — verified on the real binary 2026-11-30: OSV exits **1 when vulnerabilities are found** (vulnerable fixture: exit 1, full valid report, clean stderr) and **127 on a network failure** (which writes a valid-looking *empty* report — only the exit code and stderr reveal the failure). A literal §G would mark OSV `failed` on every vulnerable scan and make the CLI exit 3 on every vulnerable project. Implemented instead: exit 0 → ok; exit 1 → ok unless stderr carries an error signal (then `failed`, findings preserved); any other non-zero exit → `failed`, findings preserved. This preserves §G's intent (a failed OSV run is never reported `ok`) while respecting OSV's exit-code semantics. See `run_osv` in `cli/vulnora_cli/scanners.py`.
  - Implementation: `ScannerResult` dataclass (findings/status/detail/duration_s/report_bytes/retries); `scanner_status` strings unchanged for backward compatibility, structured fields added as `scanner_details` + `incomplete_scanners` in the assessment JSON; pre-flight temp-dir check (`VULNORA_MIN_TMP_MB`, default 500, fallback `.vulnora/tmp`); exit codes 0/2/3 + `--no-fail-on-error`; report validation + bounded retry (max 2, backoff 2 s/4 s + jitter, transient-network only); cumulative 600 s deadline enforced by terminating tracked process groups (`start_new_session` + `killpg`, SIGTERM → SIGKILL, reaped); `prlimit` limits unchanged.
  - Operational note: on this VM `/tmp` is a 512 MB tmpfs and the 500 MB floor leaves ~11 MB of headroom, so the fallback engaged during two validation runs (free space dipped under 500 MB) — the fallback worked correctly and the scan results were identical (54 findings). On machines with a small `/tmp`, expect the fallback to engage; lower `VULNORA_MIN_TMP_MB` if that is unwanted.
- **Corrected baselines going forward:** vulnerable **54 (8/21/21/4)**, clean **0**, tests **96 passed** (was 50 before Phase 2).
- **Phase 3 — COMPLETE.** Implemented and validated 2026-11-30 on branch `feature/scanner-caching`; user-approved as complete. Actual results:
  - Tests: **138 passed, 0 failed** (`pytest tests/ -q`, 96 pre-existing + 42 new in `tests/test_cache.py`).
  - Vulnerable fixture: **54 findings (8/21/21/4)**, clean fixture: **0 findings** — identical in cold, warm, `--no-cache`, and every invalidation scenario; cached findings equal fresh findings exactly (ids and full content, apart from first_seen/last_seen timestamps).
  - Benchmarks (wall clock, Trivy DB warm, real CLI): vulnerable cold **5.92 s** → warm **0.26 s** (~23×); clean cold **3.96 s** → warm **0.25 s** (~16×). Invalidation is per-scanner: a source change re-runs 4 scanners (OSV hits, 5.02 s); a lockfile change re-runs 4 (vulnora-check hits, 4.79 s); a rule change re-runs only Semgrep (4 hit, 2.02 s). `--no-cache` vulnerable 4.91 s / clean 3.38 s. Pre-cache baseline (synced main): vulnerable parallel 4.08 s, sequential 5.72 s; clean parallel 3.27 s, sequential 4.39 s. Cold-with-cache costs ~0.6 s of key building on a first-ever scan (parallel version queries) and ~0.01 s once the versions cache is warm.
  - Cache: 5 entries per fixture after a cold scan (vulnerable ~290 KB with orphaned keys from the benchmark, ~225 KB for the live keys; clean ~8 KB). Old keys are kept (reverting a file re-hits them) and can be removed with `--clear-cache` or `Cache.cleanup()`.
  - Failure behaviour unchanged: Gitleaks removed + `--no-cache` → exit 3, `unavailable`, 54 findings, PARTIAL; with a warm cache the same run also exits 3 — the missing binary makes the version component "unknown", so the key differs and the stale entry is never served. Server verified live: two `POST /api/scans` on clean return 200, 0 findings, `partial: false` (second in 0.6 s, served from cache). Dashboard build passes.
  - **Real bug found and fixed during testing:** the first cold scan reported **57 findings, not 54** — Gitleaks matched the 64-hex cache keys and content hashes in the new `.vulnora/cache/*.json` files with its `generic-api-key` rule (4 spurious findings from Vulnora's own cache files). Fixed by scoping: `_is_vulnora_managed()` drops findings whose asset is inside `.vulnora/` in `run_gitleaks`, `run_semgrep`, and `_parse_trivy` — the same scoping discovery already applies (`SKIP_DIRS`). This is scoping, not suppression: no project file is affected, and baselines are 54 before and after. Also fixed in the same pass: `semgrep --version` costs ~1.3 s, so the version now comes from package metadata in-process (falling back to `--version`), and version queries run concurrently.
  - Implementation: new `cli/vulnora_cli/cache.py` (`Cache`, `CacheKey`, `build_cache_keys`, content hashing, atomic writes + flock, versions cache, Trivy DB metadata, OSV TTL); `ScannerResult` gains `cached`/`cache_status`/`cache_key`; `run_all_scanners` gains `cache`/`cache_keys` (lookup-before-run, store-only-on-`ok`); `save_assessment` gains an additive `cache` summary; CLI gains `--no-cache`, `--clear-cache`, `--cache-info`. OSV TTL default 24 h (`VULNORA_OSV_CACHE_TTL_HOURS`); Trivy DB `UpdatedAt` is part of the key (no caching at all when DB metadata is unreadable).
  - Known limitations: orphaned entries accumulate until `--clear-cache`/`cleanup()`; a cache hit bypasses the binary-availability check only in the sense that a *valid* entry is served — a missing binary changes the version component, so it invalidates instead (verified); retry classification and the `/tmp` notes from Phase 2 still apply.
- **Corrected baselines going forward:** vulnerable **54 (8/21/21/4)**, clean **0**, tests **138 passed** (was 96 before Phase 3).
- **Phase 4 — COMPLETE.** Implemented and validated 2026-11-30 on branch `feature/incremental-scanning`; implementation authorized by the user after approval of the revised design (audit `PLAN-PHASE4-AUDIT.md`, 2,077 lines, §14 governs; decisions D1–D8, corrections A–E, clarifications C1–C3). Actual results:
  - Tests: **226 passed, 0 failed** (`pytest tests/ -q`, 138 pre-existing + 88 new: 29 in `tests/test_history.py`, 19 in `tests/test_incremental.py`, 15 in `tests/test_recovery.py`, 25 in `tests/test_server_phase4.py`).
  - Vulnerable fixture: **54 findings (8/21/21/4)**, clean fixture: **0 findings** — identical in cold, warm, `--no-cache`, and every invalidation scenario. First Phase 4 scan on a project with existing assessments: **new=0, existing=54** (backfill from the 66-assessment pile; `first_seen` preserved from the earliest assessment). Warm repeat: 54 existing, 0 new, 5 cache hits.
  - Benchmarks (wall clock, Trivy DB warm, real CLI): vulnerable cold **4.33 s** → warm **0.29 s** (~15×); clean cold **3.76 s** → warm **0.25 s**; `--no-cache` vulnerable 3.67 s. One-file-change incremental scan 3.49 s — Phase 4's primary value is history, not speed: Gitleaks/Trivy/OSV still run full (only Semgrep scopes), so the incremental win is bounded by the full-run scanners, exactly as the audit predicted (§9, §12).
  - 12 fixture scenarios verified end-to-end (incremental vs fresh full-scan equivalence wherever complete coverage is claimed): initial full scan (54, backfilled as existing); repeat unchanged (54 existing, first_seen verbatim); modify one source file (incremental, Semgrep scoped, line-shifted finding carries `possible_previous_id`, old id resolves, diff vs full = exactly the 1 out-of-scope Semgrep finding); add a file (new eval finding detected; diff vs full = exactly the 2 out-of-scope Semgrep findings); delete a file (deleted file's 3 history records all resolve — empty Semgrep target set falls back to a full Semgrep run); modify lockfile (dependency findings identical; diff vs full = exactly the 2 out-of-scope Semgrep findings); modify a rule (pack-hash mismatch → full Semgrep, `fallback_reason="semgrep-scope-audit"`); change a custom check (findings identical); scanner failure (Gitleaks removed → exit 3, findings preserved, nothing resolved); incomplete assessment (`--scan-timeout 1 --no-cache` → exit 3, 0 resolved, 96 coverage gaps); revert a changed file (old finding reappears); reintroduce a resolved finding (2 reappeared).
  - Server verified live: `POST /api/scans` on a vulnerable copy returns 54, `partial: false`; PATCH `.../status` → 200, disposition `acknowledged` in `history.json` and SQLite, consistency check reports consistent; rescan preserves the disposition in the new assessment and in the old assessment view (project-level overlay). Dashboard build passes.
  - **Real bugs found and fixed during testing:** (1) `save_history` initially re-redacted the whole history dict — the generic hex-token pattern destroyed the 64-hex `project_id`, breaking D1 identity on the next load. Fixed: redact findings only, never the header. (2) The server's `save_assessment`/`_validate_assessment` redacted the whole assessment dict, so a digit-containing `project` path (e.g. `/tmp/p4srv`) became `***REDACTED***` and PATCH returned 503 "project directory absent". Fixed by redacting only the secret-carrying payloads (`findings`, `resolved`, `scanner_details`, `history_recovery`) via `db.redact_assessment_payload`. Both fixes have regression tests.
  - **Spec-grounded findings (not deviations):** backfill unions all accumulated assessments, so history carries **110 records** for the vulnerable fixture (56 stale records from older lockfile/DB states resolve on the next full-coverage scan, per rule 4 — the second scan shows `resolved=56`); corrupt-history recovery resolves nothing by design (§5.2); a deleted file's Semgrep findings resolve because an empty target set falls back to a full Semgrep run; an incremental scan legitimately observes fewer findings than a full scan (out-of-scope Semgrep findings stay `existing` with `coverage_gap`, never resolved).
  - Implementation: new `cli/vulnora_cli/history.py` (`project_id_for`, `acquire_history_lock` on stable `.vulnora/history.lock`, checksum, backfill, corrupt-history recovery, lifecycle engine, `acknowledge_recovery`), new `cli/vulnora_cli/state.py` (content-hash snapshot/diff, `state.json`); `Finding` gains `lifecycle`/`disposition`/`disposition_unrecoverable`/`sources`/`possible_previous_id`/`reappeared_despite_manual_resolution` (all declared Pydantic fields; `dedupe()` populates `sources` as the sorted union); `ScannerResult.scoped`, `run_semgrep(targets=…)`, scoped Semgrep only when the rule-pack audit passes (`rules/FILE-LOCALITY-AUDIT.md`, pack hash `089707b6…08ffe`, all 5 rules file-local); server migrations 1–8 with `schema_version`, `projects`, `finding_history`, PATCH endpoint (403/409/503/200 in the §7.3 order), `GET`/`POST /api/projects/{id}/history-consistency`, `list_findings` ordered by `created_at`, disposition overlay in finding views.
  - Known limitations: the `/tmp` 512 MB tmpfs leaves ~11 MB above the 500 MB pre-flight floor (tests set `VULNORA_MIN_TMP_MB=10` where needed; the full suite also passes without the override when /tmp is clean); backfill timestamps are historical approximations; a cache hit bypasses the binary only when the key matches (missing binary invalidates); the dashboard does not yet surface lifecycle/disposition (Phase 8).
- **Corrected baselines going forward:** vulnerable **54 (8/21/21/4)**, clean **0**, tests **226 passed** (was 138 before Phase 4).
- **Phase 5 — COMPLETE.** Implemented and validated 2026-12-01 on branch `feature/finding-normalization`; implementation authorized by the user after approval of the revised design (audit `PLAN-PHASE5-AUDIT.md`, §14 governs; decisions PD-1–PD-14, Q1–Q7 decided 2026-11-30). Not committed/pushed, no PR, main untouched — user approval still required for those, as with Phases 2–4 at completion. Actual results:
  - Tests: **330 passed, 0 failed** (`pytest tests/ -q`, 243 pre-existing + 87 new: 33 in `tests/test_normalization.py`, 23 in `tests/test_identity.py`, 19 in `tests/test_canonical_history.py`, 12 in `tests/test_server_phase5.py`).
  - Vulnerable fixture: **51 findings (5/21/21/4)** — down from 54: exactly the 3 redundant service-role findings collapse 4→1 (Gitleaks `jwt` + Trivy `jwt` + Semgrep service-role + Vulnora `VULNORA-NEXTJS-003` on the same credential merge into one canonical finding carrying all 4 contributing rule ids, all 4 sources, and the evidence union); clean fixture: **0 findings**. Identical warm and `--no-cache` (finding IDs equal); cold vs warm IDs identical.
  - Groups: **1 finding group** (RLS on table `notes`, 4 members: `VULNORA-SUPABASE-001/002/003`) — grouped, not merged; the two `SUPABASE-003` findings stay distinct; GET/POST `VULNORA-NEXTJS-002` stay distinct; the anon-key `jwt` stays a separate finding.
  - Cache: format **v1 → v2**; first post-upgrade scan is cold (v1 entries invalidated, not served), second scan warm with identical finding IDs. Warm vulnerable scan 0.44 s vs ~7.3 s `--no-cache` (single runs, Trivy DB warm); warm scan reports 5 cache hits.
  - History/server: first Phase 5 scan migrates history (canonical record, `id_aliases`, member records marked `superseded_by`, dispositions transferred per the PD-6/PD-14 rules); history now **112 records, 9 aliases, `recovery_state` ok**. Server migration step 9 applies cleanly to fresh, Phase 4, and hand-built old DBs; PATCH on an old member id returns 200 on the canonical finding with `resolved_from`; consistency endpoint reports consistent after migration.
  - Report: HTML renders per-source evidence (first 10 excerpts inline, the rest behind a plain `<details>Show all N excerpts</details>` expand; the stored assessment JSON keeps the complete evidence union, no cap, no `evidence_truncated` field), severity-disagreement notes, merged-finding contributing rules, group listings, and an unresolved-credential note for secret findings with no identity token. A rendered report from a fresh vulnerable assessment contains zero raw secret material (grep over the seeded fixture secrets and the `eyJ` JWT prefix: 0 matches).
  - **Real defect found and fixed during Stage 8 (Fix 0):** the server alias table was specified with a single-column `old_id` PK and `resolve_alias` fell back to a global lookup — but finding-id fingerprints are `sha256(rule|asset|line)` over relative paths, so two projects with the same file layout share member ids; the second project's alias insert was silently dropped and a PATCH on project B's old id could resolve to project A's canonical id (a cross-project disposition leak). Fixed with composite PK `(old_id, project_id)` plus strictly project-scoped resolution (unknown project → id unchanged); regression test `test_fix0_aliases_are_project_scoped` was verified failing against the pre-fix code. The plan's §6 item 4 was corrected in the same change. The local server DB is still at schema v8 (step 9 has not run against it); only test DBs have seen v9.
  - Implementation: new `cli/vulnora_cli/identity.py` (project-local HMAC identity key, 0600, never in any payload); `normalize.py` gains `canonical_id`/`canonical_key`/`credential_token`/`key_name`/`contributing_rule_ids`/`severities_by_source`/`severity_disagreement`/`merged_from`/`member_coverage`/`disposition_conflict`, `FindingGroup`, `canonical_key_for`/`canonical_merge`, union `dedupe()`; `history.py` gains `id_aliases` migration + disposition transfer + re-key re-migration + partial-scan coverage; server migration step 9 + alias-aware PATCH/consistency/repair; `report.py` gains the Stage 8 rendering; `CACHE_FORMAT_VERSION` 1 → 2.
  - Known limitations: the live fixture never exceeds 5 evidence excerpts per finding and has no severity disagreement or unresolved-credential finding, so the `<details>` expand, disagreement note, and unresolved-credential note are covered by synthetic tests only; the dashboard does not yet surface canonical ids, groups, lifecycle, or disposition (Phase 8); the `/tmp` 512 MB tmpfs quirk from Phases 2–4 still applies (tests set `VULNORA_MIN_TMP_MB=10` where needed).
- **Corrected baselines going forward:** vulnerable **51 (5/21/21/4)**, clean **0**, tests **330 passed** (was 243 before Phase 5).
- **Phase 7 — COMPLETE.** Implemented and validated 2026-12-01 on branch `feature/risk-engine`; implementation authorized by the user after approval of the Stage 1 audit (`~/workspace/phase7-stage1-audit-report.md`). Not committed/pushed, no PR, main untouched — user approval still required for those. Actual results:
  - Tests: **540 passed, 0 failed** (`pytest tests/ -q`, 437 pre-existing + 103 new: 80 in `tests/test_risk.py`, 19 in `tests/test_risk_integration.py`, 4 in `tests/test_server_phase7.py`).
  - Independent review (2026-12-01, same branch, no commit/push): 5 defects found and fixed — secret-in-source reachability was `proven` (D1); any `VULNORA-NEXTJS-003` finding was treated as a browser-exposed service-role credential (D2); the CVE-2026-75604 verdict recorded `app-router-only` evidence unconditionally (D3); Trivy paired scores with the other CVSS version's vector (D4) and emitted empty per-authority entries (D5). Each fix has regression tests verified failing before / passing after. Net effect on the fixture: risk bands 9 critical / 17 high → **8 critical / 18 high** (anon-key finding 80.0 critical → 70.0 high); all other claimed results unchanged. One open item, reported not fixed: a real partial scan (trivy binary moved aside) drops corroborated findings by exactly 5 points on the confidence factor (CVE-2026-75604 50.0 high → 45.0 medium), contradicting the documented "coverage changes no score" guarantee — the engine cannot recover the lost corroboration without inventing it, so this needs a model decision, not a code patch.
  - Vulnerable fixture: **51 findings (5/21/21/4)**, clean fixture: **0 findings** — identical warm and `--no-cache` (finding IDs, risk and remediation content, timestamp-normalised). CVE-2026-75604 live: severity critical, risk 50.0 (high), applicability `not_applicable_in_config`, reachability `unproven`.
  - Cache format **2 → 3** (parse-time CVSS provenance fields only; risk is post-merge and never cached). Server migration step 11 (fresh + hand-built v10 DBs verified on temp DBs only; live `server/data/vulnora.db` still at schema v8).
  - Known limitations: no call-graph (dependency reachability always unproven); no deployment/hosting/network metadata (dependency exposure always unknown); dashboard list views do not yet show risk bands (Phase 8).
- **Corrected baselines going forward:** vulnerable **51 (5/21/21/4)**, clean **0**, tests **540 passed** (was 437 before Phase 7).
- **Phase 9 — COMPLETE, MERGED 2026-12-02.** PR #9 merged (`merged_at` 2026-12-02T17:31:52Z; GitHub `main` head `addda107`). Local `main` synced via merge commit `754f45d`. Implementation record: §Phase 9 below.
- **Phase 10 — IN PROGRESS (started 2026-12-02, branch `feature/testing-benchmarking-release`, base `754f45d` = GitHub `main` after PR #9 merged).** Scope: real-scanner E2E tests, fixture baselines, determinism, cache/incremental regressions, benchmark harness + `BENCHMARKS.md`, CI, docs, release checklist, independent review, plus the UI quality correction addendum (remove card-everything AI-dashboard patterns, Finding Detail restructure, drop the visible `prototype` header label — removed by workstream 7, V logo/wordmark kept; user's screenshot did not arrive — before-shots captured live). **True baseline on the merged tree (assistant-verified 2026-12-02): backend 806 passed, 6 FAILED — NOT the Phase 9 feature-branch 812/0.** All 6 are the OSV-cache-expiry class (tests asserting exit 0 / full coverage whose OSV cache aged past its 24 h TTL; live OSV impossible on this VM, DB host 403); fixing them is §6 work via the existing OSV-only-partial helpers (done by workstream 3 — coordinator's final full-suite run on the finished tree: **855 passed, 0 failed**, 941.52 s). Frontend 68 passed (13 files), production build clean (JS 265.64 kB / 78.82 kB gzip, Phase 10 verified). Independent fixture scans: vulnerable **51 canonical (5/21/21/4)** — layered raw 97 warm / 56 cold → post-per-scanner-dedup 54 (8/21/21/4, the §0.1 count) → canonical 51; clean **0**; risk bands 8/18/21/4 with a valid OSV cache, 8/17/22/4 when OSV is unavailable (CVE-2026-75604 45.0 medium via the documented D6 mechanism). The Phase 9 "812 passed" figure in §Phase 9 below is the feature-branch record and stands as history; the merged-tree figure is 806/6. `BENCHMARKS.md` exists with measured results (workstream 4; cold medians: vulnerable 15.9 s, clean 8.4 s, shadcn-ui/taxonomy 67.7 s); CI workflows exist as untracked files (`.github/workflows/ci.yml`, `real-scanners.yml`, `benchmarks.yml`, workstream 5) with no green run recorded yet — a real GitHub run is required to verify them. No git operations without separate authorization; do not begin any other phase.

## Phase 0 baselines (measured 2026-11-30, this audit)

| Check | Directive baseline | Measured | Verdict |
|---|---|---|---|
| `pytest tests/ -q` | 41 passed, 0 failed | **41 passed in 0.72 s** | ✅ matches |
| Clean fixture `fixtures/clean-nextjs-supabase` | 0 findings total | **0 findings** (Gitleaks 0, Semgrep 0, Trivy 0, OSV 0, Vulnora checks 0), all scanners `ok` | ✅ matches |
| Vulnerable fixture `fixtures/vulnerable-nextjs-supabase` | 51 (6 crit / 20 high / 21 med / 4 low; Gitleaks 0, Semgrep 2, Trivy 41, OSV 41, Vulnora 8) | **54 (8 crit / 21 high / 21 med / 4 low)** — raw: Gitleaks 2, Semgrep 2, Trivy 43, OSV 41, Vulnora 9; post-dedupe by scanner: Gitleaks 2, Semgrep 2, Trivy 41, Vulnora 9 (OSV 41 all merged into Trivy findings; 2 Trivy secrets merged into Gitleaks) | ⚠️ **DISCREPANCY — see §0.1** |

### §0.1 Baseline discrepancy: vulnerable 54, not 51

The directive's "51" is the **pre-validation** count (`VALIDATION.md` §3:
51 = 5 crit / 21 / 21 / 4, before the validation fixes). The frozen,
validated baseline is **53** (7 / 21 / 21 / 4; Gitleaks 2, Semgrep 2,
Trivy 41, Vulnora-check 8). The current 54 differs from the frozen 53
by **exactly +1**, fully explained by the synced `bc7b244` change:

- `cli/vulnora_cli/checks_nextjs_supabase.py`: the service-role
  client-code check now also matches `lib/supabase-client.*` and runs
  inside the `NEXT_PUBLIC_` exposure branch. The vulnerable fixture's
  `lib/supabase-client.ts` references a service-role key, so it now
  emits one additional critical `VULNORA-NEXTJS-003` finding
  ("Service-role key referenced in client-side code"). Verified:
  the pre-`bc7b244` predicate (`app/` / `components` / `lib/client`)
  does **not** match `lib/supabase-client.ts`; the new predicate does.
  The other 8 Vulnora-check findings are identical to the freeze.
- The directive's "Gitleaks 0" is also stale: Gitleaks has reported 2
  findings (service-role JWT critical, anon JWT high, from the
  git-ignored `fixtures/vulnerable-nextjs-supabase/.env.local`) since
  the validation pass (`VALIDATION.md` §10: "gitleaks 2").

**Corrected baselines going forward: vulnerable 54 (8/21/21/4),
clean 0, tests 41 passed.** Nothing was "fixed" to reach these numbers;
no fixture was repaired, no finding suppressed, no severity changed.
Latest assessment ids from this audit: vulnerable `84f7fe436ba2` (54),
clean `9af9b999bb02` (0).

### §0.2 Baseline timings (wall clock, `time.perf_counter` around the CLI)

Trivy DB was **warm** for every run (`~/.cache/trivy/db`,
downloaded 2026-11-29 18:04, `UpdatedAt` 2026-11-29 12:59 UTC,
`NextUpdate` 2026-11-30 12:59 UTC; the `--skip-db-update` path was
used). A cold first run adds a DB download (not measured here).
Timings include Python startup, discovery, and the always-on
Vulnora checks (~0.3–0.5 s of the total).

| Run | Run 1 | Run 2 |
|---|---|---|
| Full vulnerable scan | ~7.4 s | **6.69 s** |
| Full clean scan | 7.13 s (all `ok`) | 6.31 s — ⚠️ see note; clean rerun **4.20 s** (all `ok`) |
| Gitleaks only (vuln. fixture) | 0.94 s | 0.98 s |
| Semgrep only | 1.94 s | 1.96 s |
| Trivy only | 1.64 s | 1.66 s |
| OSV-Scanner only | 1.72 s | 1.50 s |
| Vulnora checks | not isolated; in-process, sub-second (full scan minus scanner sum ≈ 0.45 s incl. startup/discovery/store) | — |

Note on the clean 6.31 s run: Semgrep, Trivy and OSV all failed at once
with `error: could not parse <scanner> report: Expecting value: line 1
column 1 (char 0)` while the CLI still exited 0 and stored a 0-finding
assessment. Root cause was the audit itself: an earlier `cp -r` of the
repo filled the 512 MB `/tmp` tmpfs, so the scanners' temp report files
came out empty. After clearing `/tmp`, the rerun was clean (4.20 s,
all `ok`). This is itself a Phase 0 finding — see audit §B3: a failed
scanner is indistinguishable in totals from a genuinely clean scan.

Per-scanner totals are roughly additive on these tiny fixtures
(sum ≈ 6.2 s vs full ≈ 6.7 s), so parallelisation gains here are
small in absolute terms; the gain scales with repo size, where
Semgrep and Trivy dominate. The value of Phase 1 is throughput and
wall-clock on real projects, plus the reliability work in Phase 2.

---

## Phase 0 audit (concise)

### Working components

- **CLI scan pipeline** (`cli/vulnora_cli/__main__.py`, 104 lines):
  sequential discovery → 4 scanners → Vulnora checks → dedupe/sort →
  JSON store. Clean, readable, honest statuses. Exit code 0 even when
  a scanner errors (see B3).
- **Discovery** (`discovery.py`): framework/env/route/action/migration
  inventory, symlink-safe walk, skips `.git`/`node_modules`/`.next`/
  `.vulnora`. Correctly identifies both fixtures.
- **Scanner runners** (`scanners.py`, 378 lines): subprocess list-form
  only, minimal env (PATH/HOME/TMPDIR + proxy vars), POSIX rlimits
  (CPU 600 s, file size 100 MB, 256 fds), 20 MB stdout / 5 MB stderr
  caps, per-scanner timeouts (180 s; Trivy retry 300 s). Missing binary
  → `scanner-unavailable`, never faked. Trivy↔OSV corroboration via CVE
  alias as canonical rule id; Trivy secrets merge into Gitleaks.
- **Normalization** (`normalize.py`): Pydantic v2 `Finding` schema,
  fingerprint `(rule_id | asset | line)` — scanner-independent, so
  cross-scanner duplicates merge and corroborate. `dedupe()` unions
  evidence (max 5), keeps earliest `first_seen`.
- **Privacy** (`privacy.py`): fixed `***REDACTED***` mask (no prefix),
  labelled-key + JWT + high-entropy redaction, defence-in-depth
  re-redaction in `store.py`, `server/db.py`, `report.py`. No raw
  secret observed in any assessment JSON produced by this audit.
- **Vulnora checks** (`checks_nextjs_supabase.py`): 9 findings on the
  vulnerable fixture, 0 on clean; auth-call allowlist, GET-only-if-
  privileged-client rule, `WITH CHECK (true)` detection. All
  evidenced with file:line.
- **Server** (`server/app.py`, `server/db.py`): loopback-only
  (`127.0.0.1`, no `--host`), CORS restricted to `127.0.0.1:5173` /
  `localhost:5173`, single-scan semaphore (429 if busy), path
  confinement + optional `VULNORA_SCAN_ROOTS` allowlist, assessment
  import validates against the Pydantic model and re-redacts, imports
  the exact file the scan wrote (not newest-by-mtime). SQLite schema
  mirrors the CLI JSON contract.
- **Dashboard** (`web/src/`): React + TS + Vite + Tailwind; Dashboard /
  Projects / AssessmentDetail / FindingDetail all read the real API
  (`web/src/api.ts`); severity ≠ exploitability labelling present in
  UI, HTML report, and README; isolation warning in CLI, report,
  and dashboard (pinned by `tests/test_freeze.py`).
- **Tests**: 41 passed; `test_freeze.py` pins the freeze corrections
  (CVE-2026-75604 verdict, reachability wording, loopback-only,
  isolation warning). `test_validation.py` (154 lines) covers the
  validation pass.

### Technical debt

1. **No test runs a real scanner end-to-end.** `test_freeze.py` mocks
   all four scanners; the remaining tests are unit-level (discovery,
   normalize, privacy, checks). The 54/0 baselines are therefore
   verified only by manual CLI runs, not by CI. There is no test that
   asserts fixture counts.
2. **`PLAN.md` still says "vulnerable 51 / clean 30"** in places and
   `README.md` "Verified results" still shows the frozen 53/30 table;
   both are now stale against the synced `bc7b244` state (54/0).
   The clean-fixture dependency story changed completely (next 14.2.32
   → 15.5.29 etc.) and no doc records the new 0-finding clean result
   except this file.
3. **Duplicated redaction/validation logic** across CLI store, server
   import, and report rendering (defence-in-depth by design, but three
   call sites to keep in sync). `schemas.py` is a thin re-export.
4. **Hardcoded scanner set and paths**: scanner names, `TIMEOUT=180`,
   and the `SCANNERS` dict in `scanners.py` (which omits Semgrep —
   `run_semgrep` is not in it, a latent inconsistency) are scattered;
   no per-scanner config object exists for Phase 1 to hang
   concurrency/timeout settings on.
5. **Dashboard is minimal**: only `SeverityBadge.tsx` exists as a
   component; `PLAN.md` names a `FindingTable.tsx` that was never
   created (tables are inlined in pages). No pagination, filtering,
   or search on findings; no scan progress UI (the scan button just
   shows "Scanning…" until the 900 s server timeout or a result).
6. **`Discovery` re-reads every `.ts/.tsx/.js/.jsx` file twice**
   (once for `use server`, once for supabase-client detection is the
   same pass — actually one pass; but `run_checks` re-reads every
   route/action/migration file again, and `_line_no` scans text
   linearly per finding). Fine at fixture scale, wasteful at repo scale.

### Performance bottlenecks

1. **Sequential execution** (`__main__.py::cmd_scan`): Gitleaks →
   Semgrep → Trivy → OSV → checks, strictly serial. Sum-of-parts
   ≈ full-scan time on fixtures; on real repos Semgrep (whole-tree
   parse) and Trivy (DB load + filesystem walk) dominate and the
   serial sum is the wall clock. This is what Phase 1 parallelises.
2. **Trivy DB load on every run**: `--skip-db-update` avoids the
   network, but Trivy still loads the ~1.8 GB `trivy.db` from
   `~/.cache` per invocation. A cold DB (first run, or after
   `NextUpdate` passes) triggers a download inside the scan.
3. **OSV-Scanner is network-bound** (`api.osv.dev` per lockfile) with
   no local cache; its time is almost entirely round-trips.
4. **Semgrep startup**: ~2 s on a 6-file fixture — dominated by
   interpreter + rule load, not scanning. Per-run fixed cost.
5. **No caching anywhere**: every scan re-runs every scanner over the
   whole tree, re-parses every report, and rewrites a fresh assessment
   (new random id each time — no stable assessment identity across
   runs, so "first_seen/last_seen" never actually spans runs; see
   Architecture §A3).

### Reliability weaknesses

- **B1 — Scanner failure is silent in the headline numbers.**
  `cmd_scan` prints the per-scanner status but exits 0 and stores a
  normal assessment even when a scanner errors (demonstrated in §0.2:
  three scanners failed, total still "0 findings"). A user reading
  only the total cannot tell "clean" from "scanners broken". The
  `scanner_status` map is the only signal, and the dashboard shows it
  only as a string.
- **B2 — Shared `/tmp` (`tempfile.TemporaryDirectory`) is a single
  point of failure.** All four scanners write reports there; a full
  or unwriteable TMPDIR fails them all at once (demonstrated).
  No pre-flight disk-space check, no fallback directory, no
  per-scanner temp dir isolation.
- **B3 — No cumulative timeout.** Per-scanner 180 s (Trivy retry
  300 s) but no overall scan budget; four slow scanners + server
  900 s timeout can stack. The server's single-scan semaphore means
  one hung scan blocks all dashboard scans with 429 until it dies.
- **B4 — Trivy retry logic is report-existence-based, not
  error-aware**: if the first run writes a partial/empty report, the
  retry never triggers and parsing fails instead. (Same pattern in
  Semgrep/OSV: `out.exists()` is checked, but an empty file passes
  the check and fails at `json.loads`.)
- **B5 — `preexec_fn=_limits` + `subprocess.run` in a threaded
  server**: `preexec_fn` is unsafe with threads (documented CPython
  caveat) and the server triggers scans via `subprocess.run` from a
  request thread. Works today (single-scan semaphore), but it is a
  known footgun for Phase 1/2.
- **B6 — OSV non-zero exit handling is asymmetric**: `_rc != 0 and
  not findings` errors only when nothing was parsed; a partial
  failure that still yields findings is reported `ok`.
- **B7 — No retry/backoff for transient network failures**
  (OSV API, Trivy DB download); a single TLS/proxy blip fails the
  scanner for the whole assessment.

### Security limitations (preserved, not fixed here)

- **No scanner isolation** (stated everywhere: CLI warning, README,
  HTML report, dashboard). Scanners run as the CLI user with full
  filesystem access. Do not scan untrusted repos. Phase 9 must not
  weaken the warnings while isolation is absent.
- **No API authentication**: loopback-only is not authentication;
  any local process/user reaching `127.0.0.1:8000` can trigger scans
  (`POST /api/scans`) and read findings. `_check_target` denies
  `/etc /proc /sys /dev /root` but allows any other local path by
  default unless `VULNORA_SCAN_ROOTS` is set.
- **Redaction is pattern-based, not a guarantee** (VALIDATION.md §4):
  unlabelled short secrets and formats no pattern covers can leak.
  `redact_text` runs regexes over every string recursively —
  correct, but a new scanner field that carries a secret in a
  non-string type or an encoded form would bypass it.
- **Path traversal / SSRF surface is narrow but present**: `store.py`
  validates assessment ids; server import confines paths; discovery
  skips symlinks. No DAST, so no SSRF from scanning — but Trivy/OSV
  make network calls to fixed endpoints only.
- **Secrets in fixture**: `.env.local` in the vulnerable fixture
  contains real-looking JWTs (git-ignored, never committed). Anyone
  copying the fixture copies live-format secrets. Rotate/retire them
  if they were ever real.

### Architectural inconsistencies

- **A1 — `SCANNERS` dict omits Semgrep** (`scanners.py` bottom:
  `{"gitleaks", "trivy", "osv-scanner"}`) while `__main__.py`
  calls `run_semgrep` directly. Any generic "run all scanners"
  loop built on `SCANNERS` would silently drop Semgrep.
- **A2 — Fingerprint ignores `source_scanner` by design, but
  `dedupe()` "first wins" on title/description**: for merged
  Trivy+OSV findings the surviving title/description/CVSS is
  Trivy's (it runs first); OSV's fixed-version/CWE are dropped when
  they differ. Corroboration is recorded only as a confidence flag.
- **A3 — Finding identity is not stable across runs**: `id` is a
  content fingerprint (good), but `save_assessment` mints a new
  random assessment id per run and `first_seen`/`last_seen` are
  always "now" — there is no cross-run finding history, so a
  finding can never age, and "resolved" status cannot survive a
  rescan. The server stores assessments by id, so the same project
  accumulates duplicate assessments.
- **A4 — Two stores, no sync**: CLI writes `<project>/.vulnora/
  assessments/*.json`; server writes `server/data/vulnora.db`
  (git-ignored). The dashboard only sees what was imported/scanned
  via the API. CLI scans are invisible to the dashboard until
  imported. No single source of truth.
- **A5 — Severity mapping is per-scanner and lossy**: Semgrep
  ERROR→high / WARNING→medium / INFO→low (except service-role→
  critical special case); OSV severity comes from
  `database_specific.severity` with a `medium` default when absent.
  Two scanners can disagree on severity for the same CVE and the
  merge keeps the first (Trivy's GHSA-based) value silently.
- **A6 — `run_checks` is always-on but ungated by scanner
  selection**: `--scanners gitleaks` still runs all Vulnora checks.
  That is intentional for now, but it means per-scanner timings and
  `--scanners` filtering are not pure, and a future `--no-checks`
  flag does not exist.
- **A7 — `Finding` has no `applicability` / `reachability` fields
  in the schema** even though the dashboard/report prose discusses
  them; they live only in free-text descriptions and VALIDATION.md.
  Phase 7 (risk engine) needs them as first-class fields.

### Normalization / dedupe — the known limitation (Phase 5 input)

The fingerprint `(rule_id | asset | line)` merges well for
dependency findings (line `None`) and per-secret/per-policy splits,
but it **cannot merge findings that describe the same underlying
issue with different rule ids, assets, or lines**:

1. **Service-role exposure is counted 3×** on the vulnerable
   fixture: Gitleaks `jwt` on `.env.local` (critical), Semgrep
   `vulnora-supabase-service-role-in-code` on
   `lib/supabase-client.ts` (critical), Vulnora-check
   `VULNORA-NEXTJS-003` on `.env.local` (critical) **and** on
   `lib/supabase-client.ts` (critical, the new bc7b244 one).
   Same root cause (a service-role key shipped to the browser),
   four findings, three rule ids, two assets. `dedupe()` cannot
   merge them: different `rule_id` ⇒ different fingerprint.
   (VALIDATION.md §3 row 1 already flagged the 3× counting; the
   bc7b244 change makes it 4×.)
2. **RLS findings overlap**: `VULNORA-SUPABASE-001` (RLS disabled
   on `notes`) + `VULNORA-SUPABASE-002` (`USING (true)`) +
   2× `VULNORA-SUPABASE-003` (no `WITH CHECK`) all concern the
   same table/policy set in `001_init.sql`. They are distinct
   checks with distinct remediations, so merging them outright
   would lose information — Phase 5 needs *grouping/related-
   findings*, not just deduping.
3. **Duplicate titles**: the two `SUPABASE-003` findings have
   identical titles and differ only by evidence line; a UI that
   groups by title would collapse them incorrectly.
4. **Trivy secret findings are intentionally aliased to rule
   `jwt`** to merge with Gitleaks — a special-case hack in
   `run_trivy` that works only because both scanners report the
   same file:line. Any line-number drift (e.g. Trivy `StartLine`
   vs Gitleaks `StartLine` differing by one) would silently
   un-merge them.
5. **First-wins merge drops data**: see A2/A5. A merged finding
   keeps one scanner's CVSS, fixed version, and remediation; the
   other's are lost except for extra evidence excerpts (max 5).

### What would block or interact with parallel execution (Phase 1)

- **Shared mutable state: none in the scan path** — each runner
  writes to its own `TemporaryDirectory`, returns a fresh list.
  Safe to parallelise as-is. The only shared writes are the final
  `save_assessment` (single-threaded, after join) and the
  per-runner `print` calls (interleaved output only).
- **`/tmp` contention**: four scanners writing temp reports
  concurrently increases the blast radius of a full TMPDIR (B2).
  Give each scanner its own temp dir (already the case per call)
  and add a pre-flight space check.
- **`preexec_fn=_limits` is not thread-safe** (B5): under
  `ThreadPoolExecutor`, `subprocess.run(preexec_fn=...)` can
  deadlock or mis-apply limits. Phase 1 must either use processes
  (`ProcessPoolExecutor` / `concurrent.futures` with spawn) or
  drop `preexec_fn` in favour of `resource` limits set in the
  child via `subprocess.Popen(..., preexec_fn=...)` only from a
  non-threaded parent — or set limits once per worker process.
- **Trivy DB lock**: two concurrent Trivy invocations (or a Trivy
  run racing a DB update) can contend on `~/.cache/trivy/db`.
  Phase 1 runs one Trivy per scan, so this is a cross-scan hazard
  (CLI + dashboard scan at once), not an intra-scan one — but the
  server's single-scan semaphore already serialises that path.
- **OSV + Trivy both hit the network**; concurrent network use is
  fine, but proxy env is inherited per child — no shared socket
  state.
- **Determinism of `dedupe()`**: first-wins depends on input
  order. Parallel completion order is nondeterministic, so the
  surviving title/description/CVSS for merged findings could vary
  run to run unless Phase 1 sorts scanner results into a fixed
  order before `dedupe()` (e.g. canonical scanner order:
  gitleaks, semgrep, trivy, osv-scanner, vulnora-check).
- **Error aggregation**: today a scanner error is a string in
  `status`; in parallel, exceptions must be captured per scanner
  (not raised out of the pool) and reported the same way, or one
  scanner's crash must not cancel the others.
- **Server semaphore**: `POST /api/scans` already serialises scans;
  Phase 1 changes intra-scan parallelism only and must keep the
  900 s server timeout in mind (parallel scans shorten the window,
  they don't remove the cap).

---

## Phase 1 — Parallel scanners (COMPLETE 2026-11-30)

**Status:** implemented, validated, and user-approved as complete. See the Status section at the top of this file for the actual test results, benchmark results, and corrected baselines. The plan text below is preserved as written; the acceptance criteria are ticked against the measured results.

**Goal:** run Gitleaks, Semgrep, Trivy, and OSV-Scanner concurrently;
Vulnora checks run concurrently too (they are pure local file reads)
or immediately after discovery, whichever is simpler and safe.

**Files:** `cli/vulnora_cli/__main__.py` (`cmd_scan` orchestration),
`cli/vulnora_cli/scanners.py` (runners; `_run`, `_limits`, `SCANNERS`
dict — fix the missing Semgrep entry, A1), `cli/vulnora_cli/normalize.py`
(dedupe input ordering).

**Work:**
1. Introduce a per-scanner config object (name, runner, timeout,
   enabled) to replace the scattered `if "x" in wanted` blocks and
   the incomplete `SCANNERS` dict.
2. Execute runners in a pool. Prefer `ProcessPoolExecutor` (or a
   dedicated worker process per scanner) over threads, because of
   the `preexec_fn` thread-safety problem (B5); if threads are
   chosen, remove `preexec_fn` first and re-implement limits another
   way. Cap workers at 4 (one per scanner); do not spawn unbounded
   workers.
3. Collect results in **canonical scanner order** before `dedupe()`
   so merged findings are deterministic regardless of completion
   order (see "parallel execution" note above).
4. Per-scanner exception capture: a crashing runner records
   `error: <redacted detail>` in `status` and yields `[]`, never
   cancels the other scanners.
5. Keep `--scanners` filtering and the always-on Vulnora checks
   behaviour (A6) unchanged unless the user approves a `--no-checks`
   flag.
6. Preserve the isolation warning, statuses, and output format.

**Acceptance criteria (explicit) — all met 2026-11-30:**
- [x] `pytest tests/ -q` — **50 passed, 0 failed** (41 original + 9 new; no regressions).
- [x] Vulnerable fixture: **54 findings (8/21/21/4)** with the same
  per-scanner raw counts (Gitleaks 2, Semgrep 2, Trivy 43, OSV 41,
  Vulnora 9) and the same post-dedupe by-scanner counts (Gitleaks 2,
  Semgrep 2, Trivy 41, Vulnora 9). Identical finding ids to the
  sequential run.
- [x] Clean fixture: **0 findings**, all scanners `ok`.
- [x] Full vulnerable scan wall clock is **strictly less** than the
  sequential baseline (6.69 s, run 2) on the same machine, measured
  over 2 runs; per-scanner timings reported. Parallel 4.21 s / 4.13 s
  vs sequential 5.97 s / 5.54 s; clean 3.30 s / 3.55 s vs 4.50 s / 4.37 s.
- [x] Determinism: 3 consecutive parallel runs produce identical
  finding-id sets and identical merged-finding content (byte-
  identical assessment JSON apart from assessment id/timestamps).
- [x] One scanner failing (e.g. binary removed / simulated) does
  not cancel the others; the assessment records that scanner's
  error status and the remaining findings are complete.
- [x] No application-code change outside `__main__.py`,
  `scanners.py`, `normalize.py` (ordering only), and tests. No
  fixture changes. No severity/count changes. (Implementation note:
  threads + `prlimit` were chosen over `ProcessPoolExecutor`; see the
  Status section.)

**Depends on:** Phase 0 (this audit). **Blocks:** Phase 2 (the pool
and timeout machinery it introduces is what Phase 2 hardens).

## Phase 2 — Reliability / process management (COMPLETE 2026-11-30)

**Status:** implemented, validated, and user-approved as complete. See the Status section at the top of this file for the actual test results, benchmark results, and corrected baselines. The plan text below is preserved as written. Notes on what was done differently from the plan, and why:
- `preexec_fn` replacement was already done in Phase 1 (`prlimit`); Phase 2 kept it and did not weaken the limits.
- Per-scanner dashboard surfacing is Phase 8 work as the plan anticipated; Phase 2 only made the server return the partial assessment (`partial: true`, `incomplete_scanners`) instead of a 500 on CLI exit 3.
- OSV exit-code handling deviates from the literal authorization §G — see the Status section (OSV exits 1 when vulnerabilities are found; a literal rule would fail every vulnerable scan).

**Goal:** a failed scanner is visible, bounded, and recoverable;
a broken environment cannot masquerade as a clean scan.

**Files:** `cli/vulnora_cli/scanners.py` (`_run`, `_limits`, per-runner
error paths), `cli/vulnora_cli/__main__.py` (exit codes, summary),
`server/app.py` (scan timeout/semaphore).

**Work:**
- Pre-flight checks: TMPDIR exists/writable/has free space (B2);
  fail fast with a clear error before any scanner runs.
- Distinguish "no findings" from "scanner failed" in the CLI
  summary and exit code: non-zero exit (or a distinct exit code)
  when any *requested* scanner errors, while still writing the
  assessment with per-scanner statuses (B1). Dashboard surfaces
  `scanner_status` per scanner, not as a single string.
- Empty/partial report files are treated as errors and trigger the
  Trivy-style retry where applicable (B4); add a cumulative scan
  budget (e.g. overall timeout) on top of per-scanner timeouts (B3).
- Replace `preexec_fn` with a thread-safe limiting mechanism
  (follow-on from Phase 1's choice); add retry with backoff for
  transient OSV/Trivy network failures (B7); make OSV partial-
  failure handling symmetric (B6).
- Server: keep the single-scan semaphore; surface per-scanner
  progress/errors to the dashboard instead of a single
  "Scanning…" state (needs Phase 8 API work — coordinate).

**Depends on:** Phase 1. **Blocks:** Phases 3–5 (caching and
incremental scanning must not cache a failed scanner's empty result
as "clean").

## Phase 3 — Caching (COMPLETE 2026-11-30)

**Status:** implemented, validated, and user-approved as complete. See the Status section at the top of this file for the actual test results, benchmark results, and corrected baselines. The plan text below is preserved as written.

**Goal:** don't re-run a scanner whose inputs haven't changed.

**Files:** new cache module (e.g. `cli/vulnora_cli/cache.py`),
`scanners.py` (cache key per scanner), `store.py` (cache location
under `.vulnora/`), `discovery.py` (input hashing).

**Work:**
- Cache key = hash of (scanner name + version, rule files for
  Semgrep/Vulnora checks, lockfile + relevant source files for
  Trivy/OSV, source tree hash for Gitleaks/Semgrep). Store raw
  scanner outputs (redacted) under `.vulnora/cache/`.
- Never cache an error/empty result as a success (Phase 2 statuses
  gate the cache write). Cache invalidation is explicit and logged.
- Trivy DB freshness: record DB `UpdatedAt` in the cache key /
  assessment so a stale DB is visible.

**Depends on:** Phases 1–2. **Blocks:** Phase 4.

## Phase 4 — Incremental scanning (COMPLETE 2026-11-30)

**Goal:** rescan only what changed; findings persist across runs.
Implemented per `PLAN-PHASE4-AUDIT.md` §14 (D1–D8, corrections A–E,
clarifications C1–C3); see the status entry above for measured
results (226 tests, 54/0 baselines, 12 scenarios, benchmarks).

**Files:** `cli/vulnora_cli/history.py` (new: project identity,
stable `history.lock`, checksum, backfill, corrupt-history recovery,
lifecycle engine, `acknowledge_recovery`), `cli/vulnora_cli/state.py`
(new: content-hash snapshot/diff, `state.json`),
`cli/vulnora_cli/normalize.py` (new `Finding` fields + `sources`
via `dedupe()`), `cli/vulnora_cli/scanners.py` (scoped Semgrep),
`cli/vulnora_cli/store.py` (additive Phase 4 assessment fields),
`cli/vulnora_cli/__main__.py` (scan wiring, `history
acknowledge-recovery`), `rules/FILE-LOCALITY-AUDIT.md` (Semgrep
file-locality audit: all 5 rules file-local, SCOPED-OK),
`server/db.py` (migrations 1–8, `finding_history`, import merge,
ordering fix, disposition overlay), `server/app.py` (PATCH endpoint,
history-consistency GET/POST), `tests/test_history.py`,
`tests/test_incremental.py`, `tests/test_recovery.py`,
`tests/test_server_phase4.py`.

**Work done:**
- Deterministic project identity `sha256("vulnora-project-v1|repository|" + resolved path)` (D1); different paths are different identities, never merged, no auto-rebind on move/copy (adoption is a future phase).
- Cross-run finding history in `.vulnora/history.json`: `first_seen` preserved, `last_seen` updated, absent findings marked `resolved` (never deleted) — fixes A3; lifecycle (`new`/`existing`/`resolved`/`reappeared`) separate from human disposition (project-level, survives rescans, scans never overwrite it).
- First-scan backfill from existing assessment JSONs (correction B): the 54 vulnerable-fixture findings appear as `existing`, not new.
- Content-hash changed-file detection (no mtime shortcut, Git optional, never authoritative); full-scan fallback on any uncertainty; scoped Semgrep only when the audited rule pack is unchanged (D6), never cached, never resolving outside the target set; Gitleaks/Trivy/OSV full-run-or-cache; checks always full.
- Strict safe resolution (§14e): only `ok` coverage resolves, per scanner in `sources`; failed/timeout/invalid/unavailable/not-applicable/omitted/out-of-scope findings never resolve (coverage_gap instead).
- Corrupt-history recovery (C2): corrupt file preserved as `history.json.corrupt.<timestamp>`, recoverable dispositions restored verbatim, unrecoverable marked `"unknown"` (never silently reset to `open`), PATCH on them returns 409, explicit `vulnora history acknowledge-recovery` is the only recovery path.
- Server mirror-on-import (D4): `history.json` authoritative, SQLite a projection; idempotent, out-of-order-safe imports; PATCH in the §7.3 order (403/409/503/200) with the stable lock; `history_checksum` crash detection + repair via the consistency endpoint.
- **§7.3 wording fix (Stage 0):** the audit said both "PATCH is the only writer of disposition / no new CLI status command" and defined `acknowledge-recovery`. Clarified (audit only, architecture unchanged): PATCH is the ordinary write path; `acknowledge-recovery` is a narrowly scoped exception exclusively for `unknown` dispositions.

**Depends on:** Phases 2–3. **Blocks:** Phases 5, 7 (risk engine
needs finding history).

## Phase 5 — Finding normalization / dedup (COMPLETE 2026-12-01)

**Status:** implemented, validated, and complete on branch `feature/finding-normalization` (not committed/pushed, no PR, main untouched). See the Status section at the top of this file for the actual test results, fixture results, and corrected baselines. The plan text below is preserved as written; the acceptance criteria are ticked against the measured results.

**Goal:** one underlying issue, one finding (grouped, not duplicated);
no information lost in a merge.

**Files:** `cli/vulnora_cli/normalize.py` (fingerprint, `dedupe`),
`scanners.py` (rule-id aliasing — replace the Trivy `jwt` hack),
`checks_nextjs_supabase.py` (check identity), new grouping model.

**Work:**
- Introduce a **canonical issue key** separate from the per-scanner
  fingerprint: e.g. service-role exposure keyed by (secret identity,
  exposure channel) so Gitleaks `jwt` + Semgrep service-role +
  Vulnora `VULNORA-NEXTJS-003` on the same key merge into one
  finding with per-source evidence. This resolves the 4× counting
  in the audit (§Normalization, item 1) without deleting evidence.
- Add **finding groups / related findings** for overlapping but
  distinct checks (RLS disabled vs `USING (true)` vs missing
  `WITH CHECK` on the same table) — group, don't merge (item 2).
- Merge rule: union *all* fields (CVSS from every source, fixed
  versions, remediations), not first-wins (A2/A5); record
  disagreements (e.g. severity differs by source) explicitly.
- Make the Trivy↔Gitleaks secret merge robust to line-number drift
  (match on file + rule + key name, not file:line alone) (item 4).
- Add regression tests asserting the vulnerable fixture's
  service-role findings collapse to the intended count and that the
  two `SUPABASE-003` findings stay distinct (item 3).

**Depends on:** Phases 1, 4 (needs stable finding identity).
**Blocks:** Phases 6–7 (remediation and risk need clean groups).

## Phase 6 — Remediation intelligence — COMPLETE 2026-12-01

**Goal:** findings come with verified, applicable fixes — never a
generic "upgrade and re-scan".

**Files:** new `cli/vulnora_cli/remediation.py` (engine), `normalize.py`
(`remediation_detail`, `remediation_state` fields), `history.py`
(state machine + overlay), `__main__.py` (engine wiring,
`history remediation-state` command), `privacy.py` (allowlisted
advisory-URL pass-through), `report.py` (structured remediation
block), `server/db.py` (migration step 10), `server/app.py` (PATCH
remediation-state), `web/src/api.ts` + `web/src/pages/FindingDetail.tsx`.

**What was built:**
- One structured `Remediation` per canonical finding, computed
  post-merge from the union of member evidence (never conflicting
  duplicates): dependency upgrades (exact package, ecosystem, lockfile-
  confirmed installed version, smallest appropriate safe upgrade
  among advisory fixed versions, declared-constraint compatibility)
  and rule-specific config/app guidance (distinct remediation per RLS
  finding; service-role gets rotation + server-side handling; auth
  findings get rule-specific guidance). Suggested patches only from
  canonical patterns or file content actually read at scan time,
  always labelled untested; never fabricated, never executed.
- Verification states `verified / partially_verified / unverified /
  no_known_fix / not_applicable` with provenance (source, advisory id,
  URL, timestamp, version info). `verified` needs an authoritative
  fix + cross-source agreement + lockfile-confirmed installed version
  + compatible upgrade; config findings cap at `partially_verified`.
  The npm registry check is best-effort only (3 s timeout, 4 workers,
  package+version only, shape-checked response, body never stored)
  and never changes the verification state. No fixed version is ever
  invented; no AI dependency was introduced.
- Remediation state (`not_started / in_progress / completed /
  dismissed / reopened`) lives per canonical finding in `history.json`
  (append-only event history) and the server `finding_history`
  projection (migration step 10); aliases resolve to the canonical
  record. State survives full + incremental rescans, is never
  overwritten by recommendation refreshes, and is distinct from
  finding resolution. The only scan-driven change is
  completed→reopened on reappearance under complete coverage (F-R2:
  a coverage gap blocks the reopen). CLI
  `vulnora history remediation-state` + PATCH
  `/api/assessments/{aid}/findings/{fid}/remediation-state`
  (same ordering as the status PATCH; 409 `invalid_remediation_transition`
  with the allowed list). The HTML report shows remediation,
  verification, versions, provenance, patch, limitations, and state;
  FindingDetail shows the same from the real API with a working
  state-update control. No auto-remediation and no code changes
  without explicit human approval (standing rule).

**Measured results (2026-12-01):** full suite **437 passed**
(330 Phase 0–5 + 107 new). Vulnerable fixture **51 (5/21/21/4)**,
clean **0**; warm == `--no-cache` finding IDs and remediation
content; 17 verified + 34 partially_verified remediations on the
vulnerable fixture (e.g. CVE-2025-29927 → next 14.2.25, verified;
CVE-2026-119348 → 15.5.29, partially_verified major-upgrade).
Dashboard builds. `git diff --check` clean.
**Independent review (Stage 11):** 3 HIGH defects found and fixed
with regression tests — F-R1 NEXTJS-002 explanation falsely claimed
a privileged service-role client (now gated on evidence); F-R2
completed→reopened fired under incomplete coverage (now gated on
per-member coverage); F-R3 PATCH with a DB-alias-only old id wrote
to the superseded member record (now passes the resolved
canonical id). Live server end-to-end verified (real scan → import →
GET remediation_detail → PATCH state → 409 on invalid transition).
Known limitations: history-consistency does not compare remediation
state field-by-field (flagged via checksum mismatch; acceptable);
no live E2E reopen test with a genuinely failing scanner; no
frontend test harness; non-npm ecosystems not implemented (explicit
limitation, downgraded verification); live `server/data/vulnora.db`
still at schema v8 (steps 9+10 apply on next server start).

**Depends on:** Phase 5. **Blocks:** Phase 7 (risk scoring uses
remediation availability as a factor).

## Phase 7 — Risk engine — COMPLETE 2026-12-01

**Goal:** separate severity, applicability, reachability, and
confidence as first-class data — stop relying on prose.

**Files:** new `cli/vulnora_cli/risk.py` (engine, `risk-model-v1`),
new `docs/RISK-MODEL.md`; `normalize.py` (Finding gains
`cvss_vector` / `cvss_version` / `cvss_by_authority` /
`cvss_disagreement` / `cvss_disagreement_amount` / `cve_aliases` /
`risk`); `scanners.py` (Trivy `_cvss` now preserves vectors and
versions; OSV `severity[]` array now read); `discovery.py`
(`has_pages_dir` / `pages_files` / `next_config_present` /
`app_router_only`, re-derived live); `history.py` (risk stored on
the record, carried back to resolved findings);
`__main__.py` (engine wired post-merge, pre-`apply_scan`);
`store.py` (`summary.by_risk_band`); `cache.py` (format 2 → 3);
`report.py` (Risk column + risk/CVSS blocks); `server/db.py`
(migration step 11: `findings.risk_score` / `risk_band`);
`web/src/api.ts` + `web/src/pages/FindingDetail.tsx` (structured
risk + CVSS provenance from real backend data).

**What was built:**
- Deterministic additive model, documented in `docs/RISK-MODEL.md`:
  score = severity base (critical 100 / high 75 / medium 50 / low 25
  / info 5) + applicability (applicable 0 / unknown −5 /
  not-applicable-in-config −40) + reachability (proven 0 / unproven
  −10 / unreachable −50) + confidence (verified 0 / corroborated 0 /
  single-source −5 / hypothesis −15) + exposure (high +10 / medium +5
  / low 0 / unknown 0), clamped 0–100; bands critical ≥75 / high ≥50
  / medium ≥25 / low ≥10 / minimal <10. Every contribution is stored
  on the assessment, so the score is reproducible by hand. No LLM,
  no AI-generated scores, no exploitation, no call-graph scanner.
- Applicability (`applicable / not_applicable_in_config / unknown`)
  with evidence; reachability (`proven / unproven / unreachable`)
  proven only by positive evidence — dependency reachability stays
  `unproven` (no call-graph exists) and `unreachable` is never
  assigned; confidence stays categorical with evidence (never a
  percentage, never overwriting `Finding.confidence`); exposure from
  evidence already available only (browser-exposed credential,
  unauthenticated endpoint, RLS disabled; RLS 002/003 are inert and
  not double-counted; unknown is unknown, never low).
- CVE-2026-75604 migrated from VALIDATION.md §2 into the structured
  model (VALIDATION.md §10.4): **decision — re-derive live.** The
  verdict is applied only when live discovery confirms no `pages/`
  directory; without discovery, or with a `pages/` dir, applicability
  stays `unknown` and the verdict is never applied from prose alone.
  Live result: applicability `not_applicable_in_config`, reachability
  `unproven`, risk **50.0 (high)**, severity kept **critical**.
  Sibling verdicts GHSA-2464/2xp9 were deliberately not migrated to
  `unreachable` (ad-hoc grep evidence is not proof).
- CVSS provenance preserved per authority (score, version parsed
  from the vector, vector string); OSV numeric score still never
  invented; structured `cvss_disagreement` (spread ≥ 1.0) — the
  fixture's 10 findings with |GHSA − NVD| ≥ 1.0 are visible as data.
  All CVE aliases kept (`cve_aliases`); all CWE ids kept (`cwes`).
- Coverage: a partial scan never resolves a finding or marks anything
  safe, and never changes severity, applicability, reachability or
  exposure; the one factor it can move is confidence (a finding that
  would have been corroborated by the failed scanner is scored
  single-source instead — a drop bounded to 5 points, always disclosed
  via `coverage_limited` + limitation + contributions; D6, decided
  2026-12-01, narrowing the earlier "never lowers risk" guarantee,
  which was false end-to-end: Trivy unavailable dropped CVE-2026-75604
  from 50.0 high to 45.0 medium); unknowns never make a finding
  artificially low-risk (a critical with every factor unknown still
  scores 80.0, critical). Risk is computed post-merge
  (one record per canonical finding; the merge resets member risk),
  never cached, stored on the history record, and never changes
  identity, lifecycle, disposition, remediation state, or aliases.
  Cache format 2 → 3 for the parse-time CVSS fields only (a stale v2
  entry cannot recompute a vector string); two existing pinned tests
  were updated to 3 with the reason recorded. Server step 11 adds
  queryable `risk_score`/`risk_band` columns; the full assessment
  flows through `data_json` in existing API responses. Older server
  tests asserting the migration list `[1..10]` were updated to
  `[1..11]` (the legitimate consequence of adding a step).

**Measured results (2026-12-01):** full suite **540 passed, 0
failed** (`pytest tests/ -q`, 437 pre-existing + 103 new: 80 in
`tests/test_risk.py`, 19 in `tests/test_risk_integration.py`, 4 in
`tests/test_server_phase7.py`). Vulnerable fixture **51 (5/21/21/4)**,
clean **0**; warm == `--no-cache` finding IDs, risk and remediation
content (timestamp-normalised); dashboard builds (`tsc -b && vite
build`, 39 modules). Live CVE-2026-75604 finding: severity critical,
risk 50.0 (high), applicability `not_applicable_in_config`,
reachability `unproven`, `cvss_vector` present, `cvss_version` 3.1.
Known limitations: no call-graph or runtime evidence (dependency
reachability always unproven); no deployment/hosting/network metadata
(dependency exposure always unknown); OSV fixed versions can still
arrive comma-joined in one list entry (pre-existing wart, unchanged);
the dashboard does not surface risk bands in list views (Phase 8);
live `server/data/vulnora.db` still at schema v8 (steps 9, 10 and 11
apply on next server start).

**Depends on:** Phases 4–6. **Blocks:** Phase 8 (dashboard
visualises risk, not raw severity).

## Phase 8 — Dashboard / reporting (incl. premium UI/UX transformation)

**Goal:** the dashboard becomes the primary way to understand risk;
reporting becomes shareable and honest. **The premium UI/UX
transformation lives here and in later milestones — it is NOT
started in Phase 0/1.**

**Files:** `web/src/pages/*`, `web/src/components/*` (incl. the
missing `FindingTable.tsx` from `PLAN.md`), `web/src/api.ts`,
`server/app.py` (progress/streaming endpoints), `cli/vulnora_cli/report.py`.

**Work (functional, first):**
- Scan progress: streaming/progress endpoint for a running scan
  (per-scanner state), replacing the opaque "Scanning…" button;
  per-scanner status surfaced (Phase 2).
- Finding list: pagination, severity/scanner/category filters,
  full-text search, stable sort; finding groups from Phase 5
  rendered as one row with expandable sources.
- Risk view: applicability/reachability/confidence columns from
  Phase 7; the severity-≠-exploitability explainer stays prominent.
- Reports: HTML/PDF/JSON export with the same honesty labelling;
  assessment history/diff view across runs (Phase 4).
- Reconcile the two stores (A4): one source of truth for
  assessments (CLI JSON vs server SQLite) before adding features
  on top of either.

**Milestone 1 — Assessment Store Reconciliation (done 2026-12-01,
backend only, no web/ changes):** the Phase 4 authoritative-store
decision is confirmed (`history.json` authoritative for disposition /
remediation state; assessment JSONs are the scan records; SQLite is a
projection) and recorded in `docs/STORE-RECONCILIATION.md`. Duplicate
imports are idempotent (one stored record, no disposition /
remediation / risk loss). Both interruption windows are detectable
and repairable: a crash between the `history.json` write and the
projection write (checksum mismatch), and a crash between the
assessment commit and the history merge (new `assessment_not_merged`
coverage check — previously invisible). Repair re-merges unmerged
stored assessments into `history.json` with the import-time merge,
then re-derives the projection from `history.json` (never the
reverse), and returns a `repair` report. Import/scan responses carry
a structured `projection_sync` status instead of silent success; a
NULL recorded checksum no longer flags a project stale. No new
migration (schema stays v11 — the existing checksum/alias columns
sufficed). Tests: `tests/test_store_reconciliation.py` (10 tests).

**Milestone 2 — Dashboard foundation (done 2026-12-01):** the
dashboard is now a real app shell over live backend data only.
Vitest 3.2.7 + Testing Library 16 + jest-dom 6 + jsdom (`npm run
test`, `vitest.config.ts`, `src/test/setup.ts`) is the frontend
harness for all later Phase 8 milestones. `web/src/api.ts` is the
single typed client: every endpoint used has a typed contract,
every fetch failure surfaces as an `ApiError` (status + the
server's own detail, `data` carrying the parsed error body), and
every page renders a loading / empty / error state instead of a
blank screen or a guessed number. Persistent navigation — Overview,
Findings, Assessments, Scans, Settings — with the old `/projects`
route redirecting to `/assessments`. Overview rebuilds
`Dashboard.tsx` from live data: latest assessment summary,
severity distribution, risk-band distribution (counted from each
finding's `risk.band`; pre-Phase-7 assessments say so honestly),
scanner coverage from `scanner_details`, recent assessments.
Findings is the cross-assessment list (severity + scanner filters).
Assessments is the history list grouped by project. Settings was
audited first: the only real server functionality is `GET
/api/health` plus assessment counts, so the page shows exactly
that, the stored-data counts, and the real CLI cache commands as
commands — no decorative controls, no fake buttons. Reports and the
history comparison/diff view are later milestones and are
deliberately NOT in the nav: a link to a page with no real function
behind it would be a placeholder.

**Milestone 3 — Scan progress & scanner status (done 2026-12-01):**
`POST /api/scans` is async now: it creates a scan job, starts the
scan in a background thread, and returns 202 with the job id
immediately; a second scan while one runs is 409
`scan_already_running` naming the running job (the single-scan
semaphore is preserved; only the status code changed, 429 → 409).
`GET /api/scan-jobs/{job_id}` (and the list `GET /api/scan-jobs`)
reports the job status (`queued` / `running` / `completed` /
`partial` / `failed`), an honest stage label (`queued` /
`starting` / `scanning` / `importing` / `done` / `failed` — no
percentage anywhere), and one entry per scanner. Per-scanner live
state is real, not inferred: `run_all_scanners` gained an optional
`progress_cb` (plan event naming exactly the tasks that will run,
then one event per scanner as its result lands), and the CLI prints
`VULNORA-PROGRESS <json>` lines (detail redacted, `flush=True`,
child run with `-u`) that the server parses from the subprocess
stdout as it streams. A scanner stays `pending` (planned, no result
yet) until the CLI reports it; a failed / unavailable / timed-out
scanner is shown as such, never as successful; exit 3 is `partial`
with `incomplete_scanners` named, in the job and on the Scans page
(`PARTIAL` banner) and the Overview. The job registry
(`server/scan_jobs.py`) is in-memory only, capped at 50 jobs: a
server restart loses every job record (GET is then 404) and orphans
the running CLI child, which may still write its assessment file —
but the dead server never imports it, so it only appears after an
explicit `POST /api/assessments/{aid}/import` or a re-scan; the
semaphore is in-memory too, so a restart can never wedge it. The
two Phase 4 tests that read the assessment out of the synchronous
scan response were updated to poll the job endpoint. Tests:
`tests/test_scan_jobs.py` (10 tests: lifecycle, live progress
mix, 409, partial labelling, failed/no-assessment, unknown/bad id,
plus real-CLI end-to-end on both fixtures) and 16 frontend tests
(Vitest + Testing Library: app shell/nav, Overview rendering with
mocked API, scan-progress running/partial/failed, 409, API error
states). Baselines unchanged: vulnerable 51 (5/21/21/4), clean 0,
risk bands 8/18/21/4.

**Milestones 4–5 — Findings management + risk experience (done
2026-12-01):** `GET /api/findings` gained a server-side query
(`server/db.py: query_findings`): every filter (severity, risk
band incl. `unassessed`, scanner, category, applicability,
reachability, remediation state, assessment), full-text search
(title / rule / asset / category / id / description, LIKE
wildcards escaped), stable sorting (severity, risk score, risk
band, title, created_at + canonical-id tiebreak) and pagination
(page 1-based, page_size 1–100) run in SQL — the browser only
ever receives one page. The response is a paged envelope
`{items, total, page, page_size, total_pages, by_severity,
by_risk_band}`; totals and facet counts are computed over the
same filtered, deduped set as the page. One row per canonical
finding per project (window-function grouping, latest
assessment's row wins, `assessments_seen` + `member_count`
attached; the representative row's `data_json` already carries
`merged_from` / `severities_by_source` / `risk`, so no member
evidence is lost). Assessment-scoped queries partition by
finding id instead, so one assessment's rows are shown exactly
as stored. The legacy plain-list shape is kept when only
`assessment_id` / `severity` (or neither) is passed; invalid
values are 400. Remediation state filters through a scalar
subquery on `finding_history` (canonical row first, member row
fallback — SQLite cannot correlate an ORDER BY inside a scalar
subquery, so the preference is a COALESCE of two subqueries).
The Findings page (`web/src/pages/Findings.tsx`) was rebuilt on
this endpoint: all eight filters + search + sort + pagination,
expandable contributing-scanner evidence (per-scanner severity
and rule, member ids, severity-by-source), severity + risk band
+ risk score columns, remediation-state indicator, and a risk
distribution rendered from the server's facet counts. Finding
detail (`FindingDetail.tsx`) now shows canonical id, member
ids, lifecycle/disposition, first/last seen, affected asset +
location, scanner provenance, CVSS per-authority, risk score +
band + applicability + reachability + confidence + exposure +
contributions + explanation + model version (all read off the
backend record — the frontend never recalculates risk),
remediation recommendation + verification + versions, the
remediation state + its append-only history (new overlay field
`remediation_state_history` from `finding_history`), and
limitations; missing fields read "not available", never an
invented value. Severity stays visibly distinct from risk on
both pages, with the severity-≠-exploitability explainer kept.
Tests: `tests/test_findings_query.py` (15 tests: pagination
totals/boundaries, stable sort, every filter, search, canonical
grouping, alias resolution, 400s, legacy-shape preservation)
and 9 new frontend tests (Findings table rendering/filtering/
pagination/expansion, FindingDetail sections/missing-fields/
risk display/remediation PATCH). Baselines unchanged:
vulnerable 51 (5/21/21/4), clean 0, risk bands 8/18/21/4; full
backend suite 577 passed, frontend 25 passed, dashboard builds
in ~1.6s. Deliberately NOT built: Reports/exports, history
comparison, premium UI redesign (later milestones).

**Milestones 6–7 — Reporting & exports + assessment history &
comparison (done 2026-12-01):** Reports arrives as a real page
(`web/src/pages/Reports.tsx`, nav item added — it was deliberately
omitted in Milestone 2 to avoid a placeholder link) listing every
stored assessment with HTML, JSON and Print / PDF exports. All three
come from the same stored assessment the dashboard shows: the HTML
export is the existing CLI report renderer (`render_html`) run
server-side (`GET /api/assessments/{aid}/export/html`), the JSON
export is the assessment JSON itself (`GET /api/assessments/{aid}/export/json`,
identical to `GET /api/assessments/{aid}`), so export and dashboard
agree on counts, risk bands and scanner coverage by construction —
tested explicitly. `render_html` gained, additively, an explicit
PARTIAL banner naming failed scanners and a lifecycle section
(counts + the scan's resolved findings). PDF is print-to-PDF,
honestly: the HTML report carries a `@media print` stylesheet and
the page and the report state the route (browser Print → Save as
PDF); there is no separate PDF file and none is faked — a second
PDF renderer would drift from the HTML report. `GET /api/assessments`
now also returns `project_id`, `by_risk_band`, `lifecycle_summary`,
`incomplete_scanners`, `scan_mode`, `previous_assessment_id` and
`remediation_changes` (events carrying that assessment's id in the
projection's append-only histories); the Assessments page shows
status (completed/PARTIAL), scanner coverage, risk distribution,
lifecycle counts and remediation changes per row, plus a comparison
picker for projects with 2+ scans, and the assessment detail page
shows the lifecycle summary, that assessment's remediation-state
changes, and the three export links. Comparison is
`GET /api/assessments/compare?a=…&b=…` (`server/db.py:
compare_assessments`) + `/compare`: same-project only (400
otherwise), earlier scan is the baseline (reversed requests are
swapped, `swapped: true`), keyed by canonical id, reporting
introduced / resolved / not-observed / severity-changed /
risk-changed / applicability- / reachability-changed / remediation
changes (event histories in the window between the two scans) /
scanner-coverage differences. Two honesty rules are enforced in the
endpoint: a finding absent from the later scan is "resolved" only
under full coverage of its sources (every contributing scanner ok
**and** later scan full — or the later assessment's own `resolved`
array names it), otherwise "not_observed" with the reason named; and risk scores
are compared only when both assessments share one risk-model
version set, otherwise `risk_scores_comparable: false` with both
versions named in `risk_model_warning` and no score comparison.
Tests: `tests/test_reporting.py` (16 tests: export content +
dashboard consistency, PARTIAL labelling, history fields,
introduced/resolved/changed, incomplete-coverage non-resolution,
incremental non-resolution, resolved-array corroboration,
model-version mismatch + pre-risk-engine incomparability,
remediation window, reversed-order swap, bad pairs, plus 2 Phase 8
review tests: multi-scanner canonical resolution needs every
contributing scanner ok, and its all-ok positive control) and 8 new
frontend tests in `web/src/test/Reports.test.tsx` (Reports page +
export links + error/empty states, Assessments history columns +
compare picker, comparison rendering incl. model-version warning
and error state) plus the updated shell test (six nav items, Reports
page real). Full backend suite 597 passed (591 + 6 review fixes:
3 in `tests/test_findings_query.py`, 2 in `tests/test_reporting.py`,
1 in `tests/test_scan_jobs.py`), frontend 43 passed (40 + 3 review
tests in `web/src/test/Assessments.test.tsx`), dashboard builds in 1.58s. Full detail:
`docs/REPORTING.md`. Baselines unchanged: vulnerable 51 (5/21/21/4),
clean 0, risk bands 8/18/21/4. Deliberately NOT built: premium UI
redesign, final polish/accessibility pass (later milestones).

**Milestones 8–9 — Premium UI design system & final polish /
accessibility (done 2026-12-01, frontend only, no backend or API
changes):** `web/src/index.css` is now the design system: Tailwind
v4 `@theme` tokens (AMOLED black `#04050a` page, deep navy surfaces
`#0b1220` / `#101a2e` / `#16223a`, electric-blue primary `#38bdf8`,
violet secondary `#a78bfa`, severity colours critical `#f87171` /
high `#fb923c` / medium `#fde047` / low `#60a5fa` / info `#94a3b8`,
three AA-passing ink steps, system sans + monospace stacks, 12px
card / 8px control radii) plus component classes (`.vn-page`,
`.vn-card`, `.vn-card-inset`, `.vn-btn` / `.vn-btn-primary` /
`.vn-btn-ghost`, `.vn-field`, `.vn-link`, `.vn-code`,
`.vn-table` + `.vn-table-wrap`, `.vn-banner-warn` /
`.vn-banner-danger`, `.vn-panel-risk`, `.vn-bar-track` /
`.vn-bar-fill`, `.vn-skip-link`). The app shell (`App.tsx`) is a
sticky, subtly glassed nav (backdrop blur only) with a filled-pill
active item, a skip link to the `<main id="main-content">`
landmark, and responsive page padding (16px gutters at 360px,
24px tablet, 32px desktop). Every page uses the same cards,
buttons, fields, links, tables and banners; distribution bars
(Overview severity + risk, Findings risk) are coloured by the same
severity/band hues as their badges instead of one flat colour;
finding-detail definition lists stack to one column below 640px;
all 8 tables scroll horizontally inside `.vn-table-wrap` instead
of overflowing at narrow widths. Accessibility: a visible 2px
electric-blue `:focus-visible` ring on every focusable element;
`prefers-reduced-motion` restrains all animation/transition
durations; every text colour in the system meets WCAG AA (≥ 4.5:1)
on the dark surfaces — the old slate-500 (`#64748b`, 3.6:1–4.3:1)
is no longer used for text anywhere, and severity badge colours
were already passing (6.3:1–14.2:1) and are unchanged. New
`web/src/test/Accessibility.test.tsx` (6 tests: skip link +
landmark, no `aria-hidden` on interactive elements, focus rule
present, reduced-motion rule present, computed contrast ratios for
every text colour on all three surfaces, token definitions).
Visual only by construction: no data, control, label or honesty
wording changed — PARTIAL banners, coverage warnings, the D6
limitation text and "not available" states keep their exact
wording; the only code change besides styling is the shared
loading pulse dot (decorative, `aria-hidden`). Tests: frontend 40
passed (34 existing, untouched, + 6 new), dashboard builds in
1.58s (JS 245.15 kB, CSS 23.33 kB); backend sanity run of the four
newest backend test files 49 passed. Baselines unchanged:
vulnerable 51 (5/21/21/4), clean 0, risk bands 8/18/21/4.
Deliberately NOT done: a live-browser responsive check — no
headless browser is installed on this machine and the Playwright
browser download required an interactive approval that timed out,
so narrow-width verification is static (all tables wrapped,
responsive classes, no fixed widths above 224px); a live check at
360px / 768px / desktop is still open for the coordinator.
Deliberately NOT changed: any backend Python code, any API
behaviour, fixtures, rules, or Phase 9 work.

**Work (premium UI/UX transformation, later milestone within/after
Phase 8 — not started now):**
- Visual direction per the standing product brief: AMOLED black +
  deep navy, electric-blue primary, violet secondary, restrained
  gradients, premium typography, minimal information-dense layouts,
  subtle glass effects.
- Every interface element must connect to real backend
  functionality: no fake charts, no hardcoded scan results, no
  non-functional buttons, no placeholder interactions.
- Milestones: (a) design tokens + layout shell; (b) findings
  experience (table → grouped risk view); (c) assessment history
  and trends; (d) polish/accessibility pass. Each milestone is
  demoed against real scan data before the next begins.

**Depends on:** Phases 2, 4, 5, 7. **Blocks:** Phase 10 (release).

## Phase 9 — Security hardening — IMPLEMENTATION COMPLETE 2026-12-01 (branch `feature/security-hardening`, base `2014b4d`, NOT committed/pushed, no PR, main untouched)

**Goal:** close the known gaps without breaking the local-first contract; never weaken a warning until the gap is actually closed. All five workstreams implemented, integrated, and verified on this VM; independent security review (§13) [status — see review subsection below].

**Files:** new `cli/vulnora_cli/sandbox.py` (Bubblewrap sandbox + probe), `cli/vulnora_cli/integrity.py` (binary checksums), `server/auth.py` (token auth + sessions + CSRF), `tools/checksums.json` (manifest), `requirements-semgrep.in` + `requirements-semgrep-hashed.txt` (hash-checked pip); changed `cli/vulnora_cli/scanners.py` (sandbox wiring, integrity gates, `resolve_tool` canonicalisation, stderr in failure details), `cli/vulnora_cli/__main__.py` (live sandbox status line, redacted status print), `cli/vulnora_cli/privacy.py` (structured redaction), `cli/vulnora_cli/report.py` / `history.py` / `cache.py` (per-key redaction call sites), `server/app.py` + `server/scan_jobs.py` (auth enforcement, scan roots, endpoint hardening, `GET /api/security-status`), `web/` (login flow, live security status, stale-warning replacement); new docs `docs/SCANNER-ISOLATION.md`, `docs/API-AUTHENTICATION.md`, `docs/SCAN-ROOTS.md`, `docs/THREAT-MODEL.md`, `docs/REDACTION.md`, `docs/DEPENDENCY-INTEGRITY.md`; new suites `tests/test_isolation.py`, `tests/test_auth.py`, `tests/test_scan_roots.py`, `tests/test_endpoint_hardening.py`, `tests/test_redaction.py`, `tests/test_redaction_adversarial.py`, `tests/test_integrity.py`, `tests/test_security_status.py`, `web/src/test/auth.test.tsx`, `web/src/test/security-status.test.tsx`.

**1. Scanner isolation (headline).** Backend: **Bubblewrap (bwrap 0.9.0)** — the only viable backend on this VM (Docker, Podman, firejail all absent; no container socket). Scanners run as `nobody` (uid/gid 65534) in fresh user/pid/ipc/uts/net/cgroup namespaces, `--cap-drop ALL`, `--die-with-parent --new-session`, a runtime-built seccomp denylist (mount, ptrace, bpf, io_uring, unshare/setns, keyctl, …), read-only binds for the project, `/usr /lib /lib64 /bin`, `tools/`, `.venv/`, `rules/`, and the Trivy/OSV caches (when present); `/etc` is a tmpfs with only whitelisted non-secret files (binding all of `/etc` would have exposed `/etc/shadow` via the uid mapping); writable: only the per-scanner report dir + a 512 MB scratch tmpfs + capped `/dev/shm`. No network (`--unshare-net`) for all scanners; Trivy runs cached-DB only; OSV runs offline-DB only. Resource limits via `prlimit` inside the sandbox (CPU 600:660, fsize 100 MB, nofile 256, AS 8 GiB, nproc 128). Fail-closed: a missing/unhealthy backend or a failed probe makes every scanner `unavailable` with the reason — coverage preserved, never a clean assessment. Dev-only unsafe mode is env-gated only (`VULNORA_UNSAFE_NO_SANDBOX=1`, never default, no CLI flag) and prints a loud warning. The CLI prints the live probe result (`sandbox_summary()`) instead of the old unconditional warning; the dashboard shows the live status from `GET /api/security-status`. Adversarial tests (`tests/test_isolation.py`, 26 tests): host sentinel/SSH keys/env credentials unreadable, no write into the repo, symlink escape blocked, container socket invisible, seccomp denies `ptrace`, loopback + cloud-metadata unreachable, memory/CPU/fsize/nproc limits enforced, no orphaned processes, fail-closed on missing bwrap / failed probe, unsafe mode opt-in only.
**Limitation (this VM): the sandbox works as root only** (fails as unprivileged `nobody`, possibly a nested-userns artifact); the probe is the arbiter on any host. **OSV is unavailable on this VM**: no offline DBs are cached and the DB host returns 403 (verified twice — the DB host itself, not the egress proxy), so every cold scan is partial with OSV missing. The finding total is still 51 because Trivy corroborates the same CVEs, but cold scans lack OSV provenance and OSV-attributed remediation detail (warm scans keep the cached OSV results; `test_warm_eq_no_cache_remediation` now asserts cold == warm-minus-OSV-attribution exactly).

**2. Local API authentication.** Bearer token `vulnora_` + `secrets.token_urlsafe(32)` (256-bit); only the SHA-256 hash is stored (`server/data/auth.json`, 0600, dir 0700); plaintext shown once at first-run startup or once in the rotate response; never logged, never in URLs, never echoed in errors. `VULNORA_API_TOKEN` env override is authoritative. Long-lived token with **no expiry by default** (justified in `docs/API-AUTHENTICATION.md` — local single-user prototype; expiry supported via `expires_at` and tested). Dashboard: `POST /api/auth/login` → HttpOnly `SameSite=Lax` `Path=/api` session cookie (12 h) + CSRF token kept in memory only, sent as `X-Vulnora-CSRF`; CLI/API use `Authorization: Bearer`. Rotation kills the old token + all sessions immediately; revocation recovers via server restart or env token. Login rate-limited (10 failures/60 s → 429); bearer deliberately never locks out (a lockout would hand an attacker a DoS against the single user). `/docs`, `/redoc`, `/openapi.json` disabled; `redirect_slashes=False`; Host validation; CORS explicit origins only. Route coverage: 22 routes audited — public only `GET /api/health` (liveness, no data), `GET /api/auth/status` (minimal boolean), `POST /api/auth/login` (rate-limited); everything else protected, enforced by static + dynamic enumeration tests (`tests/test_auth.py`, 26 tests).

**3. Default-deny scan roots.** `VULNORA_SCAN_ROOTS` unset → `$HOME` only (never "any path"); set → exactly those roots; empty/nonexistent/file entry → 500 fail-closed. Canonical validation (`Path.resolve()` — follows `..` and nested symlinks, never string-prefix): must exist, be a directory, pass the denied list (`/etc`, `/proc`, `/sys`, `/dev`, `/root`, `$HOME/.ssh`, `.gnupg`, `.aws`). Validated before the job is created AND re-validated in the worker before the CLI runs (TOCTOU); a symlink swap *during* the scan is not protected — the sandbox is the mitigation, documented. Same validator guards scans, imports, and both PATCH handlers. `tests/test_scan_roots.py`, 23 tests.

**4. Privacy / redaction.** Structured layer in `cli/vulnora_cli/privacy.py` (labelled-key stems with suffix allowlist, auth-header, credential-URL, known-format JWT/PEM/cloud-token, base64/URL-encoded/JSON-escaped detectors; identifier + path protection with grammar-validated pass-throughs for canonical keys, HMAC tokens, osv.dev URLs). Per-key `redact_finding_dict` for structured fields (Phases 5–8). Two regressions found by the pre-existing suite and fixed in owned files only (crafted URL protected as a path; remediation `<paste …>` placeholder corrupted). HMAC identity (`identity.py`) preserved exactly, no code change, no migration. Fixture audit (§7.5): `fixtures/vulnerable-nextjs-supabase/.env.local` is **placeholder/fake** (AWS example key, dummy JWTs, 7-char Supabase ref) — no rotation needed, fixture unmodified, never in Git history; clean fixture has no `.env.local`. Adversarial tests: 54 new redaction tests (`tests/test_redaction.py` 34 + `tests/test_redaction_adversarial.py` 17 + `tests/test_privacy.py` 3), all asserting on output. Honest limits in `docs/REDACTION.md` §8 (bare ≥32-hex redacted by design; `\uXXXX`-escaped secrets not decoded; pre-existing stored data not retroactively scrubbed; `history.json.corrupt.*` preserved byte-for-byte).

**5. Dependency / binary integrity.** All four scanners **VERIFIED** against authoritative vendor checksum files (no invented values): gitleaks 8.30.1, trivy 0.76.2, osv-scanner 2.7.1, semgrep 1.79.0. `tools/checksums.json` (format v1) pins archive + extracted-binary SHA-256 per scanner; verification unit is the extracted binary (what executes); hash-first, version-second — the binary is never executed before its hash matches. Fail-closed: mismatch/missing/unverified/wrong-version → `unavailable` with "integrity check failed", no fallback to another binary or PATH. Hash-checked pip: `requirements-semgrep-hashed.txt` (31 packages, all pinned + hashed, pip-tools generated); fresh-venv install with `--require-hashes` verified; default `pip install -r requirements.txt` untouched. `.gitignore` now excepts `tools/checksums.json` (binaries/archives stay ignored) so the manifest is committable. `tests/test_integrity.py`, 18 tests (+1 integration regression, see below). Follow-up, not a blocker: Semgrep's PATH fallback is version-checked, not file-checked.

**6. Server scan endpoint threat model.** Re-threat-modelled after isolation + roots (`docs/THREAT-MODEL.md`, T1–T15): per-scan `prlimit` on the CLI wrapper, stdout cap 1M / stderr 200k chars, assessment import cap 50 MB / 100k findings, request body 1 MiB → 413, URL path 2048 → 414, target 4096 → 400, disk pre-flight 10 MB free → 507, one-scan-at-a-time (409), `DELETE /api/scan-jobs/{id}` cancellation with process-group SIGTERM + SIGKILL after 5 s and reaping (verified with a real child), temp cleanup on every outcome (user data never deleted), exit-code discipline preserved (exit 2/timeout/cancel/no-file → failed, never clean; exit 3 stays partial). Remaining risks: in-memory jobs lost on restart; server-crash orphan (both pre-existing); a symlink swap during a scan (sandbox mitigates). `tests/test_endpoint_hardening.py`, 19 tests.

**7. Dashboard / UX (§10).** Premium redesign preserved; changes only where hardening requires it. New `LoginPage` (first-run + session-expired, token never stored, generic errors, 429 state), `SecurityStatus` banner + full configuration view (auth, scan roots, sandbox probe, integrity manifest, OSV/Trivy DB state — all read from `GET /api/security-status`, never hardcoded), stale "isolation NOT implemented" warnings replaced in Dashboard/Scans/Settings with the live status, OSV-partial and integrity-failure states surfaced. New `tests/test_security_status.py` + `web/src/test/auth.test.tsx` + `web/src/test/security-status.test.tsx`. [Frontend counts + build — see verification below.]

**8. Integration fixes (coordinator, found by running the workstreams together).**
- **Cold-scan Semgrep failure — real product bug, fixed.** A cold CLI scan failed Semgrep with the misleading "no report produced" (50 findings, not 51). Root cause: `resolve_tool` returned the venv path verbatim from `sys.executable`; invoked as `../.venv/bin/python` from `cli/`, that path contains `..`, which the host kernel resolves but the sandbox cannot (only the real `.venv/` path is bound) — `prlimit: failed to execute …/cli/../.venv/bin/semgrep: No such file or directory`, rc 127. Fix: `resolve_tool` returns `c.resolve()` (and the `shutil.which` fallback in `run_semgrep` is resolved too). Regression test `test_resolve_tool_canonicalises_dotdot_paths`. After the fix the same cold scan gives Semgrep ok (2 findings), 51 (5/21/21/4), partial only for OSV.
- **Failure details hid the cause.** `_result_from_error` dropped the process stderr on validation errors. Fix: append a truncated (300-char) redacted stderr snippet when non-empty; empty stderr leaves the detail exactly as before (pinned by `test_no_report_retried`). Regression test `test_no_report_detail_carries_process_stderr`.
- **7 live-scan tests updated to the OSV-partial reality** (`test_normalization` t8/t9/t18/stage9, `test_identity` t35/t36, `test_remediation` warm-eq-no-cache): the `_scan` helpers now assert the exact contract — exit 0 iff complete, exit 3 iff `incomplete_scanners == ["osv-scanner"]` — and still assert the full 51-finding content (5/21/21/4, distinctness, redaction, canonical keys). No finding-content assertion was weakened. The remediation test additionally asserts cold == warm-minus-OSV-attribution exactly (41 of 51 findings differ only by OSV provenance/sources/limitations/applicability clause; recommended versions and verification states identical).
- **Auth fixtures for 8 pre-existing server test files** (fixed test token + `VULNORA_SCAN_ROOTS=/tmp` in the autouse DB fixture, `Authorization: Bearer` on every TestClient) — the server agent's breaking-by-design auth change. **5-tuple `_run_cli_streaming` fakes** in `tests/test_reliability.py` updated (the server agent changed the return to `(rc, stdout, stderr, timed_out, cancelled)`); OSV sleep-count test now counts only ≥1.0 s sleeps (integrity version-probe waits are sub-second). **`.gitignore`** now excepts `tools/checksums.json`. **`__main__.py`** status line wrapped in `redact_text` (closed the redaction agent's out-of-ownership item).
- **Preflight determinism (Stage 1):** the 5 environment-sensitive preflight tests were test design, not a product defect — verified: `choose_temp_dir` fails closed correctly at the 500 MB floor on both candidates. `tests/test_reliability.py` now fakes `shutil.disk_usage` for the fallback path too (shared helper) and adds `test_preflight_both_dirs_full_fails_closed` (faked full disk on both candidates → `(None, "no usable temporary directory")`). Floor untouched, no assertion weakened; preflight tests 9 passed.

**Verification (final tree, 2026-12-01):** backend full suite **812 passed, 0 failed** (590.43 s, exit 0, 1 pre-existing Starlette/`httpx` deprecation warning); frontend **68 passed (13 files)**; production build passed 1.88 s (JS 266.92 kB / 79.19 kB gzip, CSS 32.15 kB / 7.08 kB gzip); warm CLI vulnerable **51 (5/21/21/4), bands 8/18/21/4, exit 0**, assessment `dd32d03f676c`; cold CLI vulnerable **51 (5/21/21/4), bands 8/17/22/4** (CVE-2026-75604 45.0 medium by the D6 mechanism), **exit 3 OSV-only**, assessment `a6750765fd03`; warm CLI clean **0, exit 0**, assessment `b464175d44c9`; cold CLI clean **0, exit 3 OSV-only**, assessment `bc09a73d9805`; cache equivalence warm == `--no-cache` finding IDs (51); risk identical modulo the D6 confidence drop (41 findings −5 cold, disclosed); independent security review (§13): **0 Critical, 4 High (H1–H4) + 3 Medium + 5 Low, all fixed with regression tests** (46 new tests: 766 → 812), reproductions re-run by the coordinator; live auth smoke (loopback server, generated token, never printed): unauthenticated/wrong/query-token 401, login 200 + CSRF, `security-status` live (sandbox available, seccomp on, integrity all four verified, OSV DB absent, Trivy DB present), scan `/etc` 400 with CSRF / 403 without, scan `$HOME` 400, logout 200 then old cookie 401; Vite index 200; `git diff --check` clean.

**Known limitations (Phase 9, all documented):** sandbox as root on this VM only; OSV unavailable on this VM (cold scans partial, remediation lacks OSV attribution); sandbox probe is the arbiter per host; `server/db.py` `finding_groups`/`discovery`/`summary`/`change_summary` not redacted (safe by construction today, no read-time re-redaction); `history.json.corrupt.*` preserved byte-for-byte; Inter font file present locally, absent from GitHub main (dashboard falls back to system fonts on a fresh checkout — never substitute a fake); in-memory scan jobs lost on restart; PDF print-only. **Independent security review (§13, 2026-12-01):** 0 Critical; 4 High (H1 binary executed before integrity check via cache version query, H2 ancestor scan defeated denied dirs, H3 symlinked `.vulnora` redirected scan outputs, H4 quoted short secrets leaked through redaction), 3 Medium (M1 global rate limiters locked out the user, M2 output cap checked after buffering, M3 Semgrep PATH fallback), 5 Low (L1 cancelled reported as failed, L2 OSV gate ordering, L3 proxy passwords in unsandboxed mode, L4 crafted import → 500, L5 `verify_binary` ok=True for missing path) — **all fixed with regression tests**; H2 reconciled at integration to the unconditional path rule (server and sandbox now agree; a home with no `.ssh` yet is still refused). Residuals the review could not verify: CPU limit to the limit (mechanism verified with a shortened limit only), a live timed symlink-swap race during a scan (deterministic manifestations H2/H3 proven instead), kernel/bwrap escape (out of scope), two-server concurrent scanning (in-process lock only), Trivy DB-update retry path (sandboxed runs always skip DB update).

**Depends on:** Phases 1–2 (process management), Phase 8 (dashboard). **Blocks:** Phase 10 (no release without it). **Do not begin Phase 10.**


## Phase 10 — Testing / benchmarking / release — IN PROGRESS (started 2026-12-02; not complete)

**Goal:** the baselines in §0 are enforced by tests, not by memory;
a release checklist exists and is followed.

**Files:** `tests/*` (new: end-to-end scanner tests, fixture-count
tests, benchmark harness), `README.md` / `VALIDATION.md` (updated
baselines), new `BENCHMARKS.md` (workstream 4 — pending at time of
writing), new `docs/RELEASE-CHECKLIST.md` (workstream 6, this phase),
CI config (workstream 5 — pending at time of writing; referenced as
`docs/CI.md` if created).

**Work:**
- **End-to-end tests that run the real scanners** against both
  fixtures and assert the **layered** counts for the vulnerable
  fixture — raw 97 (OSV present) / 56 (OSV unavailable) →
  post-per-scanner-dedup 54 (8/21/21/4, the §0.1 count) →
  canonical **51** (5/21/21/4) — and 0 for the clean fixture, plus
  the per-scanner breakdowns. This corrects the earlier wording
  here, which said to "assert the §0.1 counts (54 / 0)": §0.1's 54
  is the post-per-scanner-dedup layer, not the raw layer (raw is 97
  = 2 gitleaks + 2 semgrep + 43 trivy + 41 osv + 9 vulnora-check;
  OSV's 41 rule_ids are all Trivy duplicates and Trivy's 2 secrets
  duplicate Gitleaks, hence 54; the 54 → 51 step is the Phase 5
  canonical merge, dominated by the service-role canonical absorbing
  4 counted members into 1). Risk bands are environment-aware:
  8/18/21/4 with a valid OSV cache, 8/17/22/4 without (CVE-2026-75604
  50.0 high → 45.0 medium via the documented D6 confidence
  mechanism). Enforced by `tests/test_e2e_real_scanners.py` (real
  cold scans, no mocks). Tests must fail if a scanner upgrade
  changes counts, so the change is reviewed deliberately, not
  absorbed silently. — closes the Phase 0 debt item 1.
- Determinism tests for parallel scans (Phase 1 criterion).
- Benchmark harness: per-scanner and full-scan timings on fixtures
  plus a larger real-world repo; record Trivy DB warm/cold
  separately; publish results in `BENCHMARKS.md` per release.
- Update `README.md` "Verified results" and `PLAN.md` counts to the
  corrected baselines — **layered: raw 97/56, post-dedup 54,
  canonical 51, clean 0** — and record the `bc7b244` explanation
  (done for README/VALIDATION in the docs workstream; see
  `VALIDATION.md` §11).
- Release checklist: tests green, fixtures at expected counts,
  docs current, no secrets in repo or reports, isolation warning
  state matches reality, `npm run build` passes — now
  `docs/RELEASE-CHECKLIST.md` (§11).

**True baseline (assistant-verified on the merged tree, 2026-12-02):**
backend **806 passed, 6 failed** (OSV-cache-expiry class — see the
Status entry above); frontend **68 passed (13 files)**; production
build clean (JS 266.92 kB / 79.19 kB gzip). **Phase 10 final
verification (coordinator run on the finished branch tree,
2026-12-02): backend 855 passed, 0 failed, 1 warning in 941.52 s;
frontend 68 passed (13 files); production build clean (JS 265.64 kB /
78.82 kB gzip, 1.93 s).** Benchmark medians (workstream 4, cold):
vulnerable 15.9 s, clean 8.4 s, shadcn-ui/taxonomy 67.7 s; see
`BENCHMARKS.md`. CI workflows exist (`.github/workflows/`) with no
green run recorded yet — a real GitHub run is required to verify
them.

**Depends on:** all prior phases. **Blocks:** any release claim.

---

## Dependency summary

```
Phase 0 (audit, this file) ──► Phase 1 (parallel scanners)
  ──► Phase 2 (reliability) ──► Phase 3 (caching) ──► Phase 4 (incremental)
  ──► Phase 5 (normalization/dedup) ──► Phase 6 (remediation)
  ──► Phase 7 (risk engine) ──► Phase 8 (dashboard + premium UI/UX)
  ──► Phase 9 (hardening) ──► Phase 10 (testing/benchmarking/release)
```

Phases 3–4 can be sketched in parallel with Phase 5 design, but
neither should be implemented before Phase 2 lands (caching a failed
scan as "clean" is the failure mode to avoid). The premium UI/UX
transformation is scoped to Phase 8 and later milestones only.

## Standing rules (apply to every phase)

- Privacy-first: local scanning by default; no source uploads; no
  silent cloud AI; findings-only sync.
- Never repair/upgrade fixture vulnerabilities; clean fixture stays
  clean; never silently suppress findings or change severity.
- Never expose secrets; redaction is re-verified per phase.
- No auto-remediation or code changes without explicit human
  approval, bound to the exact patch and project state.
- No implementation without user approval per phase; a freeze
  means only what was specified.
- Scanner isolation is implemented (Phase 9, Bubblewrap sandbox where
  the probe passes, fail-closed otherwise) and the API is
  token-authenticated on loopback-only binding — the freeze-era
  statements "isolation NOT implemented" and "loopback-only is not
  authentication" are closed; preserve the Phase 9 guarantees
  (sandbox probe as arbiter, fail-closed scans, token auth, default-
  deny scan roots) and never weaken a warning until the gap it names
  is actually closed.


## Phase 11 — Authorized deployed-page verification

Requested on 2026-12-26. Extend Vulnora without changing the local scanner model.
Implement a separate website mode restricted to a single ordinary GET against the
exact explicitly authorized public HTTP(S) URL. The transport must reject private
destinations, pin DNS results, verify HTTPS, enforce resource limits and avoid
redirect following or additional requests. Evaluate observable connection/header,
cookie and static HTML settings with safe evidence and remediation suggestions;
show complete/partial/failed coverage and never claim all vulnerabilities were found.
Provide CLI JSON/text reports and an authenticated dashboard view, with synthetic
tests for both handling and trust boundaries. No active DAST, crawling, attack payloads,
authenticated probing, secret extraction, or integration with repository risk/history.
See [Website audit](docs/WEBSITE-AUDIT.md).

## Phase 12 — Web application testing and confidence

Requested on 2026-12-26. Build on merged Phase 11 without increasing network
scope. Improve observations and evidence quality for the one authorized public
response: header/cookie/TLS handling, static markup, and conservative coverage.
Harden the transport against malformed or incomplete responses. Verify the actual
CLI and authenticated API through controlled synthetic local HTTP(S) fixtures;
verify the dashboard with local fixtures and existing regression suites. Provide
usable redacted report export/filtering and a CLI severity gate that distinguishes
findings from incomplete coverage. Document exact results and limitations.

Acceptance:
- Existing Phase 11 authorization, public-address validation, DNS pinning, TLS
  validation, resource limits, single-request policy and local-repository security
  boundaries still hold. No new routes, active probes, credentials, crawling, or
  redirects to remote targets.
- Tested findings describe visible evidence, not exploitability or a site-wide
  security certification. Complete, partial and failed outcomes remain distinct.
- Fixtures and CI cover real protocol handling, application/API flows and privacy
  without contacting outside websites.
- A separate reviewed feature branch contains only Phase 12 changes; main remains
  unchanged until the owner chooses to merge.


## Phase 13 — Passive audit hardening and report trust

Requested on 2026-12-28. Build on merged Phase 12 and maintain the same
website-audit network and authorization boundary. Improve handling of
malformed HTTP metadata, precision of declarative cookie and static HTML
observations, report validation and dashboard presentation. Verify the actual
CLI and authenticated dashboard API against controlled local fixtures.

Acceptance:
- Preserve exactly one authorized, pinned public HTTP(S) GET at most; no
  redirects, retries, crawling, login, resource loads or active probes.
- Bound all observed HTTP metadata and static markup; malformed or incomplete
  samples must not be claimed as complete.
- Evidence is fixed/redacted, findings are passive observations, and report
  statuses and coverage cannot contradict each other.
- Require consent for every dashboard submission, protect report exports,
  and keep partial and failed outcomes distinct from a complete audit.
- Keep local repository scanning unchanged and test the integrated changes,
  including the existing security and local audit boundaries. Submit a separate
  feature branch for review; no direct changes to main.

## Phase 14 — Interface and experience

Requested on 2026-12-28. Redesign the dashboard around a restrained dark
workspace, comfortable typography, clear navigation and an evidence-first
layout. Apply the same visual language to local assessments, the passive
website audit, findings, comparison, reports, settings and sign-in. Use
system fonts and local styles rather than third-party design assets.

Acceptance:
- Every reachable dashboard route remains functional on desktop and mobile;
  navigation, forms, results, loading, empty and error states remain legible
  and keyboard-accessible. Preserve clear labels for security status,
  severity, risk, coverage and confidence; color is not the only signal.
- Respect reduced motion; maintain readable foreground/control contrast.
  Test narrow viewports including long evidence strings and table widths.
- Preserve every existing API, authentication, scan scope, consent and
  redaction guarantee. This is a frontend-only phase; neither scanners nor
  website-audit network behavior are extended.
- Build and test the integrated UI from the merged Phase 13 base. Record
  browser verification and any untested conditions; use controlled fixtures,
  not public targets. Submit changes for review on a separate feature branch.
