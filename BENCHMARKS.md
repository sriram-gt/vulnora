# Vulnora Benchmarks

Baseline performance measurements for the Vulnora CLI, established in
Phase 10 (§7–§8). **Every number below was measured, not estimated.**
Methodology, environment, repetitions, and failures are recorded
alongside the numbers; where a measurement is noisy or contaminated,
that is stated rather than smoothed over.

- Harness: [`scripts/benchmark.py`](scripts/benchmark.py)
- Raw results (JSON): [`scripts/benchmark-results/benchmark-20261202T180056Z.json`](scripts/benchmark-results/benchmark-20261202T180056Z.json)
- Baseline commit: `754f45d` (GitHub main after PR #9 merged), branch
  `feature/testing-benchmarking-release`
- Measured: 2026-12-02

## How to reproduce

```bash
# Full baseline: 3 cold + 2 warm full scans per fixture,
# 2 isolated runs per scanner per fixture, 2 cold full scans
# of the large repo + 1 isolated Trivy/Semgrep run each,
# plus the Trivy cold-DB (fail-closed) measurement.
python3 scripts/benchmark.py

# Subsets / options:
python3 scripts/benchmark.py --targets fixtures --runs 3 --warm-runs 2
python3 scripts/benchmark.py --targets large --large-runs 2 --no-singles
python3 scripts/benchmark.py --include-db-download   # + fresh Trivy DB download (network, ~30 s)
python3 scripts/benchmark.py --keep-workdir          # keep scratch copies under /tmp/vulnora-bench
```

The harness drives the **real CLI** (`python -m vulnora_cli scan`) as a
subprocess, with the hardened configuration intact: the bubblewrap
sandbox stays on, scan-root/auth rules stay as configured, and no
security restriction is relaxed for speed. Fixture copies are made
into a private scratch dir (`/tmp/vulnora-bench`, deleted afterwards
unless `--keep-workdir`); the fixtures themselves are only ever read,
and generated `.vulnora` state is stripped from each copy so every
cold run starts from a fresh project identity. `VULNORA_MIN_TMP_MB=10`
is set for the CLI subprocesses because `/tmp` on this VM is a 512 MB
tmpfs (see Environment).

Per-scanner wall time, status, finding count, and cache state are
parsed from the CLI's machine-readable `VULNORA-PROGRESS` lines.
Wall time is measured from outside the CLI process. CPU seconds and
peak tree RSS are sampled from `/proc` every 0.25 s over the CLI
process tree (CLI + all scanner subprocesses); CPU is therefore a
sampled estimate and peak RSS is the highest sampled tree total, not
an exact maximum. Exit codes are the CLI's own (0 = all scanners ok,
3 = partial — here always OSV, see below).

## Definitions

- **Cold (Vulnora cache):** `--no-cache` — scanners always run, cache
  is neither read nor written. This is the "first scan" cost.
- **Warm (Vulnora cache):** cache enabled, after one warm-up scan on
  the same copy. Scanners return cache hits in ~0 s; the wall time is
  then dominated by the post-scan pipeline (dedupe, canonical merge,
  risk, history, remediation, assessment save).
- **Cold Trivy DB vs warm Trivy DB:** the Vulnora cache state and the
  Trivy vulnerability-DB state are different things. *Warm DB* means
  `~/.cache/trivy/db/trivy.db` is present (the normal case below).
  *Cold DB* means the DB is absent: in the hardened configuration a
  sandboxed Trivy with no cached DB **fails closed to `unavailable`**
  — it never downloads a DB from inside the sandbox. The host-side
  provisioning cost (`trivy fs --download-db-only`) is measured
  separately and is the true cold-DB cost. A warm-DB run must never be
  reported as a cold benchmark.
- **Isolated scanner run:** `--scanners <name>` with `--no-cache`,
  one scanner at a time, so its wall time is visible without parallel
  contention. (`vulnora-check` still runs as an extra task on
  Next.js/Supabase projects; its time is reported separately and is
  ~0 s everywhere.)
- **Partial:** every scan in this baseline is partial, exit code 3,
  because OSV-Scanner is `unavailable` (see OSV below). Finding
  totals are unaffected for the fixtures (Trivy still surfaces the
  same dependency findings): vulnerable = 51, clean = 0.

## Environment

| Item | Value |
|---|---|
| Host | Linux 7.0.0-44-generic x86_64, AMD EPYC 9D25 |
| CPUs | 4 logical (`os.cpu_count()`); provisioned budget **1.5 shared CPUs** (no cgroup `cpu.max` is exposed in this container to confirm it at runtime) |
| Memory | 7,934 MB total |
| /tmp | 512 MB tmpfs (441–466 MB free during runs) |
| Python | 3.12.3 (repo `.venv`) |
| Sandbox | bubblewrap 0.9.0, active (uid 65534, no network, read-only project, seccomp on) — every run |
| Gitleaks | 8.30.1 |
| Semgrep | 1.79.0 (repo `.venv`; verified with `.venv/bin/semgrep --version`. The raw JSON records the `python -m semgrep` deprecation warning instead of the version because the harness invoked it that way; fixed in the harness afterwards.) |
| Trivy | 0.76.2 |
| OSV-Scanner | 2.7.1 (osv-scalibr 0.5.3) |
| Trivy DB | present, 1,853,833,216 bytes; downloaded 2026-12-01T06:39:10Z, UpdatedAt 2026-12-01T01:08:25Z, NextUpdate 2026-12-02T01:08:25Z (i.e. past due at measurement time — sandboxed runs use `--skip-db-update`, so the stale DB is still used; see Bottlenecks) |
| OSV offline DBs | **absent** — no `all.zip` under `~/.cache/osv-scalibr/` or `~/.cache/osv-scanner/`; the OSV DB host returns 403 from this VM and the DBs cannot be provisioned here |
| Repo | branch `feature/testing-benchmarking-release`, head `754f45d` (working tree dirty with other Phase 10 workstreams' uncommitted files at measurement time; the CLI code measured is the committed tree) |

**Contamination note (read before comparing clean vs vulnerable).**
The main run's clean-fixture block ran while another Phase 10
workstream was scanning fixtures concurrently in `/tmp` on the same
1.5 shared CPUs. Its absolute times are inflated ~2–3x. The clean
fixture was therefore re-measured with no concurrent load
(`clean_*_recheck` sections in the JSON; 2 cold full runs, 1 isolated
run per scanner). A spot recheck with nothing else running gave
clean Semgrep 3.6 s and Gitleaks 1.8 s, vs 12.3 s / 7.5 s in the
contended block. **Quote the recheck numbers for the clean fixture,
not the contended block.** The vulnerable block, the warm runs, and
the large-repo runs were not re-run; their min–max spreads already
show the same contention noise (±30%), and the recheck confirms the
direction of the bias (contended runs read slow, never fast).

## Targets

| Target | Source (stripped of `.vulnora`) | Notes |
|---|---|---|
| `vulnerable` | `fixtures/vulnerable-nextjs-supabase` — 12 files, 4,287 bytes | The fixture is 34 MB on disk, but ~all of it is stored `.vulnora` history; the scanned tree is 4 KB. `package-lock.json` is 401 bytes (near-empty). |
| `clean` | `fixtures/clean-nextjs-supabase` — 11 files, 40,636 bytes | `package-lock.json` is 37,389 bytes (real pinned deps), vs 401 bytes for vulnerable — the one material difference between the fixtures. Same source files otherwise. |
| `large` | [shadcn-ui/taxonomy](https://github.com/shadcn-ui/taxonomy.git), MIT license, commit `298a8857c7128a0d121e7f699dfd729f23b3966d`, branch `main`, cloned `--depth 1` | Real-world Next.js 13 app (App Router, Prisma, auth). Working tree 2,160,207 bytes, 188 files; `pnpm-lock.yaml` 300,691 bytes. No Supabase. |

## Results — full scans (all scanners in parallel)

Wall = whole CLI invocation. Per-scanner = `duration_s` from the
progress events (includes sandbox spawn + integrity hash-verify for
that scanner on cold runs). CPU = sampled scan-tree CPU seconds.
Peak RSS = highest sampled scan-tree RSS.

| Target / cache | Runs | Wall median (min–max) | CPU med. | Peak RSS med. | Exit | Findings |
|---|---|---|---|---|---|---|
| vulnerable, cold | 3 | **15.9 s** (12.9–20.7) | 6.2 s | 429 MB | 3 | 51 |
| vulnerable, warm | 2 | **5.2 s** (4.7–5.7) | 2.3 s | 56 MB | 3 | 51 |
| clean, cold (recheck) | 2 | **8.4 s** (8.2–8.6) | 4.1 s | 377 MB | 3 | 0 |
| clean, cold (contended block) | 3 | 22.8 s (18.8–23.0) | 5.4 s | 475 MB | 3 | 0 |
| clean, warm | 2 | **1.9 s** (1.7–2.2) | 0.4 s | 78 MB | 3 | 0 |
| large (taxonomy), cold | 2 | **67.7 s** (51.7–83.7) | 13.2 s | 560 MB | 3 | 180 |

Per-scanner durations in the full scans (median, cold):

| Scanner | vulnerable cold (n=3) | clean cold, recheck (n=2) | large cold (n=2) |
|---|---|---|---|
| gitleaks | 2.96 s (2.29–3.63) | 3.29 s (3.22–3.37) | 5.71 s (5.33–6.10) |
| semgrep | 3.63 s (2.90–5.25) | 3.97 s (3.94–4.00) | 10.74 s (10.19–11.29) |
| trivy (warm DB) | 7.64 s (6.87–9.68) | 7.70 s (7.52–7.88) | 14.26 s (12.32–16.20) |
| osv-scanner | 0.96 s, `unavailable` | 1.08 s, `unavailable` | 1.45 s, `unavailable` |
| vulnora-check | 0.00 s | 0.00 s | 0.00 s |

Warm full scans: every scanner is a cache hit at ~0.00 s except
OSV-Scanner, which is never cached and fails closed in 0.24 s
(vulnerable) / 0.63 s (clean) per run. The warm wall time (5.2 s
vulnerable, 1.9 s clean) is therefore almost entirely the post-scan
pipeline — see Decomposition.

## Results — isolated scanner runs (one scanner, `--no-cache`)

Wall = whole CLI invocation for that single-scanner scan (includes
CLI startup, sandbox probe, cache-key computation, and the post-scan
pipeline for that scanner's findings). Scanner = that scanner's own
`duration_s`.

| Scanner | Target | Runs | Wall median | Scanner median (min–max) | Findings (scanner) | Status |
|---|---|---|---|---|---|---|
| gitleaks | vulnerable | 2 | 1.84 s | 1.14 s (1.12–1.16) | 2 | ok |
| gitleaks | clean (recheck) | 1 | 2.78 s | 2.03 s | 0 | ok |
| gitleaks | clean (contended) | 2 | 11.05 s | 7.50 s (7.00–8.00) | 0 | ok |
| semgrep | vulnerable | 2 | 2.64 s | 1.92 s (1.64–2.20) | 2 | ok |
| semgrep | clean (recheck) | 1 | 6.58 s | 4.58 s | 0 | ok |
| semgrep | clean (contended) | 2 | 16.85 s | 12.27 s (9.10–15.43) | 0 | ok |
| semgrep | large | 1 | 19.70 s | 16.32 s | 0 | ok |
| trivy (warm DB) | vulnerable | 2 | 16.77 s | 9.12 s (6.12–12.12) | 43 | ok |
| trivy (warm DB) | clean (recheck) | 1 | 9.70 s | 8.12 s | 0 | ok |
| trivy (warm DB) | clean (contended) | 2 | 18.23 s | 14.00 s (12.10–15.91) | 0 | ok |
| trivy (warm DB) | large | 1 | 61.29 s | 18.80 s | 205 | ok |
| osv-scanner | vulnerable | 2 | 4.05 s | 0.79 s (0.79–0.79) | 0 | `unavailable` |
| osv-scanner | clean (recheck) | 1 | 0.99 s | 0.27 s | 0 | `unavailable` |
| osv-scanner | clean (contended) | 2 | 5.88 s | 1.48 s (1.46–1.51) | 0 | `unavailable` |
| osv-scanner | large | — | — | 1.45 s (in full scan) | 0 | `unavailable` |

Two things stand out:

1. **Wall ≫ scanner time for Trivy.** The isolated Trivy wall on
   the large repo is 61.3 s while Trivy itself takes 18.8 s; on the
   vulnerable fixture it is 16.8 s vs 9.1 s. The gap is the post-scan
   pipeline (remediation registry checks, assessment save, history),
   which scales with finding count — see Decomposition.
2. **The clean/vulnerable inversion is contention, not fixtures.**
   In the contended block the clean fixture looks 2–3x slower than
   vulnerable on Gitleaks/Semgrep, although the trees are the same
   size and share the same source files. The unloaded recheck closes
   the gap (Gitleaks 2.0 s vs 1.1 s, Semgrep 4.6 s vs 1.9 s). Do not
   quote the contended clean numbers as fixture properties.

## Results — Trivy database: cold vs warm

| Case | Runs | Wall | Scanner | Outcome |
|---|---|---|---|---|
| Warm DB (normal scan, DB present) | see isolated Trivy above | — | 8–19 s by target | `ok`, findings as usual |
| Cold DB (DB hidden, then restored) | 1, clean fixture, trivy-only | 2.61 s | 1.32 s | `unavailable` (fail closed), 0 findings, exit 3 |
| DB provisioning (`trivy fs --download-db-only` into a scratch cache) | 1 | **29.99 s** | — | exit 0; artifact 140.81 MiB downloaded from `mirror.gcr.io/aquasec/trivy-db:2`, 1,874,256,025 bytes on disk |

So the honest cold-DB story is: **30 s to provision the DB once,
then warm-DB scan costs; with no DB at all, Trivy costs 1.3 s and
produces nothing.** The 1.8 GB DB lives outside the repo
(`~/.cache/trivy`) and is shared across scans; it is not re-downloaded
per scan. The provisioned scratch DB was deleted after measurement;
the host's `~/.cache/trivy` DB was never touched.

## Results — OSV-Scanner (recorded failure, not omitted)

OSV-Scanner is `unavailable` in **every** run in this baseline:
0.27–1.62 s per scan to fail closed with "OSV offline vulnerability
DBs are not cached on this host". No `all.zip` exists under
`~/.cache/osv-scalibr/` or `~/.cache/osv-scanner/`, and the OSV DB
host returns 403 from this VM, so the offline DBs cannot be
provisioned here. Every scan is therefore partial (exit 3). The
fixture finding totals still match the established baselines
(vulnerable 51, clean 0) because Trivy surfaces the same dependency
findings OSV would corroborate; the missing piece is corroboration,
not detection — and the risk engine records the partial coverage
rather than silently lowering risk.

## Decomposition — where the wall time goes

Measured with a scratch profiler that replays `cmd_scan`'s phases
in-process (same functions, warm cache so scanners are hits). This
is a diagnostic, not a benchmark run; the numbers below are single
samples.

**Vulnerable fixture, warm (in-process total 4.71 s; CLI warm wall
median 5.21 s):**

| Phase | Time |
|---|---|
| discover / state snapshot / cache keys | 0.08 s |
| scanners (all cache hits; OSV 0.27 s unavailable) | 0.28 s |
| dedupe + canonical merge + risk | 0.01 s |
| `apply_scan` (history/lifecycle) | 0.58 s |
| remediation (`attach_all`, incl. registry checks) | 2.67 s |
| `save_assessment` | 1.17 s |
| build + save state | 0.01 s |

The ~0.5 s gap to the CLI wall is CLI startup (~0.5–0.7 s for the
Python import) plus the sandbox probe (~0.4–0.9 s in a fresh process).

**Taxonomy, warm (in-process total 21.93 s):**

| Phase | Time |
|---|---|
| discover / state snapshot | 0.10 s |
| cache keys | 0.87 s |
| scanners (all cache hits; OSV 0.44 s unavailable) | 1.35 s |
| dedupe + canonical merge + risk | 0.01 s |
| `apply_scan` (history/lifecycle) | 2.74 s |
| remediation (`attach_all`, incl. registry checks) | **13.21 s** |
| `save_assessment` (1.66 MB assessment JSON, 180 findings) | **4.60 s** |
| build + save state | 0.02 s |

On the large repo the scanners are 1.35 s of a 21.9 s warm pipeline.
Remediation is 13.2 s because it issues one npm-registry existence
check per distinct `(package, fixed_version)` pair — 134 unique pairs
on taxonomy, 4 workers in parallel, and `registry.npmjs.org` takes
~2.4 s for a single request from this VM (measured with curl; the
batch average is ~0.4 s per lookup once connections warm up).
`save_assessment` is 4.6 s for a 1.66 MB assessment file.

**Fixed per-scan overheads (measured separately, cold scans):**

| Overhead | Measured cost |
|---|---|
| CLI startup (Python import of the CLI package) | ~0.5–0.7 s |
| Sandbox probe (fresh process) | ~0.4–0.9 s |
| Integrity hash-verify, per cold scan (re-hashed every scan, no memoization): Gitleaks / Trivy / OSV-Scanner | ~1.7–2.1 s / ~1.1 s / ~0.5–0.6 s CPU (parallel across scanners; inside each scanner's `duration_s`) |
| Version-cache miss (first scan of a project): `build_cache_keys` incl. binary hashing + version probes | ~5.6 s (vulnerable) / ~2.4 s (taxonomy); ~0.01–0.9 s on hit |
| Gitleaks `--version` probe (cold page cache) | 3.11 s first run, then 0.9–1.3 s |

## Bottlenecks (ranked, from the measured data)

1. **Trivy dominates cold scans.** Slowest scanner on every target
   (7.6–7.7 s on the fixtures, 14.3 s on taxonomy with a warm DB),
   plus a 1.85 GB local DB that costs 30 s to provision and whose
   metadata was already past its `NextUpdate` at measurement time.
   Trivy is also the only scanner whose output scales strongly with
   the lockfile (37 KB clean lockfile vs 0.4 KB vulnerable).
2. **The post-scan pipeline dominates large-repo scans, not the
   scanners.** Isolated Trivy on taxonomy: 61.3 s wall vs 18.8 s of
   Trivy. Warm pipeline on taxonomy: 21.9 s, of which remediation is
   13.2 s and assessment save 4.6 s. Any optimisation that only
   speeds up scanners misses most of a large-repo scan.
3. **Remediation registry checks are the largest single pipeline
   cost and scale with distinct vulnerable packages** (134 lookups on
   taxonomy). The check is best-effort and never changes the
   verification state, but it is on the critical path of every scan
   unless `VULNORA_REGISTRY_CHECK=0`.
4. **Integrity verification re-hashes the scanner binaries on every
   cold scan** (~3.3 s CPU total across the three binaries). It is
   inside the parallel scanner durations, so its wall impact is the
   slowest binary (~2 s, Gitleaks), not the sum — but it is paid on
   every `--no-cache` scan and on the first scan of every project
   (version-cache miss), where it combines with version probing to
   ~2.4–5.6 s of `build_cache_keys`.
5. **Parallel contention on 1.5 shared CPUs.** Full-scan scanner
   durations exceed isolated durations (e.g. clean Semgrep 17.0 s in
   parallel vs 12.3 s isolated in the contended block), and
   min–max spreads are ±30% (large-repo wall 51.7–83.7 s). The
   4-scanner parallel pool buys less than 4x on this VM; the
   bottleneck is CPU, not I/O.
6. **OSV is dead weight on this VM** — 0.3–1.6 s per scan to fail
   closed, plus every scan is partial (exit 3). This is an
   environment limitation, not a code bottleneck, but it is the
   largest single correctness gap in the baseline.
7. **`/tmp` pressure.** A large-repo scan transiently consumed ~200 MB
   of the 512 MB tmpfs (free space 336 → 138 MB in one run). The
   500 MB pre-flight floor is about *total* free space, not per-scan
   usage; a somewhat larger repo, or a concurrent scan, could exhaust
   `/tmp` mid-scan.

## Storage

| Item | Measured size |
|---|---|
| Trivy DB (`~/.cache/trivy/db/trivy.db`) | 1,853,833,216 bytes (provisioned 2026-12-01) |
| Freshly downloaded Trivy DB (scratch, deleted after) | 1,874,256,025 bytes |
| `.vulnora` after a vulnerable-fixture cold scan | ~634 KB (assessments + cache + history) |
| `.vulnora` after a taxonomy cold scan | ~2.3 MB (assessment JSON 1.66 MB, history 0.65 MB) |
| Scanner reports | transient temp files under `/tmp`, deleted after each scan; peak transient usage is the ~200 MB `/tmp` dip above, not a retained artifact |

## Performance changes

**None implemented.** No safe, clearly justified optimisation
presented itself, and the task's rule is to implement none rather
than invent one:

- *Memoising the integrity hash* would cut ~2 s of cold-scan wall,
  but the hash is the Phase 9 security gate (H1): any memoisation
  must be invalidated correctly on binary change, and getting that
  wrong would let a substituted binary run. That is a
  security-sensitive design change, not a benchmark follow-up.
- *Persisting registry existence results across scans* would cut
  most of the 13.2 s remediation cost on repeat scans, but the
  staleness and privacy semantics of a persisted registry cache need
  a design decision (the current check is deliberately in-memory
  only, never persisted beyond the provenance record).
- *Trimming `save_assessment`* (4.6 s on taxonomy) touches the
  redaction path; it needs profiling before anyone optimises a
  security-critical write.
- *Reducing Trivy scope, skipping the DB update check, or relaxing
  the sandbox* would change detection or weaken Phase 9 boundaries —
  explicitly out of scope.
- *Reducing scanner parallelism* might help on 1.5 CPUs, but the
  data is too noisy (and the clean block too contaminated) to justify
  changing the default; it should be tested on a quieter machine
  with `--max-workers` varied before any default changes.

## Limitations — what these numbers do not show

- **Small n, noisy VM.** Fixtures: n=3 cold, n=2 warm, n=2 isolated
  (n=1 for large-repo isolated runs). Min–max spreads reach ±30%.
  Another workstream was scanning concurrently during part of the
  run; see the contamination note. Treat medians as indicative, not
  precise.
- **Do not compare across machines.** 1.5 shared CPUs, a 512 MB
  `/tmp`, and this VM's network latency to `registry.npmjs.org`
  (~2.4 s/request) and to the Trivy DB mirror dominate several
  numbers. Re-run `scripts/benchmark.py` on the target machine
  instead of extrapolating.
- **OSV contributes nothing here.** All OSV numbers are the cost of
  failing closed, not of scanning. A host with provisioned OSV DBs
  will be slower per scan and will produce corroborated findings.
- **Cold vs warm is about the Vulnora cache, not the machine.**
  "Cold" runs still benefit from a warm Trivy DB, warm page cache,
  and the sandbox probe cache where applicable; a truly cold machine
  (first boot, empty caches) will be slower, chiefly by the 30 s DB
  provisioning and the ~2.4–5.6 s version-cache miss.
- **Peak RSS is sampled** (0.25 s poll), so short-lived peaks may be
  missed; treat it as a lower bound. CPU seconds are likewise a
  sampled estimate.
- **The large repo is one data point** (taxonomy, n=2, one commit).
  It exercises Trivy heavily and Semgrep/Gitleaks barely (0
  findings each). A repo with more application findings would shift
  the pipeline balance further toward remediation/save.
