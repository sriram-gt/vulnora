# VULNORA — Phase 4 Stage 1 Architectural Audit: Incremental Scanning & Finding History

**Status:** audit + approved design (revised 2026-11-30). No implementation
files were modified. Branch `feature/incremental-scanning`, starting commit
`fc1b17f` ("Sync with GitHub e8c5f66b: merge PR #3 (Phase 3)"). Stage 0
baselines verified on that branch: 138 tests passed; vulnerable fixture 54
findings (8/21/21/4, assessments `37e43cd87703` warm-cache and
`0981e53d2fd8` fresh `--no-cache`); clean fixture 0 findings (assessment
`6c53f62695be`). The user reviewed the audit and **approved the overall
Phase 4 architecture direction, subject to decisions D1–D8 and
corrections A–E** (recorded in §13 and specified in §14). This revision
incorporates those decisions. A further revision incorporates three
final design clarifications (2026-11-30): a stable
`.vulnora/history.lock` file for all history read-modify-write
operations, corrupt-history recovery with explicit `"unknown"`
dispositions, and PATCH/import concurrency plus path validation
(recorded in §13 and specified in §5.2, §7.3, §14a, §14d, §14g,
§14i). **STOP after this report — implementation
awaits explicit approval of this revised design. Do not modify
implementation files, commit, push, or start Phase 5.**

All claims below were verified against the code on `fc1b17f` (file:line
references are to that commit). Where the audit ran a check, the result is
stated; where something was not verified, that is stated too.

---

## 1. Existing data flow

```
vulnora scan <path>
  └─ discover(root)                       discovery.py — file lists, no hashes
  └─ choose_temp_dir(root)                scanners.py — TMPDIR / .vulnora/tmp
  └─ build_cache_keys(root, rules, disc)  cache.py — one tree hash, versions, DB meta
  └─ run_all_scanners(...)                scanners.py — ThreadPoolExecutor,
        │                                   canonical-order re-assembly, cache
        │                                   lookup/store wrapper per scanner
        ├─ gitleaks / semgrep / trivy / osv-scanner (subprocess, process groups)
        └─ vulnora-check (extra task, pure Python)
  └─ dedupe() + sort_findings()          normalize.py — within-run merge only
  └─ save_assessment(...)                 store.py — <project>/.vulnora/assessments/<random12hex>.json
        │
        │   (dashboard path — separate store)
        ▼
POST /api/scans → subprocess runs the CLI above → imports the exact new
  assessment JSON → _validate_assessment() → db.save_assessment()
  → server/data/vulnora.db (assessments + findings tables)
  → GET /api/assessments, /api/findings, /api/assessments/{aid}/findings/{fid}
  → React dashboard (read-only display; shows first_seen/last_seen per finding)
```

There is **no feedback loop**: nothing in the pipeline ever reads a previous
assessment. Every scan is a fresh, independent snapshot. `list_assessments`
(`store.py`) exists and is imported by `__main__.py` but never called there;
the server uses its own `list_assessments` (`db.py`) for `GET /api/assessments`.

---

## 2. Existing project and assessment identity model

### Project identity: there is none

- `store.save_assessment` (`cli/vulnora_cli/store.py:20-30`) writes:
  `"project": str(project.resolve())` (absolute path string),
  `"project_name": project.resolve().name` (bare directory name).
- No `project_id` field exists anywhere in the codebase (grep for
  `project_id` across `cli/`, `server/`: zero hits outside this audit).
- Consequences, all verified:
  - Two different projects with the same directory name are
    indistinguishable in `GET /api/assessments` (only `project_name`
    is a column; the full path lives only inside `data_json`).
  - A project that moves or is renamed is a different project; its old
    assessments are orphaned with no linkage.
  - A copied project directory carries its whole `.vulnora/` with it,
    so two locations hold identical assessment files with no way to tell
    them apart except the `project` path string inside each file.

### Assessment identity: random per run, no linkage

- `store.py:22`: `aid = uuid.uuid4().hex[:12]` — a fresh random id on
  every scan. There is no `previous_assessment_id`, no `run_id` sequence,
  no parent pointer of any kind.
- Assessments accumulate as an unindexed pile: the vulnerable fixture
  holds **65 assessment JSONs (4.8 MB)** and the clean fixture **37**,
  in `<project>/.vulnora/assessments/`, with no pruning, no index, and
  no manifest. `list_assessments` re-reads and re-parses every file on
  each call (O(n) full parse, sorted by file mtime).
- The server mirrors this: `server/db.py` `assessments(id PRIMARY KEY,
  project_name, target, created_at, total, by_severity_json,
  scanner_status_json, data_json)` — one row per scan, no project
  relationship, no ordering key except `created_at` (and
  `list_findings` orders by `assessment_id DESC`, i.e. by random hex,
  not chronologically — a latent ordering bug for any history view).

### Finding identity: content fingerprint, stable IDs but no history

- `normalize.py:79-88` — `Finding.fingerprint(source_scanner, rule_id,
  asset, line)`: `sha256(f"{rule_id}|{asset}|{line or ''}")[:16]`.
  **The `source_scanner` parameter is accepted and then ignored** —
  the raw string contains only rule, asset, line. This is deliberate
  (it is what lets Trivy+OSV merge into one finding), but the signature
  is a trap for a future reader: the fingerprint is scanner-independent
  by design, not by accident.
- `Finding.new` (`normalize.py:96-111`) sets `id = fingerprint(...)` and
  `first_seen = last_seen = now` on **every** construction.
- **Empirically verified stable:** finding IDs are identical across two
  assessments of the vulnerable fixture taken 20 minutes apart
  (37e43cd87703 vs 0981e53d2fd8 — all 54 IDs match). The ID is stable
  because it is content-derived.
- **Empirically verified history-less:** `first_seen` differs between
  those same two assessments (`2026-11-30T12:30:32` vs
  `2026-11-30T12:50:08`) for the same finding IDs. `first_seen` today
  means "when this scan ran", not "when this finding was first seen".
  The dashboard displays it (`web/src/pages/FindingDetail.tsx:40`),
  so it currently shows a misleading value.
- `dedupe()` (`normalize.py:113-142`) merges by id **within one run
  only** (earliest `first_seen`, latest `last_seen`, evidence union
  max 5, corroboration flag when a second scanner agrees). Nothing
  merges across runs.

---

## 3. Finding identity — stability analysis (the tricky cases)

| Case | Effect on the current fingerprint | Verdict |
|---|---|---|
| Finding stays at the same location | Same `(rule, asset, line)` → same ID | Stable ✓ (verified: 54/54 IDs identical across runs) |
| Line number changes | Line is in the key → **new ID**; old ID vanishes | **UNSTABLE — the main identity hazard.** Any edit shifting lines above a secret/check breaks identity: the finding is reported as brand-new and the old one looks "resolved". Both conclusions are false. **DECIDED (D2, §7.2, §13):** no automatic linking is performed in Phase 4. The fingerprint stays authoritative; a line-shifted finding may only be recorded as investigation-only metadata (`possible_previous_id`), with no identity, `first_seen`, or disposition transfer and no suppression of the old finding's resolution or the new finding's detection. The resulting false-new / false-resolved noise is accepted deliberately — correct security history matters more than reducing noise. |
| File is renamed | Asset is in the key → **new ID** | Unstable. Rename is undetectable from the fingerprint alone; needs the change-detection layer (§8) to map it. |
| Evidence changes (excerpt text) | Excerpt is NOT in the key → same ID | Stable ✓. Correct: a changed secret *value* at the same rule/file:line is the same finding with updated evidence. |
| Scanner output ordering changes | Fingerprint is order-independent; `dedupe` is first-wins on title/description but the ID set is order-independent; canonical ordering is enforced by Phase 1 | Stable ✓ |
| Scanner version changes | Version is NOT in the key → same ID | Stable ✓ for history (good). A version that renames a rule changes IDs — that is a genuine new finding, but it must be reported as such, not silently. |
| Finding disappears, later reappears | Same ID when it returns (content-derived) | Recoverable ✓ **if** history is retained: a reappearing ID can be recognised as a reappearance rather than a new finding — but only if resolved findings are kept, which today they are not (each assessment is standalone). |

Two further identity facts that constrain the design:

- **The fingerprint cannot merge same-issue findings across rules.**
  The audit (§Normalization, PLAN-PHASES.md) records service-role
  exposure counted 4× (Gitleaks `jwt` on `.env.local`, Semgrep
  `vulnora-supabase-service-role-in-code` on `lib/supabase-client.ts`,
  Vulnora `VULNORA-NEXTJS-003` on both files) and overlapping RLS
  findings. That is Phase 5's canonical-issue problem, explicitly out
  of Phase 4 scope. Phase 4 must build history on the *existing*
  fingerprint and must not attempt cross-rule grouping.
- **Dedupe records corroboration only as a flag.** When Trivy+OSV merge,
  `confidence` becomes `corroborated` but the list of contributing
  scanners is discarded. For safe resolution (§9) the history layer
  needs to know *which* scanners produced a finding — so the schema
  **gains a `sources: list[str]` field populated by `dedupe()` (DECIDED,
  correction A, §5.1, §14a).** It must be declared as a Pydantic model
  field with a default so it survives `Finding.model_validate` and the
  Phase 3 cache round-trip. This is a small, necessary Phase 4 schema
  addition, not a Phase 5 redesign.

---

## 4. Persistence limitations (A3 and A4, verified)

### A3 — finding identity is not stable across runs (PLAN-PHASES.md:287)

Confirmed exactly as written, with one correction: the *ID* is stable
(it is a content fingerprint); what is unstable is everything built on
it — `first_seen`/`last_seen` are re-minted per run, and there is no
store in which a finding can age or be marked resolved. "Resolved"
cannot survive a rescan because there is nothing for it to survive *in*.

### A4 — two stores, no sync (PLAN-PHASES.md:294)

Confirmed. The CLI store (`<project>/.vulnora/assessments/*.json`,
git-ignored) and the server store (`server/data/vulnora.db`,
git-ignored) are independent:

- CLI scans are invisible to the dashboard until imported
  (`POST /api/assessments/{aid}/import` or a dashboard-triggered scan).
- The server never writes back to the CLI store.
- The server's `findings` table is keyed `(assessment_id, finding_id)`:
  the same finding across two assessments is two unrelated rows.
  There is no query that can answer "show me this finding's history"
  without scanning `data_json` blobs.
- The server has **no migration mechanism at all**: `db.py` runs
  `CREATE TABLE IF NOT EXISTS` and nothing else — no version table,
  no `ALTER`, no `PRAGMA user_version`. Any schema change must bring
  its own migration scheme.
- **There is no status-mutation path anywhere.** `Finding.status`
  (`normalize.py:73`, `"open | acknowledged | resolved | false-positive
  (human-set only)"`, default `"open"`) is write-only schema: the CLI
  never sets anything but `"open"`; the server has no PATCH/PUT endpoint
  for it; the dashboard has no status UI (grep for
  `acknowledged|false-positive` across `web/src/`: zero hits). Human
  statuses are currently *unwritable and unpreservable* — Phase 4 must
  create the write path, not just preserve a value nobody can set.
- The server's scan path has one more relevant property: `run_scan`
  (`server/app.py:112-151`) runs the CLI as a subprocess and imports
  the new assessment file. Any CLI-side history computation therefore
  automatically flows into the server on dashboard scans — *if* the
  history is computed by the CLI and carried in the assessment JSON.
  That is the cheapest correct integration point (§10).

### Other persistence facts

- `report.py` does not display `first_seen`/`last_seen` at all; the
  HTML report has no history view.
- Assessment JSONs are the only record of a scan; there is no
  `.vulnora/state.json`, no manifest, no index.
- The Phase 3 cache (`cache.py`) already persists per-scanner
  *components* in `index.json` (one entry per scanner: last key +
  components) — component-granularity invalidation reasons, not a
  per-file change list. It is the closest thing to change detection
  that exists, and it is not one.
- Cache entries store redacted normalized findings only; the cache is
  per-project and git-ignored. Verified: 0 tracked cache files.

---

## 5. Proposed schema changes (exact fields)

Design principle: **additive only**. Every existing consumer (dashboard,
`report.py`, server `_validate_assessment`, old assessment JSONs) must
keep working unchanged. Baselines (54/0) must not move.

### 5.1 CLI assessment JSON (additive top-level fields)

| Field | Type | Meaning |
|---|---|---|
| `project_id` | string | Deterministic project identity (§6). |
| `assessment_type` | `"repository"` \| `"website"` | What was assessed. Always `"repository"` in Phase 4; `"website"` is a future mode (§12). Default `"repository"` for old assessments. |
| `previous_assessment_id` | string \| null | The assessment this run was compared against; null on first scan. |
| `scan_mode` | `"full"` \| `"incremental"` | What this run actually did. |
| `change_summary` | object | `{added: [...paths], modified: [...], deleted: [...], renamed: [[old, new], ...], scanners_invalidated: [...], fallback_full_scan: bool, fallback_reason: string\|null}` — paths are repo-relative. |
| `lifecycle_summary` | object | `{new: n, existing: n, resolved: n, reappeared: n, coverage_gap: n}` |
| `resolved` | list[Finding] | Findings resolved *by this run* (absent from a sufficiently-covered rescan). NOT counted in `summary.total`. Same Finding shape, `lifecycle="resolved"`. |
| `findings[].lifecycle` | string | Automated state: `new \| existing \| resolved \| reappeared` (see §7). |
| `findings[].disposition` | string | Human disposition, mirrored from history: `open \| acknowledged \| false-positive \| resolved \| unknown` (see §7). `unknown` is the explicit corrupt-recovery state (§5.2, §7.3) — never a human-set value and never a silent default. Project-level: stored once per `(project_id, finding_id)` in `history.json` (§7.3); the value in an assessment JSON is the value at scan time. |
| `findings[].disposition_unrecoverable` | bool | `true` only when the disposition was lost to corrupt history and could not be recovered from assessment snapshots (§5.2). A scan or PATCH must never silently overwrite such a finding's disposition. |
| `history_recovery` | object \| null | Present (non-null) only when this run recovered from corrupt `history.json` (§5.2): `{recovery_state: "recovered-partial", recovered_from: "<assessment id or 'none'>", unrecoverable_dispositions: [<finding-ids>], unrecovered_findings: <n>, warning: "<human-readable limitation>"}`. A recovered history is **never** presented as fully trustworthy. |
| `findings[].sources` | list[str] | Contributing scanners, populated by `dedupe()` (fixes the §3 gap). **DECIDED (correction A):** declared Pydantic model field with default `[]`, so it survives `model_validate` and Phase 3 cache round-trips. Merged Trivy/OSV findings retain every contributing scanner. |
| `findings[].possible_previous_id` | string \| null | **Investigation-only metadata (DECIDED, D2):** when a finding disappears and a new finding with the same `(rule_id, asset)` but a different line appears in the same run, the new finding may record the old ID here for human investigation. It is NEVER used for identity, `first_seen`, disposition transfer, or resolution suppression. |
| `findings[].first_seen` / `last_seen` | string | Reconciled against history (see §7), not re-minted. |

`status` keeps its existing documented meaning (human disposition) and
its existing values. `lifecycle` is the new automated field. The two
names must never be conflated; the report and dashboard must label them
separately.

**Pydantic constraint (verified by experiment):** `Finding` uses
Pydantic v2 defaults, so `model_validate` **drops unknown fields**
(`model_extra` is `None`). The cache does
`Finding.model_validate(f)` on lookup (`cache.py`), so `lifecycle`,
`disposition`, `sources`, and `possible_previous_id` MUST be declared
model fields with defaults, or they will silently vanish on a cache
round-trip. (The server's `_validate_assessment` validates then returns
the *original* dict, so additive fields survive import — but that must
not be relied on for CLI-side round-trips.) **DECIDED (correction A):**
`sources` is populated by `dedupe()` from the union of the merged
findings' `source_scanner` values, sorted for determinism; a finding
that was never merged has `sources == [source_scanner]`.

### 5.2 New CLI history store: `.vulnora/history.json`

One file per project, travelling with the project directory:

```json
{
  "format_version": 1,
  "project_id": "<sha256>",
  "assessment_type": "repository",
  "updated_at": "<iso>",
  "updated_by_assessment": "<id>",
  "checksum": "<sha256 of the canonical JSON of the findings object>",
  "recovery_state": "ok|recovered-partial",
  "recovery_warning": "<human-readable limitation>|null",
  "unrecoverable_dispositions": ["<finding-id>", "..."],
  "recovery_acknowledgements": [
    {"at": "<iso>", "actor": "<operator>", "finding_id": "<id>",
     "action": "re-set disposition to <value> after corrupt-history recovery",
     "corrupt_file": "history.json.corrupt.<timestamp>"}
  ],
  "findings": {
    "<finding-id>": {
      "first_seen": "<iso>", "last_seen": "<iso>",
      "lifecycle": "new|existing|resolved|reappeared",
      "disposition": "open|acknowledged|false-positive|resolved|unknown",
      "disposition_unrecoverable": false,
      "disposition_updated_at": "<iso>|null",
      "last_assessment_id": "<id>",
      "resolved_at": "<iso>|null",
      "reappeared_count": 0,
      "coverage_gap": false,
      "possible_previous_id": "<finding-id>|null",
      "scanner": "<source_scanner>", "sources": ["trivy", "osv-scanner"],
      "rule_id": "...", "asset": "...", "severity": "high", "title": "..."
    }
  }
}
```

**DECIDED (D7) — history-store requirements.** All of the following
are mandatory, not aspirational:

- **Atomic writes:** write to a temp file in the same directory, then
  `os.replace` — never write `history.json` in place.
- **Stable lock file (DECIDED, final clarification 1) — MANDATORY.**
  All history read-modify-write operations use one separate, stable
  lock file, `<project>/.vulnora/history.lock`, and **nothing else**.
  The lock file is created once (`open(path, "a+")`, never replaced,
  never deleted) and the lock is an exclusive `flock(LOCK_EX)` held
  on that file descriptor for the **whole** read-modify-write cycle
  (read `history.json` → compute → atomic temp-file + `os.replace`
  write → release). Every CLI scan, PATCH operation, backfill, and
  history reconciliation operation MUST acquire the same lock through
  one named discipline, `acquire_history_lock(project_root)`, a
  context manager that yields only while the lock is held; import-time
  history upserts (§10, §14g) use it too. **Locking `history.json`
  itself is FORBIDDEN as an alternative:** atomic replacement with
  `os.replace` changes the underlying file inode, so two writers that
  each opened `history.json` before the other's replace can hold
  locks on *different* inodes and proceed concurrently — mutual
  exclusion is silently lost. The stable lock file's inode never
  changes, so the exclusion holds across replacements. The lock file
  belongs to the project *directory*, not to the project identity
  (§6): a moved project gets a new lock file at the new path, which
  is consistent with D1 (different path = different identity). A
  lock file left on disk after a killed process is harmless — `flock`
  is released by the kernel on process death, so the file's mere
  existence never blocks a later writer; never delete the lock file
  to "fix" a stuck lock, because the lock is the `flock`, not the
  file. Lock-file creation is race-free: `open(path, "a+")` with
  `O_CREAT` either creates the file or opens the existing inode, and
  two creators converge on the same inode. This replaces the earlier
  draft's "lock the history file" wording wherever it appeared; the
  pattern is the same one already proven in `cache.py`, which locks
  `<cache>/.lock`, a separate stable file — not a file it replaces.
- **Format versioning:** `format_version` starts at `1`; a reader
  that sees an unknown higher version must refuse to write (fail
  closed) and report the mismatch, never silently rewrite the file.
- **Corruption detection:** `checksum` is the SHA-256 of the canonical
  JSON (sorted keys, compact separators) of the `findings` object,
  recomputed on every write and verified on every read. The checksum
  covers `findings` only; the header fields (`recovery_state`,
  `recovery_warning`, `unrecoverable_dispositions`,
  `recovery_acknowledgements`) are not checksummed, so a recovery
  can record its own state without invalidating the checksum it is
  describing.
- **Corrupt-history recovery (DECIDED, final clarification 2) — the
  safe recovery state.** Two cases are distinguished and must never
  be conflated:
  - **Missing `history.json`:** normal first-scan backfill from
    existing assessment JSONs (correction B, §10). No dispositions
    can have been lost, because pre-Phase-4 assessments never
    carried a non-`open` disposition (there was no write path) —
    backfill sets `disposition = "open"` and proceeds as a first
    scan.
  - **Corrupt or checksum-invalid `history.json`:** the file is
    treated as unusable — it is **not** deleted, **not** overwritten
    in place, and **not** silently replaced by a fresh file. It is
    preserved aside as `history.json.corrupt.<iso-timestamp>` (the
    corrupt file is *moved* aside under the history lock, so the
    preserved copy is the exact bytes that failed validation; it is
    never deleted and never overwritten by a later recovery) and the
    scan falls back to a full scan and rebuilds history via the
    backfill step from the assessment JSONs in
    `<project>/.vulnora/assessments/` (correction B, §10). The
    rebuild is marked, not trusted:
    - `recovery_state` is set to `"recovered-partial"` (never
      `"ok"`) and `recovery_warning` records, in human-readable
      form, that the history was rebuilt from assessment snapshots
      after corrupt history, which snapshots were used, and that the
      rebuilt history is **not** fully trustworthy.
    - **Recoverable dispositions are preserved:** for each finding,
      the disposition is taken from the *latest* valid assessment
      snapshot containing that finding (the embedded disposition at
      scan time), for `acknowledged`, `false-positive`, and manually
      `resolved` findings alike. Where the latest snapshot carries
      the disposition, it is restored verbatim with
      `disposition_unrecoverable: false`.
    - **Unrecoverable dispositions are marked explicitly:** a
      finding whose disposition cannot be recovered — no assessment
      snapshot carries a disposition for it (e.g. it was resolved
      out of the observed set and appears only in a `resolved`
      array with no usable disposition, or its snapshots predate
      the disposition being set) — gets `disposition = "unknown"`
      (a **new explicit value**, not `"open"` and not one of the
      four human values) and `disposition_unrecoverable: true`, and
      its id is listed in the header's
      `unrecoverable_dispositions`. A finding that appears in no
      assessment snapshot at all cannot be rebuilt; the count of
      such findings is recorded in the assessment's
      `history_recovery.unrecovered_findings` (the corrupt file is
      preserved for manual investigation of those). A corrupt
      history must never cause findings to be silently resolved.
    - **An `"unknown"` disposition must never be silently
      overwritten.** A scan re-applies nothing to such a finding
      and leaves it `"unknown"` (emitting the recovery warning in
      CLI output); a PATCH on such a finding returns **409**
      `{error: "disposition_unrecoverable"}` until the disposition
      is explicitly re-acknowledged (§7.3). `"unknown"` is not a
      valid PATCH input value.
    - **Explicit recovery acknowledgement:** the operator re-sets an
      unrecoverable disposition with the CLI command
      `vulnora history acknowledge-recovery --project <path>
      --finding <finding-id> --status <acknowledged|false-positive|resolved|open>`
      (one finding per invocation; the primary and only Phase 4
      mechanism — no API equivalent in Phase 4). Under the history
      lock it sets the finding's disposition to the supplied value,
      clears `disposition_unrecoverable`, removes the id from
      `unrecoverable_dispositions`, appends a
      `recovery_acknowledgements` entry (timestamp, actor, finding,
      action, corrupt-file name), and updates the checksum. It
      clears `"unknown"` **only** for findings the operator
      explicitly re-sets; it never deletes the preserved corrupt
      file and never bulk-resets unrecoverable dispositions.
    - **Visible warning:** the recovery limitation is surfaced in
      CLI output, in the assessment JSON's top-level
      `history_recovery` object (§5.1, §14a), and in the server
      import path (the imported assessment carries
      `history_recovery`, so the dashboard/import log shows it).
      Recovered history must **never** be presented as fully
      trustworthy — in the CLI, in the assessment, or in the
      dashboard.
- **Concurrent writer tests:** tests must cover two concurrent CLI
  scans on one project and a concurrent scan + PATCH status update,
  asserting no lost updates, no torn writes, and no disposition loss
  (see §14i) — **including a test demonstrating that concurrent
  writers remain serialized across atomic history-file replacement**
  (final clarification 1): N concurrent writers each performing a
  read-modify-write cycle that replaces `history.json` via
  `os.replace` must produce a final file reflecting all N writes,
  with no lost update and a valid checksum.

Why JSON, not SQLite, for the CLI store: the CLI is the only writer
(the server runs the CLI as a subprocess), the cardinality is small
(hundreds of findings), the file is human-inspectable and diffable, and
it matches the existing JSON-store conventions. Writes must be atomic
(temp file + `os.replace`) and guarded by the stable
`<project>/.vulnora/history.lock` (final clarification 1, above) —
two concurrent direct CLI invocations on one project must not corrupt
it (the server serialises dashboard scans with its semaphore, but
direct CLI runs are unserialised).

Why not reuse the cache for history: the cache is keyed by scanner
inputs and stores whole-scanner results; history is keyed by finding
identity and stores per-finding lifecycle. Different keys, different
lifetimes, different invalidation. Sharing the store would conflate
them; they must stay separate files.

### 5.3 New CLI state snapshot: `.vulnora/state.json`

The change-detection baseline (see §8): `{format_version,
project_id, assessment_type: "repository", assessment_id, created_at,
checksum, files: {rel_path: sha256}, lockfiles_hash, rules_hash,
versions: {...}, trivy_db: {...}, discovery_fingerprint}`. Written
after every successful scan. This is the "previous successful
assessment" the next run compares against. It is distinct from
`history.json` (which is about findings, not files) and from the
cache index (which is about scanner keys, not a per-file list).
`state.json` is repository-mode state: its contents are per-file
hashes, so it has no meaning for a future website assessment, which
will need its own baseline (e.g. endpoint/route inventory) — see
§12. It follows the same D7 discipline as `history.json` (atomic
writes, format version, checksum, safe recovery by falling back to a
full scan), and it is written under the same stable
`<project>/.vulnora/history.lock` during the scan's history-update
step — `state.json` is never locked separately and never locked by
`flock` on itself.

### 5.4 Server DB (safe, non-destructive migrations)

New migration scheme first (there is none today): a `schema_version`
table with a single row; each migration is an idempotent step guarded
by `PRAGMA table_info` checks; migrations run on `connect()` before
any other statement; no destructive statements ever (`DROP`/`DELETE`
of user data are forbidden by design).

| Change | DDL |
|---|---|
| `projects` table (new) | `(id TEXT PRIMARY KEY, assessment_type TEXT DEFAULT 'repository', path TEXT UNIQUE, name TEXT, first_seen TEXT, created_at TEXT)` — `path` holds the repo path for repository projects; a future website project would hold its normalized origin URL there, distinguished by `assessment_type` (§12) |
| `finding_history` table (new) | `(project_id TEXT, finding_id TEXT, first_seen TEXT, last_seen TEXT, lifecycle TEXT, disposition TEXT, disposition_updated_at TEXT, disposition_unrecoverable INTEGER DEFAULT 0, last_assessment_id TEXT, resolved_at TEXT, reappeared_count INTEGER, updated_at TEXT, history_checksum TEXT, data_json TEXT, PRIMARY KEY (project_id, finding_id))` — `data_json` carries the full history record (including `sources` and `possible_previous_id`); `updated_at` orders reconciliation (§7.3, §14g); `history_checksum` records the checksum of `history.json` at the last successful projection update, so a crash between the authoritative write and the SQLite update is detectable by the consistency check (§14d, §14g); `disposition_unrecoverable` mirrors the corrupt-recovery state (§5.2) |
| `assessments` | `ADD COLUMN project_id TEXT`, `ADD COLUMN assessment_type TEXT DEFAULT 'repository'`, `ADD COLUMN scan_mode TEXT`, `ADD COLUMN previous_assessment_id TEXT` (all nullable) |
| `findings` | `ADD COLUMN lifecycle TEXT` (nullable; existing rows read as `"existing"` by default) |

Backfill (all from data already in the DB, no re-scanning): `projects`
from existing assessments (`project_id` = the §6 hash of the `project`
path in `data_json`, deduped by path); `finding_history` from existing
`findings` rows grouped by finding id, with `first_seen` = min
`created_at` across the assessments containing that id (an
approximation for pre-Phase-4 data, documented as such) and
`last_seen` = max. `save_assessment` also stores the assessment's
`resolved` array as findings rows with `lifecycle="resolved"`.

---

## 6. Project identity

**DECIDED (D1): deterministic path hash, namespaced by assessment
type, no state file.**

```
project_id = sha256("vulnora-project-v1|repository|" + <resolved absolute project path>)
```

The type namespace (`repository`) is part of the hash input, so a
repository project and a future website project can never collide
in the server's `projects` table even if their `path` strings were
somehow equal (§12). For a future website project the identity would
be `sha256("vulnora-project-v1|website|" + <normalized origin URL>)`
— same scheme, different namespace; the scheme itself is
mode-agnostic, only the identity input differs.

- Stable across runs on the same machine, collision-resistant,
  stateless, no new file to lose or corrupt.
- A copy of the project gets a *new* identity — correct, because it
  is a different directory that will diverge. (This is the property
  that rules out the main alternative.)
- The git remote URL and HEAD commit, when available, are recorded in
  the assessment as *provenance*, not identity.

**DECIDED (D1) — hard rules on moves and copies:**

- **Different paths are different project identities. Never silently
  merge histories from different paths.**
- **A moved project must not automatically have its server-side
  identity rebound.** The old `project_id` and its history stay under
  the old id in the server; they are never deleted, never rewritten,
  and never re-pointed at the new path.
- **Do not automatically rebind copied `history.json` data to a new
  project identity.** A `history.json` that travels with a copied or
  moved directory carries the *old* `project_id` in its header. On
  loading it, the CLI MUST compare the stored `project_id` with the
  `project_id` computed from the current path: on mismatch, the file
  is treated as belonging to another identity — it is **not** used,
  **not** rewritten, and **not** deleted. The scan proceeds as a
  first scan for the new identity (full scan; history rebuilt via the
  backfill step from the assessment JSONs present at the new location,
  correction B, §10) and logs a visible warning naming both the old
  and the new identity. The same mismatch rule applies to `state.json`.
- **Move/copy limitation (documented, by design):** path-hash
  identity is machine-local and path-bound. Moving or renaming a
  project starts a new identity; the CLI-side timeline is
  reconstructed only as far as the assessment files that moved with
  it allow (backfill timestamps are historical approximations, §10);
  dispositions recorded only in the old `history.json` do **not**
  transfer automatically. Users must be told this in the docs and in
  the mismatch warning.
- **Explicit project adoption is a future phase, not Phase 4.** A
  deliberate, user-invoked adoption mechanism (e.g. a
  `vulnora project adopt` command that re-keys history and server
  records from an old identity to a new one, with an audit entry) is
  explicitly deferred. Phase 4 implements no adoption, no migration
  of identities, and no automatic rebinding of any kind.

**Alternative considered and not recommended as primary: stored UUID
in `.vulnora/project.json`.** It survives moves, but a copied project
directory copies the UUID with it, and two locations then silently
share one identity and merge their histories — a correctness hazard
with no reliable detection. (Server-side, two different `project`
paths claiming one id can be flagged, but the CLI cannot tell a move
from a copy.) A stored UUID could be added later as an *alias*
mechanism with an explicit `vulnora project adopt` command; it is not
needed for Phase 4.

**Limitations to document:** path-hash identity is machine-local (the
same checkout on two machines has two ids — acceptable for a
local-first tool, and the server is loopback-only anyway); symlinked
project roots must be resolved first (`Path.resolve()`, already the
convention in `discover()`); case-insensitive filesystems are out of
scope for this deployment (Linux).

**The history lock file carries no identity (final clarification
1).** `<project>/.vulnora/history.lock` belongs to the project
directory, not to the project identity: it is created at the current
path, holds no `project_id`, and must never be used to infer or
validate identity. A moved project gets a new lock file at the new
path — which is consistent with D1 (different path = different
identity) and with the mismatch rule above (the moved project's
`history.json` is not used, so its old lock file, if it travelled
with the copy, guards nothing at the new location).

---

## 7. Proposed finding lifecycle (separate from human disposition)

### 7.1 Two independent axes — never conflated

| Axis | Field | Values | Written by |
|---|---|---|---|
| Automated lifecycle | `lifecycle` | `new`, `existing`, `resolved`, `reappeared` | The scan, deterministically, from history + coverage |
| Human disposition | `status` (existing) / mirrored as `disposition` in history | `open`, `acknowledged`, `false-positive`, `resolved` — plus `"unknown"`, the explicit corrupt-recovery state (§5.2), never human-set | A human only, via API (see §7.3) or `vulnora history acknowledge-recovery` (see §7.3). A scan **never** writes it. |

### 7.2 Deterministic transition rules (per finding, per scan)

Computed in `save_assessment` time against `.vulnora/history.json`,
*after* `dedupe()` and *before* writing the assessment, under the
stable `<project>/.vulnora/history.lock`
(`acquire_history_lock(project_root)`, §5.2):

1. **ID not in history, observed** → `lifecycle=new`,
   `first_seen=last_seen=now`, `disposition=open`,
   `last_assessment_id=<this run>`.
2. **ID in history, observed** → `lifecycle=existing` (or
   `reappeared` if the stored lifecycle was `resolved`),
   `first_seen` preserved verbatim, `last_seen=now`,
   `reappeared_count += 1` and `resolved_at` cleared on reappearance,
   `disposition` re-applied from history — except a disposition of
   `"unknown"` (corrupt-history recovery, §5.2), which a scan never
   overwrites: it stays `"unknown"` with
   `disposition_unrecoverable: true` and the recovery warning is
   emitted.
3. **ID in history, NOT observed, coverage sufficient** (§9) →
   `lifecycle=resolved`, `last_seen` stays at last observation,
   `resolved_at=now`, retained in history, emitted in the
   assessment's `resolved` array. **Never deleted.**
4. **ID in history, NOT observed, coverage insufficient** → no
   transition. Lifecycle stays as it was; the assessment records
   `coverage_gap=true` for that finding and it is *not* counted as
   resolved. It is still listed (in `findings` only if observed;
   otherwise it remains visible in history and in the next full scan).
5. **Line-drift — NO automatic linking (DECIDED, D2).** When a
   finding disappears and a *new* finding appears in the same run
   with the same `(rule_id, asset)` but a different line, the two
   are treated as what the fingerprint says they are: two different
   findings. The old ID follows the normal absent-finding rules
   (resolved if coverage was sufficient, §9.1; otherwise
   `coverage_gap`); the new ID is `lifecycle=new` with
   `first_seen=now` and `disposition=open`. **No automatic linking
   of any kind is performed:** no identity merge, no `first_seen`
   transfer, no disposition transfer, and no suppression of the old
   finding's resolution or the new finding's detection based on an
   uncertain match. The audit's earlier bounded-linking
   recommendation is withdrawn in full — the heuristic could
   incorrectly merge two distinct findings in the same file, in
   particular different secrets matching the same rule, and correct
   security history is more important than reducing false-new /
   false-resolved noise.
   - **Investigation-only metadata (permitted, not automatic):** the
     new finding's history record MAY carry
     `possible_previous_id: <old finding id>` (and the assessment's
     `change_summary` may note the candidate pair) so a human can
     investigate whether the finding moved. This field is metadata
     only: nothing in the pipeline may read it for identity,
     `first_seen`, disposition, or resolution decisions. If exactly
     one candidate exists it may be recorded; if several candidates
     exist, none is recorded (ambiguity is not guessed).
   - **Residual, accepted consequence:** ordinary edits that shift
     lines will produce false-new / false-resolved pairs in history.
     That noise is accepted deliberately (see risk #1, §11).

### 7.3 Human disposition — authoritative store, write path, consistency (DECIDED, D5)

Today there is no way to set a disposition at all (§4). Phase 4 must
add the write path, and it must be consistent — the earlier draft
design, in which SQLite could update successfully while
`history.json` failed and the API still returned success, is
**explicitly rejected** and is not acceptable.

**1. Authoritative store.** `.vulnora/history.json` — the CLI-owned
history — is the **authoritative store for human disposition**.
SQLite `finding_history` is a **projection** (a queryable mirror of
imported assessment history, §10). The CLI's history is authoritative
because the CLI is the primary history source (D4) and because the
scan reconciliation that preserves dispositions runs in the CLI. The
server never invents a disposition; it only mirrors what the
authoritative store (via imported assessments) or the PATCH bridge
writes. **SQLite is updated only from the authoritative history
state, never from a stale embedded assessment disposition** (final
clarification 3, §14g): the disposition value embedded in an
assessment JSON is a scan-time snapshot, not a source of truth, and
must never be copied into `finding_history` on its own authority.

**2. Write ordering (PATCH endpoint) — DECIDED, final clarification
3.** `PATCH /api/assessments/{aid}/findings/{fid}/status` with body
`{status: acknowledged|false-positive|resolved|open}`. The endpoint
validates the id formats (`aid` is a 12-hex assessment id, `fid` is
a 16-hex finding id) and the status value, returning 400 on invalid
input and 404 when the project or finding is unknown. On a valid
request it MUST perform the steps below **in this exact order**.
Steps 2–5 run under the stable project lock; no step that reads or
writes history may run outside it:

  0. **Validate the project path and identity — before touching
     history.** The project is located from the assessment's stored
     `project` path. That path MUST pass the same path-confinement
     validation as `POST /api/scans` (`_check_target` in
     `server/app.py`: confined, no system directories, within the
     `VULNORA_SCAN_ROOTS` allowlist when set). A path that fails
     validation is refused with **403**
     `{error: "project_path_not_permitted"}`. The path MUST then
     resolve to a local directory whose recomputed `project_id`
     (§6 formula, from the resolved path) equals the expected
     `project_id` from the assessment record; on mismatch the
     request is refused with **409**
     `{error: "project_identity_mismatch"}` and nothing is read or
     written. If the project directory is absent, the request fails
     as an authoritative-store failure (step 4).
  1. **Acquire the stable project lock** —
     `acquire_history_lock(project_root)` on
     `<project>/.vulnora/history.lock` (final clarification 1,
     §5.2) — **before** reading or modifying authoritative history.
     The lock is held for the whole sequence below and released
     only after step 3 (or step 4's failure return). Locking
     `history.json` itself is forbidden (§5.2).
  2. **Write the authoritative store first:** read `history.json`
     under the lock (verifying its checksum; a corrupt file follows
     the §5.2 recovery path instead of this write — a PATCH never
     proceeds on corrupt history), then update the finding's
     `disposition` and `disposition_updated_at` in
     `<project>/.vulnora/history.json`, atomically (temp file +
     `os.replace`).
  3. **Only on success, update the projection:** upsert the
     disposition into SQLite `finding_history` (disposition,
     `disposition_updated_at`, `updated_at`, and the new
     `history_checksum` — the checksum of `history.json` as just
     written, §14g) and update the stored finding row's `status` in
     the named assessment.
  4. **Only on success of both, return 200** with the updated
     disposition and `disposition_updated_at`.

**3. Failure responses.** If the authoritative `history.json` write
fails for any reason (I/O error, lock timeout, checksum mismatch on
read, `project_id` mismatch under D1, corrupt file), the endpoint
MUST return an explicit **5xx** (`503` with body
`{error: "disposition_store_unavailable", detail: ...}`), MUST NOT
update SQLite, and MUST NOT report success. The disposition is
unchanged everywhere. A failed PATCH is retryable by the caller; a
successful PATCH is durable in both stores. (If step 3 fails after
step 2 succeeded — SQLite error after a committed `history.json`
write — the endpoint still returns 5xx, logs the divergence, and the
reconciliation check in step 4 repairs the projection on the next
import or consistency check. The authoritative store is never wrong
in that case; only the projection is stale — and the staleness is
**detectable**, because the projection's recorded
`history_checksum` no longer matches `history.json`'s checksum,
§14g.)

**3a. Unrecoverable dispositions (final clarification 2).** A PATCH
on a finding whose stored disposition is `"unknown"` (corrupt-history
recovery, §5.2) MUST return **409**
`{error: "disposition_unrecoverable", detail: ...}` and change
nothing. `"unknown"` is not a valid PATCH input value. The finding's
disposition can only be re-set through the explicit recovery
acknowledgement operation: `vulnora history acknowledge-recovery
--project <path> --finding <finding-id> --status
<acknowledged|false-positive|resolved|open>` (one finding per
invocation; the primary and only Phase 4 mechanism — no API
equivalent in Phase 4). Under the history lock it sets the
disposition to the supplied value, clears
`disposition_unrecoverable`, removes the id from
`unrecoverable_dispositions`, appends a `recovery_acknowledgements`
entry (timestamp, actor, finding, action, corrupt-file name), and
updates the checksum. It clears `"unknown"` only for findings the
operator explicitly re-sets, never bulk-resets unrecoverable
dispositions, and never deletes the preserved corrupt file.

**4. Reconciliation / recovery.** Divergence between `history.json`
and SQLite is detected and repaired, never silently tolerated:

- **Import-time comparison:** every assessment import compares the
  imported disposition values with the SQLite projection for the
  same `(project_id, finding_id)`; the authoritative value wins, and
  a mismatch is logged with both values. Imports read `history.json`
  under the history lock and merge by `disposition_updated_at` /
  `updated_at` / `last_assessment_id`; SQLite is then updated **only
  from the merged authoritative history state** — never by copying
  the embedded `status` from an imported assessment JSON directly
  (final clarification 3, §14g).
- **Consistency endpoint:** `GET
  /api/projects/{project_id}/history-consistency` compares, per
  finding, `disposition`, `last_assessment_id`, and `updated_at`
  between `history.json` and SQLite `finding_history`, **and**
  compares the projection's recorded `history_checksum` against the
  current checksum of `history.json` — a mismatch proves a crash
  (or failure) between the authoritative write and the SQLite
  update, even when every per-finding value happens to look
  consistent. It returns `{consistent: bool, mismatches:
  [{finding_id, field, history_value, sqlite_value}]}`. A `POST`
  to the same path (or an import) repairs by re-deriving the SQLite
  rows from `history.json` — **history.json always wins; SQLite is
  re-derived, never the reverse.**
- **Out-of-order imports** are handled by `updated_at` /
  `last_assessment_id` ordering (§10, §14g): an older assessment
  never overwrites a newer disposition. An older snapshot's embedded
  disposition is ignored for any finding whose projection record is
  newer.

**5. Project-level disposition semantics (correction C).** A finding's
disposition belongs to the **project-level finding history**, keyed by
`(project_id, finding_id)` — not to one assessment. Changing a
finding's status from one assessment updates that one record, and the
change is then visible in **every** assessment view of that finding,
older and newer alike, because API/dashboard finding views resolve
disposition from `finding_history` (project-level), not from the
disposition value embedded in an individual assessment JSON. The
disposition embedded in an assessment JSON is the value *at scan
time* — an audit snapshot, not the live value. Scans mirror the
project-level disposition into each new assessment's findings at
write time (§7.4).

**6. Scans never overwrite dispositions.** A scan never writes
`status`/`disposition` in either direction (§7.4). **PATCH is the
ordinary disposition write path** — it is the only way to change a
finding's disposition in normal operation (and, for testing, a human
editing `history.json` by hand).

**CLI:** there is no general CLI status-management command in Phase
4. The CLI's role in disposition is read-only preservation: every
scan re-applies the project-level disposition from `history.json`
to observed findings (§7.4). The single exception is the narrowly
scoped recovery operation defined in §3a above, `vulnora history
acknowledge-recovery`, which exists **exclusively** to explicitly
recover an unrecoverable `"unknown"` disposition after corrupt-history
recovery; it is not a general status command, it refuses to operate
on any finding whose disposition is not `"unknown"`, and all
ordinary disposition changes continue through PATCH.

### 7.4 Disposition survival rules (all deterministic)

Disposition is stored once per `(project_id, finding_id)` in
`history.json` (correction C, §7.3) and mirrored into each new
assessment's findings at scan time; it is never stored per
assessment as the source of truth.

- An `acknowledged` finding observed again stays `acknowledged`.
- A `false-positive` finding observed again stays `false-positive`.
- A manually `resolved` finding that reappears keeps disposition
  `resolved` **and** gets `lifecycle=reappeared` plus a
  `reappeared_despite_manual_resolution` flag in the assessment — it
  is surfaced for review, never silently flipped back to `open`.
- A finding that disappears keeps its disposition in history; if it
  reappears later, the disposition is still there.
- A scan never overwrites `status`/`disposition`, in either direction.
  Every transition is a pure function of (previous history record,
  this run's observed IDs, per-scanner coverage) and is therefore
  auditable: the assessment records `previous_assessment_id`,
  `scan_mode`, and `change_summary`, so any transition can be replayed.
- A finding with disposition `"unknown"` (corrupt-history recovery,
  §5.2) is never overwritten by a scan: the scan re-applies nothing
  to it, leaves it `"unknown"` with `disposition_unrecoverable: true`,
  and emits the recovery warning. Only the explicit
  `vulnora history acknowledge-recovery` operation (§7.3) may change
  it.
- A manually `resolved` finding that is *not* observed again keeps
  disposition `resolved` in history; if its automated lifecycle later
  marks it `resolved` as well, the two agree and nothing is lost. A
  manually `resolved` finding that reappears is the
  `reappeared_despite_manual_resolution` case above — it is never
  silently re-opened.

---

## 8. Proposed changed-file detection strategy

### 8.1 Primary mechanism: content hashes, reusing Phase 3

**Repository-mode only (§12, correction E).** Change detection is
defined over a local file tree. It must live in repository-mode code
(`state.py`) and must never be reused for, or coupled to, future
website assessment logic, which will need its own coverage/baseline
notion.

- New module `cli/vulnora_cli/state.py`: `snapshot(root, discovery,
  cache_keys)` → per-file SHA-256 map; `diff(previous, current)` →
  `{added, modified, deleted, renamed}`.
- Reuse `cache.hash_file` / `cache.hash_tree` (already walks the tree
  with `SKIP_DIRS` honoured and symlinks skipped). The tree hash
  Phase 3 already computes for cache keys is the *same work* — the
  snapshot is essentially the tree hash expanded into a per-file map,
  so Phase 4 adds ~no new hashing cost on a warm scan.
- **No mtime shortcut.** Mtimes may be preserved by copy/restore
  tools, so they are never the basis for "unchanged". (The
  authorisation permits mtime as an optimisation only; the
  recommendation is to not take it in Phase 4, because the hashing
  cost is already paid by Phase 3.)
- **Git is an enhancement, never a requirement.** The fixtures have
  no `.git` (verified), and neither do many real projects. When
  `.git` exists, `git status --porcelain` / `git diff --name-status`
  may be consulted as a *cross-check* and as a cheap rename signal,
  but the content-hash diff is authoritative. `git status` alone is
  explicitly insufficient (untracked/ignored files, staged-vs-unstaged
  ambiguity, no-git projects).
- **Rename detection:** a deleted path and an added path with
  *identical content hash* are reported as a rename. Guard: if two
  added files share one deleted file's hash (duplicated content),
  report it as ambiguous — do *not* guess; treat both as added and
  the old path as deleted. A rename with changed content is reported
  as `renamed_with_changes`. Note: under DECIDED D2 (§7.2), a rename
  does **not** link findings — the renamed file's findings get new
  IDs (asset changed) and are `new`; the old IDs resolve if coverage
  was sufficient. No `possible_previous_id` is recorded for renames
  in Phase 4 (the (rule, asset) pair differs, so the D2 metadata rule
  does not apply); a rename-linking heuristic is out of scope.
- **Persisted between runs:** `.vulnora/state.json` (§5.3), written
  after every successful scan. It also records lockfile hash, rules
  hash, scanner versions, Trivy DB metadata, and the discovery
  fingerprint — i.e. every input the cache keys already cover, plus
  the per-file map the cache does not keep.

### 8.2 Fallback-to-full-scan conditions (any one triggers it)

Missing prior snapshot; corrupted/unparseable `state.json` or
`history.json`; project identity inconsistent with the stored state
(different `project_id`); discovery incomplete or errored; hashing
failure (unreadable file, I/O error mid-walk); change set cannot be
computed (e.g. the tree walk itself failed); a scanner version, rule
set, or Trivy DB change that the per-scanner analysis (§9) says
requires a full run for that scanner. **Uncertainty is never read as
"no changes".**

---

## 9. Scanner-specific incremental execution capabilities

Audited per scanner against its actual invocation (file:line in
`scanners.py` on `fc1b17f`). Verdicts are conservative by design.

### Gitleaks — NO scoped execution; full run or cache skip

- Invocation: `gitleaks detect --source <root> --no-git
  --report-format json --report-path <out> --exit-code 0 --redact`
  (whole tree, no file target). v8.30.1 has **no per-file target and
  no `--exclude-path` flag** (this is also why the Phase 3 fix scopes
  `.vulnora/` at parse time). There is no supported way to run it over
  a subset of files without copying the tree (which would change the
  reported paths and is therefore not a scan of the project).
- Inputs: whole tree contents, `.gitleaks.toml` if present, version,
  args — exactly the Phase 3 key. **Incremental behaviour = the cache:**
  tree unchanged → hit; tree changed → full run (~1.7–2.3 s).
- Resolution scope: a Gitleaks finding may resolve only when Gitleaks
  ran `ok` over the whole tree (fresh or cache hit — a hit proves the
  tree is unchanged, so absence is real).

### Semgrep — scoped execution FEASIBLE, with a rule-pack audit

- Invocation: `semgrep --config <rules> --json --output <out>
  --metrics off --disable-version-check -- <root>`. Semgrep accepts
  file/directory targets as positionals, so passing the changed +
  added files as targets is technically supported.
- Preconditions that must be verified in implementation (not assumed
  here): every rule in `rules/*.yaml` is file-local (Semgrep CE taint
  is intraprocedural, and the Vulnora-owned pack is pattern-based,
  but the pack must be *audited*, not assumed, for cross-file rules);
  the scoped report's paths and rule IDs match the full-run format
  (they do — same reporter, different target list).
- Scope for resolution: the target set (changed + added files) plus
  any file whose findings could be affected — which, for file-local
  rules, is exactly the target set.
- **DECIDED (D6) — conditional approval.** Implement scoped Semgrep
  **only if the complete Vulnora-owned rule pack passes a documented
  file-locality audit** (see §14f for the audit checklist and
  sign-off). If any rule depends on cross-file context, or its
  coverage cannot be established, use a full Semgrep scan. Hard
  requirements on scoped runs: scoped results must **not** reuse the
  full-scan cache key; scoped Semgrep results are **not cached** in
  Phase 4; findings outside the scoped target set must **never** be
  marked resolved; full-scan fallback must always be available and
  must trigger automatically when the audit fails, the pack changes,
  or the target list cannot be computed exactly. Gitleaks, Trivy and
  OSV remain full-run-or-cache-hit; Vulnora custom checks continue
  running in full mode.

### Trivy — NO scoped execution in Phase 4; full run or cache skip

- Invocation: `trivy fs --format json --output <out> --scanners
  vuln,misconfig,secret --skip-db-update --skip-java-db-update -- <root>`
  (single process, single report, three sub-scanners).
- `vuln` needs the lockfile/manifest context (whole dependency graph);
  `misconfig`/`secret` could in principle target files, but splitting
  the invocation into per-sub-scanner runs and merging reports is a
  restructuring of the runner and its parser, with real regression
  risk to the dependency findings that carry the highest severity.
- **Verdict: do not scope Trivy in Phase 4.** Inputs unchanged
  (tree + lockfiles + DB) → cache hit; anything changed → full run
  (~3.5 s). This is the main performance ceiling on Phase 4: Trivy is
  the slowest scanner and it always runs whole. Splitting its
  sub-scanners is a legitimate follow-up, explicitly out of Phase 4.
- Resolution scope: a Trivy finding may resolve only when Trivy ran
  `ok` whole-tree (fresh or hit).

### OSV-Scanner — NO scoped execution; cache skip only

- Invocation: `osv-scanner scan --format json --output <out>
  --recursive -- <root>` — lockfile-driven, no file targets.
  A lockfile change invalidates; an unchanged lockfile is a cache
  hit (subject to the 24 h TTL). There is nothing to scope.
- Resolution scope: an OSV finding may resolve only when OSV ran `ok`
  (fresh or unexpired hit). **Edge case that must be handled:** if
  the lockfile is *deleted*, OSV reports `not_applicable` — that is
  *loss of coverage*, not evidence of resolution. Old OSV findings
  must be kept with `coverage_gap=true`, never resolved.

### Vulnora custom checks — trivially scopable, but always run

- `run_checks(root, disc)` (`checks_nextjs_supabase.py:42`) is pure
  Python over the discovery file lists; it could be run per-file.
  But it costs ~0.0 s, so scoping buys nothing measurable while
  adding a new failure mode. **Recommendation: always run the checks
  whole.** Their cache key already covers their inputs, so a repeat
  run is a cache hit anyway.

### 9.1 Safe-resolution rules (using Phase 2 statuses)

A finding may be marked `resolved` only when **every** scanner that
could have produced it completed with status `ok` **and** its scope
covered the finding's asset:

| Situation | Correct behaviour |
|---|---|
| Full scan, all requested scanners `ok`, finding absent | May resolve |
| Any scanner `failed` / `timeout` / `invalid_output` / `unavailable` | That scanner's findings never resolve; other scanners' findings resolve only if *their* scanner was `ok` **and** the finding's `sources` list (see §3) does not include the failed scanner |
| Scanner `not_applicable` (OSV, no lockfile) | Its findings never resolve — coverage was lost, not completed |
| Scoped Semgrep run, finding's asset outside the target set | Never resolves (out of scope) |
| Scanner skipped via `--scanners` filter | Its findings never resolve (no coverage this run) |
| Cache hit for a scanner | Counts as `ok` coverage — the key proves inputs identical |
| Change set uncertain / no baseline / corrupt metadata | Full scan (see §8.2); no resolution from a partial picture |
| No previous assessment | Establish baseline; resolve nothing, invent no history |

A scanner reporting zero findings is not itself evidence of success —
the `status` field is the evidence, and only `ok` counts.

### 9.2 How change detection works WITH the Phase 3 cache (not instead of it)

The two layers answer different questions and must stay separate:

- **Cache:** "can this scanner's previous result be reused?" —
  answered per scanner by key equality.
- **Change detection:** "what changed, what scope is covered, and
  what may be resolved?" — answered per file by the snapshot diff,
  and used for Semgrep scoping and for resolution eligibility.

Composition: change detection never skips a scanner (that is the
cache's job, via key match); the cache never resolves a finding
(that is history's job, via coverage). A "full" scan with all cache
hits is still a full scan for resolution purposes, because every
scanner's key match proves its inputs are unchanged. A scoped Semgrep
run must still go through the cache wrapper (its scoped key is a
*different* key — see below).

**Subtlety, now decided (D6):** a scoped Semgrep run cannot reuse
the full-run cache key (its inputs differ — target list is part of the
input). **Scoped Semgrep results are not cached in Phase 4** — cache
only whole-tree runs (the existing behaviour), and let scoped runs be
uncached executions. This keeps the cache semantics exactly as
validated in Phase 3. Caching scoped results is a follow-up, not a
Phase 4 requirement. A scoped run still goes through the cache
wrapper for its *lookup* path only in the sense that a whole-tree
cache hit makes the scoped run unnecessary (inputs unchanged → the
whole-tree result is reused); it never *stores* a scoped result.

---

## 10. Backward compatibility and migration strategy

### CLI / assessment JSON

- All new assessment fields are additive (§5.1); `summary.total`
  keeps its current meaning (observed findings only — the `resolved`
  array is separate and uncounted), so the 54/0 baselines and every
  existing consumer are unaffected.
- Old assessment JSONs load unchanged: missing `project_id` is
  derived from the `project` path; missing `lifecycle` defaults to
  `"existing"`; missing `sources` defaults to `[source_scanner]`;
  missing `first_seen` is taken as the assessment's `created_at`.
- `save_assessment` must reconcile `first_seen`/`last_seen` against
  `history.json` *before* writing (that is the entire point), and
  must write `history.json` + `state.json` atomically with the
  assessment (assessment first, then history/state, all with
  temp-file + rename; a crash between them is repaired on the next
  run by re-deriving from the newest assessment — document this
  repair path in implementation).
- **First-scan backfill (DECIDED, correction B).** The first Phase 4
  scan on a project with existing assessment JSONs but no
  `history.json`/`state.json` MUST backfill history from those files
  before applying the transition rules: read every assessment JSON in
  `<project>/.vulnora/assessments/`, group findings by id, and for
  each id set `first_seen` = min `created_at` across the assessments
  containing it, `last_seen` = max `created_at`, `lifecycle =
  "existing"`, `disposition = "open"`, `sources` from the newest
  record (defaulting to `[source_scanner]` where absent). The
  vulnerable fixture's existing 54 findings must therefore appear as
  `existing` on the first Phase 4 scan — never as `new` merely
  because `history.json` did not exist before Phase 4. Pre-Phase-4
  timestamps are historical approximations (the assessment
  `created_at` is the scan time, not the finding's true first
  observation) and must be documented as such wherever surfaced.
  **Missing vs corrupt are different cases (final clarification
  2, §5.2):** the paragraph above is the *missing*-history case.
  When `history.json` is *corrupt* (checksum mismatch or unparseable
  JSON), backfill still runs as the recovery path, but the rebuild
  is marked `recovery_state = "recovered-partial"`, dispositions are
  recovered from the latest valid assessment snapshot where possible,
  unrecoverable dispositions become `"unknown"` with
  `disposition_unrecoverable: true`, the corrupt file is preserved as
  `history.json.corrupt.<iso-timestamp>`, and the assessment carries
  a `history_recovery` object with a visible warning. A corrupt
  history must never be silently initialized to all-`open` and
  presented as fully trustworthy.

### Server / SQLite

- Migration scheme as in §5.4 (new `schema_version` table,
  idempotent guarded `ALTER`s, no destructive statements).
- Backfill from existing rows only; no re-scanning required.
  Server-side backfill mirrors correction B: `finding_history` is
  built from existing `findings` rows grouped by finding id, with
  `first_seen` = min `created_at` and `last_seen` = max `created_at`
  (approximations for pre-Phase-4 data, documented as such).
- **DECIDED (D4) — mirror-on-import.** CLI owns history; the server
  maintains a queryable projection of imported assessment history.
  Concretely: `save_assessment` (server) upserts `finding_history`
  from the imported assessment's findings + `resolved` array.
  **Imports must be idempotent** (re-importing the same assessment
  id is a no-op for history — same `last_assessment_id` and
  `updated_at` produce no change) **and out-of-order-safe** (an
  import whose `created_at` / `updated_at` is older than the stored
  record's never overwrites lifecycle, `last_seen`, or disposition —
  see §14g). **SQLite is updated only from the authoritative
  history state (final clarification 3):** an import reads
  `history.json` under the history lock, merges the imported
  assessment into the authoritative state by
  `disposition_updated_at` / `updated_at` / `last_assessment_id`
  ordering (last-write-wins only when the incoming record is
  strictly newer), and only then writes the merged authoritative
  state into SQLite — never by copying an embedded `status` from
  the imported assessment JSON directly. An older assessment
  imported after a newer disposition update therefore changes
  nothing. **A crash between the authoritative JSON write and the
  SQLite update is detectable and repairable:** the projection
  records `history_checksum` (the checksum of `history.json` at the
  last successful projection update); the consistency check
  (§7.3, §14g) compares it against the current checksum and repairs
  by re-deriving SQLite from `history.json`. Dashboard scans flow
  through the CLI, so they carry history automatically. Direct CLI
  scans that are never imported remain invisible to the dashboard —
  the same limitation as today, now documented rather than fixed.
  Full unification (server reading `.vulnora/history.json` directly)
  is deferred: it is possible on this loopback-only prototype (same
  machine), but it couples the server to the CLI's file layout and to
  `_check_target` path confinement, and it is not needed to satisfy
  any Phase 4 acceptance criterion. **No destructive database
  migrations** — ever (§5.4, §14g).

### The disposition bridge (DECIDED, D5 — see §7.3)

The earlier draft's failure mode — SQLite updated, `history.json`
failed, API still returning success — is **rejected**. The decided
design: `.vulnora/history.json` is authoritative for disposition;
the PATCH endpoint validates the project path (`_check_target`) and
identity (§6) before acquiring the stable
`<project>/.vulnora/history.lock`, writes `history.json` first
(atomic, under that lock), and only on success updates SQLite and
returns 200; on authoritative write failure it returns an explicit
5xx with the disposition unchanged and SQLite untouched. Divergence
is detected by the import-time comparison and by `GET
/api/projects/{project_id}/history-consistency` (including a
`history_checksum` comparison, so a crash between the two writes is
detectable), and repaired by re-deriving SQLite from `history.json`
(history.json always wins). A PATCH on a finding with disposition
`"unknown"` returns 409 until the operator re-sets it via
`vulnora history acknowledge-recovery`. Full specification in §7.3
and §14d/§14g.

---

## 11. Risks and unresolved architectural questions

1. **Line-drift identity (§3, §7.2). DECIDED (D2): no automatic
   linking.** The fingerprint's line component makes identity fragile
   under ordinary edits, and the residual risk is now the opposite
   of the one the audit originally feared: ordinary edits that shift
   lines will produce false-new / false-resolved pairs (the old ID
   resolves, the new ID appears as `new`). This noise is **accepted
   deliberately** — correct security history is more important than
   reducing it. What is eliminated by D2 is the mis-merge risk: two
   distinct findings in one file (e.g. different secrets matching
   the same rule) can no longer be silently merged, and no
   `first_seen` or disposition is ever transferred on an uncertain
   match. The finding itself is always still reported; only its
   history linkage is conservative. `possible_previous_id` metadata
   exists for human investigation and must never drive automation.
2. **Rename ambiguity.** Identical-content files defeat hash-based
   rename detection. Mitigated by the ambiguity rule (§8.1).
3. **Dual-history divergence (A4).** CLI `history.json` vs server
   `finding_history` can diverge if assessments are imported
   out-of-order or if dispositions are set via the API (see §10).
   **Mitigation, DECIDED (D5, §7.3):** `history.json` is
   authoritative; the PATCH endpoint writes it first and returns 5xx
   without touching SQLite if that write fails; imports are
   idempotent and out-of-order-safe (`updated_at` /
   `last_assessment_id` ordering); divergence is detected by the
   import-time comparison and `GET
   /api/projects/{project_id}/history-consistency`, and repaired by
   re-deriving SQLite from `history.json`. Residual risk: a crash
   between the authoritative write and the SQLite update leaves the
   projection stale (never wrong in the authoritative store) until
   the next import or consistency check repairs it — and that
   staleness is now **detectable** via the projection's recorded
   `history_checksum` (final clarification 3, §14d/§14g); and a
   concurrent scan + PATCH on the same project relies on the stable
   `<project>/.vulnora/history.lock` discipline in both writers
   (final clarification 1, §5.2) — covered by the concurrent-writer
   tests (§14i).
4. **History file growth.** Resolved findings are retained forever;
   the file grows linearly with distinct findings. No pruning in
   Phase 4; note it and add retention later. (For scale: the
   vulnerable fixture would add ~54 records per *distinct* finding
   ever seen — trivial. A large monorepo over a year is the case
   that needs a retention policy.)
5. **Assessment pile growth.** 65 assessments / 4.8 MB in the
   vulnerable fixture already, with no pruning. Phase 4 makes old
   snapshots less necessary (history carries the timeline) but does
   not prune them. Recommend an explicit non-decision: keep
   accumulating in Phase 4; propose pruning as Phase 10 hygiene.
6. **Scoped Semgrep correctness depends on the rule-pack audit
   (DECIDED, D6 — conditional).** If the pack contains (or later
   gains) a cross-file rule, scoped runs silently lose coverage.
   Mitigation: scoped Semgrep is gated on a documented file-locality
   audit of the complete Vulnora-owned rule pack (§14f); any rule
   whose coverage cannot be established forces a full Semgrep scan;
   a pack change (hash) invalidates the audit and forces a full scan
   until re-audited; scoped results are never cached and never
   resolve findings outside the target set.
7. **Cache-hit-as-coverage (§9.1).** Resolution on a cache hit is
   sound only because the key proves inputs identical. The one gap:
   OSV TTL expiry is handled (invalidated → runs), but a *Trivy DB*
   whose metadata is unreadable is uncached (runs) — both safe
   directions. No gap found; note it as reviewed, not as a risk.
8. **`--scanners` partial runs and resolution.** A user running
   `--scanners gitleaks` gets an assessment with only Gitleaks
   coverage; history must record per-scanner coverage for that run
   (it does — `scanner_status` is already in every assessment) and
   must not resolve anything outside Gitleaks' scope. Implementation
   must thread the `wanted` set into the resolution step.
9. **Fingerprint collision.** 16 hex chars = 64 bits; negligible for
   this scale. Not a risk.
10. **The `status`/`lifecycle` naming collision.** `status` is used
    for human disposition (Finding), scanner status
    (`scanner_status`), and HTTP status. The report and dashboard
    must label them distinctly; a future rename of the human field
    to `disposition` on the model (keeping `status` as a deprecated
    alias) is a Phase 5 cleanup, not Phase 4.
11. **First-scan semantics (DECIDED, correction B).** The backfill
    is now a specified implementation step (§10, §14c): the first
    Phase 4 scan reads existing assessment JSONs, groups by finding
    id, and sets `first_seen` = min `created_at`, `last_seen` = max
    `created_at`, `lifecycle = "existing"`. Residual risk: those
    timestamps are historical approximations — `created_at` is the
    scan time, not the finding's true first observation — so ages
    reconstructed from pre-Phase-4 data are lower bounds, not exact.
    Mitigation: document the approximation wherever the values are
    surfaced; never present a backfilled `first_seen` as a
    precisely-known observation time.
12. **Unverified:** the Semgrep rule pack's file-locality (not yet
    audited — implementation checklist item, and a D6 gate, §14f);
    dashboard filtering behaviour for `false-positive` findings (no
    UI exists, so there is nothing to verify — Phase 8 will define
    it); performance of the per-file snapshot on very large trees
    (hashing cost equals the Phase 3 tree hash, already measured
    ~0.6 s cold on fixtures; large-repo behaviour is unmeasured).
13. **`history.json` / `state.json` corruption on crash (DECIDED,
    D7; recovery refined by final clarification 2).** A crash
    mid-write could leave a torn file. Mitigation: atomic temp-file
    + `os.replace` writes, the stable `history.lock` for the whole
    read-modify-write cycle, checksum verification on read, and the
    safe-recovery path — preserve the corrupt file as
    `history.json.corrupt.<iso-timestamp>`, rebuild via backfill,
    mark the result `recovery_state = "recovered-partial"` with a
    visible warning, preserve recoverable dispositions from the
    latest valid assessment snapshots, and mark unrecoverable
    dispositions `"unknown"` with `disposition_unrecoverable: true`
    — never silently resolve findings and never silently reset a
    disposition to `open` (§5.2, §14a). Concurrent-writer and
    corrupt-recovery tests are mandatory (§14i). Residual risk: a
    finding present only in the corrupt file and in no assessment
    snapshot cannot be rebuilt; its loss is recorded as a count in
    `history_recovery` and the preserved corrupt file is the only
    route to manual recovery.
14. **Project move/copy splits history (DECIDED, D1).** A moved or
    copied project starts a new identity; dispositions recorded only
    in the old `history.json` do not transfer, and the server keeps
    the old identity orphaned. This is documented behaviour, not a
    bug — but a user who moves a project and finds their triage work
    "gone" will experience it as data loss. Mitigation: the
    mismatch warning on scan, docs, and the deferred explicit
    adoption mechanism for a future phase (§6). Owner: user (future
    phase decision).
15. **Stale lock file after a killed process (final clarification
    1).** `<project>/.vulnora/history.lock` persists on disk after
    the process that created it dies, which could look like a stuck
    lock. It is not one: `flock` is released by the kernel on
    process death, so the file's existence never blocks a later
    writer. Mitigation: document that the lock is the `flock`, not
    the file; never delete the lock file to "fix" a stuck lock
    (deleting it while another process holds the `flock` on the old
    inode would *create* the two-inode hazard the stable lock file
    exists to prevent). Lock-file creation itself is race-free
    (`open(path, "a+")` converges on one inode, §5.2).
16. **`"unknown"` disposition UX (final clarification 2).** A
    finding whose disposition was lost to corrupt history is visible
    in the CLI and in assessments as `"unknown"`, and PATCH refuses
    it (409) until an operator explicitly re-sets it. Until Phase 8
    gives the dashboard a way to surface and acknowledge these, a
    user who never reads the CLI warning could leave findings in
    `"unknown"` indefinitely — triage state that looks unresolved
    but is really unrecovered. Mitigation: the recovery warning is
    emitted in CLI output, in the assessment JSON
    (`history_recovery`), and in the server import path, so every
    surface that shows the finding also shows the limitation; the
    `vulnora history acknowledge-recovery` command is the defined
    path out. Owner: implementer (surfacing) / user (Phase 8 UI).

---

## 12. Dual assessment modes — future extensibility (not Phase 4 scope)

Vulnora will eventually support two assessment modes: (1) Repository
Security Auditing — the current mode, scanning local or connected
source repositories with Gitleaks, Semgrep, Trivy, OSV and the custom
checks; (2) Live Website Security Assessment — assessing already
deployed websites from their public URL without source code (e.g. a
Next.js app deployed on Vercel). The second mode is a dedicated
future roadmap milestone. **Nothing in this section authorizes it:**
no live website scanning, no DAST tools, and no future-phase features
are added in Phase 4. The point of this section is only that Phase 4
must not paint the design into a repository-only corner.

**What Phase 4 already gets right for two modes.** The core history
machinery is mode-agnostic by construction: a finding lifecycle
transition (§7) is a pure function of (previous history record, this
run's observed IDs, per-source coverage) — it never mentions files,
Git, or paths. The finding fingerprint (§3) is `sha256(rule|asset|line)`,
and `asset` is an opaque string: for a website finding it would be a
URL, endpoint, or route instead of a repo-relative file path, with no
change to the fingerprint function or the history store shape.
`Evidence` already carries `file`/`line`/`excerpt` as optional,
human-readable fields; a website finding would carry URL/endpoint/HTTP
evidence there, or in new optional fields, without disturbing existing
consumers. The assessment JSON is additive (§5.1), so the mode
distinction rides on a single new field rather than a redesign.

**What Phase 4 changes to keep the door open (small, all additive).**
(1) `assessment_type` (`"repository"` | `"website"`, default
`"repository"`) is added to the assessment JSON (§5.1), to
`history.json` (§5.2), and to the server's `projects` and
`assessments` tables (§5.4). Old assessments read as `"repository"`.
(2) The project-id hash is namespaced by mode (§6):
`vulnora-project-v1|repository|<path>` today, and
`vulnora-project-v1|website|<normalized origin URL>` later — the two
namespaces can never collide. (3) `state.json` is explicitly
repository-mode state (§5.3): per-file hashes have no meaning for a
website, which will need its own baseline (endpoint/route inventory,
deployment metadata) when that milestone arrives.

**What must stay separate.** Repository-specific incremental logic —
`state.py` change detection (§8), Semgrep scoping (§9), the Phase 3
cache keys — lives in repository-mode modules and must never be
imported by website-mode code. Website-scan scheduling and coverage
logic will be its own module with its own coverage notion (which
endpoints/routes were actually probed, and how completely), because
"coverage" for a live site is not a file set. The safe-resolution
rules (§9.1) already express coverage per *source*, not per file, so
the same rules apply once a website check reports its coverage in
the same `scanner_status` vocabulary (`ok` / `failed` / `timeout` /
`invalid_output` / `unavailable` / `not_applicable`).

**What Phase 4 deliberately does not decide.** The website finding
taxonomy (which check IDs, severities, and CWE mappings apply to
live-site findings), the URL normalization rules for website project
identity (trailing slashes, ports, redirects, staging vs production
origins), and whether a website project and a repository project for
the same application are one project or two — these are decisions
for the website milestone, not Phase 4. The design above keeps all
three decidable later without a migration of Phase 4 data: the
`assessment_type` field and the namespaced identity scheme are the
only load-bearing choices, and both are additive.

**Net effect on Phase 4 scope: zero.** No new scanners, no new
endpoints, no DAST, no website code. The only cost is the
`assessment_type` field and the `|repository|` namespace segment —
both invisible to existing consumers.

---

## 13. Decisions — all DECIDED by the user (2026-11-30)

All eight decisions are taken. The audit's earlier recommendations are
superseded where they differ — in particular the D2 bounded-linking
recommendation (§7.2) is withdrawn, and the D5 bridge design is
replaced by the authoritative-store design (§7.3). Nothing in this
table is still open. The implementation specification in §14 is built
on exactly these decisions.

| # | Decision | Status | Decided outcome |
|---|---|---|---|
| D1 | Project identity | **DECIDED** | Deterministic path hash, namespaced by assessment type: `sha256("vulnora-project-v1\|repository\|" + resolved_absolute_path)` (§6). Different paths are different identities; never silently merge histories from different paths; a moved project must not automatically have its server-side identity rebound; do not automatically rebind copied `history.json` data to a new identity; document the move/copy limitation; leave an explicit project adoption mechanism for a future phase. |
| D2 | Line-drift linking | **DECIDED** | **Do NOT automatically link findings using only `(rule_id, asset)` in Phase 4.** The heuristic could incorrectly merge two distinct findings in the same file, particularly different secrets matching the same rule. Keep the existing fingerprint as the authoritative identity. A line-shifted finding may be recorded as a possible relationship (`possible_previous_id`) for investigation only — do not merge its identity automatically, do not transfer `first_seen` automatically, do not transfer human disposition automatically, do not suppress the old finding's resolution or the new finding's detection based on an uncertain match. Correct security history is more important than reducing false-new / false-resolved noise. (§7.2, §14c) |
| D3 | Resolved findings in assessment JSON | **DECIDED** | Keep a separate `resolved` array. `summary.total` continues to count currently observed findings only. Resolved findings remain in historical storage and are not deleted. (§5.1, §14a) |
| D4 | Server integration | **DECIDED** | Mirror-on-import. The CLI remains the primary history source; the server maintains a queryable projection of imported assessment history. Imports idempotent; out-of-order imports handled safely; no destructive database migrations. (§10, §14g) |
| D5 | Human disposition write path | **DECIDED** | Add the PATCH endpoint and the history bridge, subject to stronger consistency guarantees (§7.3, §14d): `.vulnora/history.json` is authoritative for disposition; the endpoint validates the project path (`_check_target`) and identity, acquires the stable `history.lock`, writes it first (atomic, under that lock) and only on success updates SQLite and returns 200; on authoritative write failure it returns an explicit 5xx with the disposition unchanged; reconciliation via import-time comparison and `GET /api/projects/{project_id}/history-consistency` (including a `history_checksum` comparison, so a crash between the two writes is detectable), repaired by re-deriving SQLite from `history.json`; disposition is project-level (keyed by `project_id` + `finding_id`), so a status change is visible in older and newer assessment views alike; scans never overwrite human-set dispositions; a PATCH on an unrecoverable (`"unknown"`) disposition returns 409 until explicitly re-acknowledged. **The API must not report a successful status update if the authoritative update failed.** |
| D6 | Scoped Semgrep | **DECIDED — conditional** | Implement scoped Semgrep **only if** the complete Vulnora-owned rule pack passes a documented file-locality audit (§14f). If any rule depends on cross-file context or its coverage cannot be established, use a full Semgrep scan. Scoped results must not reuse the full-scan cache key; do not cache scoped Semgrep results in Phase 4; findings outside the scoped target set must never be marked resolved; full-scan fallback must always be available. Gitleaks, Trivy and OSV remain full-run-or-cache-hit; Vulnora custom checks continue running in full mode. (§9, §14f) |
| D7 | History storage | **DECIDED** | JSON history store at `.vulnora/history.json`. Requires: atomic writes, locking via the stable `.vulnora/history.lock` file (final clarification 1 — locking `history.json` itself is forbidden), format versioning, corruption detection (checksum), safe recovery with explicit `"unknown"` dispositions (final clarification 2), concurrent writer tests. (§5.2, §14a, §14i) |
| D8 | Assessment retention | **DECIDED** | Keep accumulating assessment snapshots during Phase 4. No automatic pruning. (§2, §14h) |

**Final design clarifications (2026-11-30, also decided, incorporated;
D1–D8 are not re-opened):**
**C1 — Stable lock file.** A separate, stable
`<project>/.vulnora/history.lock` file is mandated for ALL history
read-modify-write operations (CLI scan, PATCH, backfill,
reconciliation, import-time upsert), through one discipline,
`acquire_history_lock(project_root)`. Locking `history.json` itself
is forbidden — atomic replacement with `os.replace` changes the
underlying inode and can undermine mutual exclusion (§5.2, §7.3,
§14a, §14d, §14g, §14i). **C2 — Corrupt-history recovery and
disposition preservation.** Missing `history.json` ⇒ normal
first-scan backfill; corrupt/checksum-invalid `history.json` ⇒
preserve the corrupt file as `history.json.corrupt.<iso-timestamp>`,
rebuild from assessment snapshots, mark the result
`recovery_state = "recovered-partial"` with a visible warning, preserve
recoverable dispositions from the latest valid snapshots, and mark
unrecoverable dispositions `"unknown"` with
`disposition_unrecoverable: true` — never silently initialize them to
`open` and never present recovered history as fully trustworthy. An
`"unknown"` disposition cannot be silently overwritten by a scan or
PATCH (PATCH returns 409 `disposition_unrecoverable`); it is re-set
only by the explicit `vulnora history acknowledge-recovery` CLI
operation, which never deletes the preserved corrupt file (§5.2,
§7.3, §7.4, §10, §14a, §14c, §14d, §14i). **C3 — PATCH/import
concurrency and path validation.** PATCH validates the project path
(`_check_target`) and the recomputed `project_id` before acquiring
the stable lock and touching history; imports never let an older
assessment overwrite a newer disposition; SQLite is updated only
from the authoritative history state, never from a stale embedded
assessment disposition; a crash between the authoritative JSON write
and the SQLite update is detectable via the projection's recorded
`history_checksum` and repairable by re-derivation (§7.3, §10,
§14d, §14g, §14i).
**A.** `sources: list[str]` on `Finding`, populated by `dedupe()`,
surviving Pydantic validation and Phase 3 cache round-trips (§5.1,
§14a). **B.** First Phase 4 scan backfills history from existing
assessment JSONs; the 54 vulnerable-fixture findings appear as
`existing`, never as `new` for lack of `history.json`; pre-Phase-4
timestamps are documented historical approximations (§10, §14c).
**C.** Disposition is project-level, keyed by `(project_id,
finding_id)`; a status change is consistent across older and newer
assessment views; lifecycle stays separate from disposition (§7.3,
§7.4, §14d). **D.** Strict safe-resolution rules preserved (§9.1,
§14e). **E.** Additive `assessment_type` field and namespaced
project identity kept; no website scanning, DAST, website state files
or endpoints in Phase 4; repository state/incremental logic stays
separate from future website logic (§12, §14a).

No implementation file has been modified. The only commit made was the
Stage 0 sync commit `fc1b17f` on local `main`. The audit report file
itself (`PLAN-PHASE4-AUDIT.md`) is untracked and uncommitted.

---

## 14. Final implementation specification (approved design)

This section is the implementable specification for Phase 4 Stages
2–9. It is built entirely on the decisions in §13 (D1–D8, corrections
A–E). Where it restates an earlier section, this section governs. No
implementation work is authorized by this document — implementation
still awaits the user's explicit approval of this revised design.

### 14a. Final schema

**Assessment JSON — additive top-level fields** (all new fields
optional on read; written on every Phase 4 scan):

| Field | Type | Notes |
|---|---|---|
| `project_id` | string | §6 formula. Derived from `project` path for old assessments. |
| `assessment_type` | `"repository"` \| `"website"` | Default `"repository"`. Always `"repository"` in Phase 4. |
| `previous_assessment_id` | string \| null | Null on first scan / after backfill. |
| `scan_mode` | `"full"` \| `"incremental"` | What this run actually did. A run that fell back to full (§8.2) records `"full"` with `fallback_reason` set. |
| `change_summary` | object | `{added, modified, deleted, renamed, scanners_invalidated, fallback_full_scan, fallback_reason}` — repo-relative paths; `renamed` is `[[old, new], ...]`. |
| `lifecycle_summary` | object | `{new, existing, resolved, reappeared, coverage_gap}` — counts of findings in each automated state this run. |
| `resolved` | list[Finding] | Findings resolved by this run. NOT counted in `summary.total`. Same Finding shape, `lifecycle="resolved"`. Never deleted from history. |
| `history_recovery` | object \| null | Non-null only when this run recovered from corrupt `history.json` (§5.2, §14c): `{recovery_state: "recovered-partial", recovered_from, unrecoverable_dispositions: [...], unrecovered_findings: <n>, warning: "<human-readable limitation>"}`. A recovered history is never presented as fully trustworthy. |
| `scanner_status` | object (existing) | Unchanged Phase 2 shape; now also the coverage record the resolution step reads (§14e). |
| `cache` | object (existing) | Unchanged Phase 3 shape. |
| `summary.total` | integer (existing) | Observed findings only. The `resolved` array is never counted. |

**Finding — model fields** (all new fields declared as Pydantic v2
model fields with defaults, so they survive `model_validate` and
Phase 3 cache round-trips — correction A):

| Field | Type | Default | Notes |
|---|---|---|---|
| `status` | string | `"open"` | Existing. Human disposition: `open \| acknowledged \| false-positive \| resolved`. Written by humans only, via the PATCH endpoint (§14d) or the `vulnora history acknowledge-recovery` command (§14d). A scan never writes it. |
| `lifecycle` | string | `"existing"` | Automated state: `new \| existing \| resolved \| reappeared`. Written by the scan from history + coverage (§14c). |
| `disposition` | string | `"open"` | Mirror of `status`, carried for history/assessment readability. Same value domain as `status`, **plus `"unknown"`** — the explicit corrupt-recovery state (§5.2, §14c): a disposition lost to corrupt history that could not be recovered from assessment snapshots. `"unknown"` is never a human-set value and never a PATCH input. The two must never diverge — `disposition` is set from the history record at the same moment `status` is. (A future rename of the human field to `disposition` is Phase 5 cleanup, not Phase 4.) |
| `disposition_unrecoverable` | bool | `false` | `true` only when the disposition was lost to corrupt history and could not be recovered (§5.2). A scan or PATCH must never silently overwrite such a finding's disposition; PATCH returns 409 `disposition_unrecoverable` until the operator re-sets it via `vulnora history acknowledge-recovery`. |
| `sources` | list[str] | `[]` | Contributing scanners, populated by `dedupe()` as the sorted union of merged findings' `source_scanner` values; unmerged findings get `[source_scanner]`. Required for safe resolution (§14e). |
| `possible_previous_id` | string \| null | `null` | Investigation-only metadata (D2). Never read for identity, `first_seen`, disposition, or resolution. |
| `first_seen` / `last_seen` | string | scan time | Reconciled against history, never re-minted (§14c). |

**`history.json`** — one file per project at
`<project>/.vulnora/history.json` (§5.2): `{format_version: 1,
project_id, assessment_type: "repository", updated_at,
updated_by_assessment, checksum, recovery_state: "ok|recovered-partial",
recovery_warning, unrecoverable_dispositions: [...],
recovery_acknowledgements: [...], findings: {<finding-id>:
{first_seen, last_seen, lifecycle, disposition,
disposition_unrecoverable, disposition_updated_at, last_assessment_id,
resolved_at, reappeared_count, coverage_gap, possible_previous_id, scanner,
sources, rule_id, asset, severity, title}}}`. `checksum` is the
SHA-256 of the canonical JSON of the `findings` object. D7
requirements (§5.2) as refined by final clarifications 1–2: atomic
temp-file + `os.replace` writes; **the stable
`<project>/.vulnora/history.lock` for every read-modify-write cycle**
(`acquire_history_lock(project_root)`; locking `history.json` itself
is forbidden — `os.replace` changes its inode); format-version check
(unknown higher version → refuse to write, fail closed); checksum
verification on read; corrupt-history recovery (preserve the corrupt
file as `history.json.corrupt.<iso-timestamp>`, rebuild via backfill,
`recovery_state = "recovered-partial"` with a visible warning,
recoverable dispositions restored from the latest valid snapshots,
unrecoverable dispositions `"unknown"` with
`disposition_unrecoverable: true`, never silently resolved or reset
to `open`); concurrent-writer tests.

**`state.json`** — one file per project at
`<project>/.vulnora/state.json` (§5.3): `{format_version,
project_id, assessment_type: "repository", assessment_id,
created_at, checksum, files: {rel_path: sha256}, lockfiles_hash,
rules_hash, versions, trivy_db, discovery_fingerprint}`.
Repository-mode only. Same D7 discipline as `history.json`, written
under the same stable `history.lock` during the scan's history-update
step. Written after every successful scan; a corrupt or missing file
triggers the full-scan fallback (§8.2).

**Server tables** (migrations in §14g):

- `projects (id TEXT PRIMARY KEY, assessment_type TEXT DEFAULT
  'repository', path TEXT UNIQUE, name TEXT, first_seen TEXT,
  created_at TEXT)` — new. `path` is the repo path (repository
  mode); a future website project holds its normalized origin URL.
- `finding_history (project_id TEXT, finding_id TEXT, first_seen
  TEXT, last_seen TEXT, lifecycle TEXT, disposition TEXT,
  disposition_updated_at TEXT, disposition_unrecoverable INTEGER
  DEFAULT 0, last_assessment_id TEXT, resolved_at TEXT,
  reappeared_count INTEGER, updated_at TEXT, history_checksum TEXT,
  data_json TEXT, PRIMARY KEY (project_id, finding_id))` — new.
  `data_json` carries the full history record (`sources`,
  `possible_previous_id`). `history_checksum` records the checksum
  of `history.json` at the last successful projection update, so a
  crash between the authoritative write and the SQLite update is
  detectable (§14d, §14g).
- `assessments` gains `project_id TEXT`, `assessment_type TEXT
  DEFAULT 'repository'`, `scan_mode TEXT`, `previous_assessment_id
  TEXT` (all nullable).
- `findings` gains `lifecycle TEXT` (nullable; existing rows read as
  `"existing"`).
- `schema_version (version INTEGER PRIMARY KEY, applied_at TEXT)` —
  new; one row per applied migration.

### 14b. Project and finding identity

**Project identity (D1):**
`project_id = sha256("vulnora-project-v1|repository|" +
<resolved absolute project path>)`, where the path is
`Path.resolve()`d (symlinks resolved, existing `discover()`
convention). The `repository` namespace segment is part of the hash
input. A future website project uses
`sha256("vulnora-project-v1|website|" + <normalized origin URL>)`.

**Rules:** different paths are different identities — never merge
histories across paths. A moved project does not get its server-side
identity rebound automatically. A `history.json` / `state.json`
whose stored `project_id` differs from the computed one is not used,
not rewritten, and not deleted; the scan logs a visible warning
naming both identities and proceeds as a first scan for the new
identity (full scan + backfill from local assessment JSONs). An
explicit adoption mechanism is a future phase, not Phase 4 (§6).

**Finding identity:** unchanged from the prototype —
`Finding.fingerprint` = `sha256(f"{rule_id}|{asset}|{line or ''}")
[:16]`; `source_scanner` is accepted and ignored by design
(scanner-independent, so Trivy+OSV merge). The fingerprint is the
authoritative identity (D2). No cross-rule grouping in Phase 4
(that is Phase 5). `sources` (correction A) records every
contributing scanner so resolution can be decided per scanner
(§14e).

**Assessment identity:** unchanged — `uuid.uuid4().hex[:12]` per
run. New: `previous_assessment_id` links a run to the assessment it
was compared against (null on first scan / after backfill).

### 14c. Lifecycle transitions

Computed in `save_assessment` time, after `dedupe()`, before
writing the assessment, against `.vulnora/history.json` under the
stable `<project>/.vulnora/history.lock`
(`acquire_history_lock(project_root)`, §5.2). The transition function
takes (previous history record,
this run's observed IDs, per-scanner coverage) and is deterministic
and auditable — the assessment records `previous_assessment_id`,
`scan_mode`, and `change_summary`, so any transition can be replayed.

| # | Previous state | This run | Coverage | Result |
|---|---|---|---|---|
| 1 | ID not in history | Observed | — | `lifecycle=new`, `first_seen=last_seen=now`, `disposition=open`, `last_assessment_id=<this run>` |
| 2 | ID in history, lifecycle `new`/`existing` | Observed | — | `lifecycle=existing`, `first_seen` preserved verbatim, `last_seen=now`, `disposition` re-applied from history — except a disposition of `"unknown"` (corrupt-history recovery, §5.2), which a scan never overwrites: it stays `"unknown"` with `disposition_unrecoverable: true` and the recovery warning is emitted |
| 3 | ID in history, lifecycle `resolved` | Observed | — | `lifecycle=reappeared`, `first_seen` preserved, `last_seen=now`, `reappeared_count += 1`, `resolved_at` cleared, `disposition` re-applied (with the same `"unknown"` exception as rule 2). If disposition is `resolved` (manually resolved), set the `reappeared_despite_manual_resolution` flag in the assessment — surfaced for review, never silently flipped to `open`. |
| 4 | ID in history | NOT observed | Sufficient (§14e) | `lifecycle=resolved`, `last_seen` stays at last observation, `resolved_at=now`, retained in history, emitted in the assessment's `resolved` array. Never deleted. |
| 5 | ID in history | NOT observed | Insufficient (§14e) | No transition. Lifecycle stays as it was; record `coverage_gap=true` for that finding; it is NOT counted as resolved. |
| 6 | ID not in history | NOT observed | — | Impossible by construction (nothing to transition). |
| 7 | Line-shifted pair: old ID absent, new ID present, same `(rule_id, asset)`, different line | — | — | **D2: no linking.** Old ID follows rule 4 or 5 on its own merits; new ID follows rule 1. The new record MAY carry `possible_previous_id=<old id>` (investigation-only; recorded only when exactly one candidate exists). Nothing transfers: no identity merge, no `first_seen`, no disposition, no resolution suppression. |

**First-scan backfill (correction B).** Before the transition
rules run, if `history.json` does not exist, backfill from the
assessment JSONs in `<project>/.vulnora/assessments/`: group findings
by id across all files; per id, `first_seen` = min `created_at`,
`last_seen` = max `created_at`, `lifecycle = "existing"`,
`disposition = "open"`, `sources` from the newest record (default
`[source_scanner]`). The vulnerable fixture's 54 findings therefore
appear as `existing` on the first Phase 4 scan. Pre-Phase-4
timestamps are historical approximations (scan time, not true first
observation) and must be documented as such wherever surfaced.
Backfill is deterministic and must be covered by tests, including the
case of a project with existing assessments but no history file.
**Missing vs corrupt are different cases (final clarification 2,
§5.2):** the paragraph above is the *missing*-history case. If
`history.json` is *corrupt* (checksum mismatch or unparseable JSON),
the same backfill mechanics run as the recovery path, but with the
recovery state applied instead of a plain `"open"` default: the
corrupt file is preserved as
`history.json.corrupt.<iso-timestamp>`; dispositions are taken from
the latest valid assessment snapshot per finding where recoverable
(`acknowledged`, `false-positive`, and manually `resolved` alike);
findings whose disposition cannot be recovered get
`disposition = "unknown"` with `disposition_unrecoverable: true`
and are listed in `unrecoverable_dispositions`; the rebuilt history
is marked `recovery_state = "recovered-partial"` with a visible
warning, and the assessment carries a `history_recovery` object
(§5.1). A corrupt history is never silently initialized to
all-`open` and never presented as fully trustworthy.

### 14d. Human disposition ownership and consistency

**Authoritative store (D5):** `.vulnora/history.json` is authoritative
for human disposition. SQLite `finding_history` is a projection.
**SQLite is updated only from the authoritative history state, never
from a stale embedded assessment disposition** (final clarification
3): the disposition value embedded in an assessment JSON is a
scan-time snapshot, not a source of truth, and must never be copied
into `finding_history` on its own authority.

**Write path (PATCH) — numbered ordering, final clarification 3:**
`PATCH /api/assessments/{aid}/findings/{fid}/status`, body
`{status: acknowledged|false-positive|resolved|open}`. Validates id
formats (12-hex assessment id, 16-hex finding id) → 400 on invalid
input; 404 when the project or finding is unknown. On a valid
request, the steps below run **in this exact order**; steps 1–3 run
under the stable project lock, and no step that reads or writes
history runs outside it:

0. **Validate the project path and identity — before touching
   history.** The project is located from the assessment's stored
   `project` path. That path MUST pass the same path-confinement
   validation as `POST /api/scans` (`_check_target` in
   `server/app.py`: confined, no system directories, within the
   `VULNORA_SCAN_ROOTS` allowlist when set). A path that fails
   validation is refused with **403**
   `{error: "project_path_not_permitted"}`. The path MUST then
   resolve to a local directory whose recomputed `project_id` (§6
   formula, from the resolved path) equals the expected
   `project_id` from the assessment record; on mismatch the request
   is refused with **409** `{error: "project_identity_mismatch"}`
   and nothing is read or written. A missing project directory is
   an authoritative-store failure (see failure responses).
1. **Acquire the stable project lock** —
   `acquire_history_lock(project_root)` on
   `<project>/.vulnora/history.lock` (§5.2, final clarification 1)
   — **before** reading or modifying authoritative history. The
   lock is held for the whole sequence and released only after step
   3 (or the failure return). Locking `history.json` itself is
   forbidden.
2. **Write the authoritative store first:** read `history.json`
   under the lock (verifying its checksum; a corrupt file follows
   the §5.2 recovery path instead of this write — a PATCH never
   proceeds on corrupt history), then set `disposition` and
   `disposition_updated_at` for `(project_id, finding_id)`,
   atomically (temp file + `os.replace`).
3. **Only on success, update the projection:** upsert SQLite
   `finding_history` (disposition, `disposition_updated_at`,
   `updated_at`, and the new `history_checksum` — the checksum of
   `history.json` as just written, §14g) and update the stored
   finding row's `status` in the named assessment.
4. **Only on success of both, return 200** with the updated
   disposition and `disposition_updated_at`.

**Failure responses:** if the authoritative write fails (I/O error,
lock timeout, checksum mismatch, `project_id` mismatch under D1,
corrupt file, project directory absent), return **503**
`{error: "disposition_store_unavailable", detail: ...}`; do NOT
update SQLite; do NOT report success. The disposition is unchanged
everywhere. If step 3 fails after step 2 succeeded, still return
5xx and log the divergence — the authoritative store is correct and
the projection is repaired by §14g reconciliation, and the staleness
is **detectable** because the projection's recorded
`history_checksum` no longer matches `history.json`'s checksum.

**Unrecoverable dispositions (final clarification 2).** A PATCH on
a finding whose stored disposition is `"unknown"` MUST return **409**
`{error: "disposition_unrecoverable", detail: ...}` and change
nothing. `"unknown"` is not a valid PATCH input value. The finding's
disposition can only be re-set through the explicit recovery
acknowledgement operation: `vulnora history acknowledge-recovery
--project <path> --finding <finding-id> --status
<acknowledged|false-positive|resolved|open>` (one finding per
invocation; the primary and only Phase 4 mechanism — no API
equivalent in Phase 4). Under the history lock it sets the
disposition to the supplied value, clears
`disposition_unrecoverable`, removes the id from
`unrecoverable_dispositions`, appends a `recovery_acknowledgements`
entry (timestamp, actor, finding, action, corrupt-file name), and
updates the checksum. It clears `"unknown"` only for findings the
operator explicitly re-sets, never bulk-resets unrecoverable
dispositions, and never deletes the preserved corrupt file.

**Project-level semantics (correction C):** disposition is stored
once per `(project_id, finding_id)`. API/dashboard finding views
resolve disposition from `finding_history`, not from the disposition
embedded in an individual assessment JSON (that embedded value is
the value at scan time — an audit snapshot). A status change made
from one assessment is therefore visible in older and newer
assessment views alike. Scans mirror the project-level disposition
into each new assessment's findings at write time and never
overwrite it.

**Reconciliation:** import-time comparison of disposition values
(authoritative wins, mismatch logged); `GET
/api/projects/{project_id}/history-consistency` returns
`{consistent, mismatches: [{finding_id, field, history_value,
sqlite_value}]}` comparing `disposition`, `last_assessment_id`,
and `updated_at` per finding, **and** comparing the projection's
recorded `history_checksum` against the current checksum of
`history.json` — a mismatch proves a crash (or failure) between the
authoritative write and the SQLite update, even when every
per-finding value happens to look consistent; repair (via `POST` to
the same path or an import) re-derives SQLite rows from
`history.json` — history.json always wins, SQLite is never the
source of a repair. Out-of-order imports never overwrite a newer
disposition (§14g).

**CLI:** PATCH is the ordinary disposition write path; there is no
general CLI status-management command in Phase 4. The CLI's role is
read-only preservation of disposition during scans — plus the one
narrowly scoped exception, `vulnora history acknowledge-recovery`
(§5.2, above), which exists exclusively to explicitly recover an
unrecoverable `"unknown"` disposition after corrupt-history recovery
and refuses to operate on any other finding. It is a recovery
acknowledgement, not a general status command; all ordinary
disposition changes continue through PATCH.

### 14e. Safe resolution rules

A finding may be marked `resolved` only when **every** scanner in
its `sources` list completed with status `ok` **and** its scope
covered the finding's asset. The `status` field is the evidence —
a scanner reporting zero findings is not itself evidence of success;
only `ok` counts.

| Situation | Correct behaviour |
|---|---|
| Full scan, all requested scanners `ok`, finding absent | May resolve |
| Any scanner `failed` / `timeout` / `invalid_output` / `unavailable` | That scanner's findings never resolve; other scanners' findings resolve only if *their* scanner was `ok` **and** the finding's `sources` list does not include the failed scanner |
| Scanner `not_applicable` (OSV, no lockfile) | Its findings never resolve — coverage was lost, not completed. (Lockfile deleted ⇒ OSV `not_applicable` ⇒ old OSV findings kept with `coverage_gap=true`.) |
| Scoped Semgrep run, finding's asset outside the target set | Never resolves (out of scope) |
| Scanner skipped via `--scanners` filter | Its findings never resolve (no coverage this run). The `wanted` set is threaded into the resolution step. |
| Cache hit for a scanner | Counts as `ok` coverage **only** when its key proves the relevant scanner inputs are unchanged (exact Phase 3 key match; OSV subject to its 24 h TTL — an expired entry is invalidated and runs). |
| Change set uncertain / no baseline / corrupt metadata | Full scan (§8.2); no resolution from a partial picture |
| No previous assessment | Establish baseline (with backfill, §14c); resolve nothing, invent no history |
| Disposition is `false-positive` / `acknowledged` | Disposition is untouched by resolution. A `false-positive` finding that is absent with sufficient coverage still gets `lifecycle=resolved` (it is gone) while keeping disposition `false-positive` in history — the two axes are independent (§7). |

### 14f. Semgrep scope audit and fallback

**Gate (D6):** scoped Semgrep may be implemented only if the
complete Vulnora-owned rule pack passes a documented file-locality
audit. The audit is a gating checklist item in implementation, not
an assumption.

**What the audit must check for every rule in `rules/*.yaml`:**

1. The rule's patterns match within a single file (no
   `patterns`/`pattern-either` referencing another file, no
   `metavariable-regex` on cross-file data, no `mode: taint` with
   inter-file sources/sinks — Semgrep CE taint is intraprocedural,
   but the audit verifies rather than assumes).
2. The rule does not depend on project-level context (no
   `paths:`/`exclude` logic whose result changes when the target
   list changes; no rule whose match depends on files outside the
   target set).
3. The rule's `id` and the finding shape it produces (rule id,
   asset path, line) are identical between a scoped run and a
   full run on the same file set — verified by running both on the
   fixtures and diffing the Semgrep findings.
4. The audit is recorded as a signed-off checklist (rule id, verdict
   file-local / not-file-local, reviewer, date) in the repo
   (e.g. `rules/FILE-LOCALITY-AUDIT.md`), and the pack hash is
   recorded alongside it.

**Sign-off:** the audit must be completed and recorded before scoped
Semgrep is enabled; the implementer performs it and the user reviews
the checklist as part of the Phase 4 review. A pack change (any
`rules/*.yaml` content change — the cache already hashes the pack)
invalidates the audit: scoped runs are disabled until the audit is
re-run and re-recorded.

**Fallback triggers (any one forces a full Semgrep scan):** any rule
fails the audit or is unaudited; the pack hash differs from the
audited hash; the target list cannot be computed exactly (change
detection uncertain, §8.2); the scoped run itself errors. The
fallback is automatic and is recorded in the assessment
(`change_summary.fallback_full_scan=true`,
`fallback_reason="semgrep-scope-audit"` or equivalent).

**Scoped-run constraints (D6):** scoped results must not reuse the
full-scan cache key; scoped results are **not cached** in Phase 4;
findings outside the scoped target set never resolve (§14e);
Gitleaks, Trivy and OSV remain full-run-or-cache-hit; Vulnora custom
checks always run in full.

### 14g. Database migration and reconciliation

**Migration scheme (new — the server has none today).** A
`schema_version` table (`version INTEGER PRIMARY KEY, applied_at
TEXT`). Each migration is a numbered, idempotent step guarded by
`PRAGMA table_info` checks (e.g. "add column X only if absent",
"create table Y only if absent"). Migrations run on `connect()`
before any other statement, in version order, inside a transaction
per step. **No destructive statements ever** — no `DROP`, no
`DELETE` of user data, no column removal. A failed migration leaves
the database untouched for that step and surfaces the error; the
server refuses to start on a half-migrated schema rather than
serving from it.

**Migration steps for Phase 4** (in order): (1) create
`schema_version`; (2) create `projects`; (3) create
`finding_history`; (4) `assessments` — add `project_id`,
`assessment_type`, `scan_mode`, `previous_assessment_id`;
(5) `findings` — add `lifecycle`; (6) backfill `projects` from
existing assessments (`project_id` = §6 hash of the `project` path
in `data_json`, deduped by path; `assessment_type =
"repository"`); (7) backfill `finding_history` from existing
`findings` rows grouped by finding id (`first_seen` = min
`created_at`, `last_seen` = max `created_at`, approximations,
documented); (8) add `history_checksum TEXT` and
`disposition_unrecoverable INTEGER DEFAULT 0` to `finding_history`
(final clarification 3 / 2 — crash detection and corrupt-recovery
state in the projection). Steps 6–7 read existing rows only; no
re-scanning.

**Import rules (D4):** `save_assessment` (server) upserts
`finding_history` from the imported assessment's findings +
`resolved` array. Imports are **idempotent**: re-importing the same
`assessment_id` is a no-op (same `last_assessment_id` and
`updated_at` produce no change). Imports are **out-of-order-safe**:
an import is applied only where its `updated_at` /
`last_assessment_id` is newer than the stored record's; an older
assessment never overwrites lifecycle, `last_seen`, or disposition.
The `resolved` array is stored as findings rows with
`lifecycle="resolved"`. **SQLite is updated only from the
authoritative history state (final clarification 3):** an import
reads `history.json` under the stable history lock
(`acquire_history_lock`, §5.2), merges the imported assessment into
the authoritative state by `disposition_updated_at` / `updated_at` /
`last_assessment_id` ordering (last-write-wins only when the
incoming record is strictly newer), and only then writes the merged
authoritative state into SQLite — never by copying an embedded
`status` from the imported assessment JSON directly. An older
assessment imported after a newer disposition update therefore
changes nothing. **A crash between the authoritative JSON write and
the SQLite update is detectable and repairable:** every projection
write records the current `history_checksum` of `history.json`
alongside the rows it writes; the consistency check (§14d) compares
that recorded checksum against the live checksum, and a mismatch
marks the projection stale and triggers re-derivation from
`history.json` (history.json always wins).

**Reconciliation:** import-time disposition comparison
(authoritative wins, mismatch logged); `GET
/api/projects/{project_id}/history-consistency` (see §14d, including
the `history_checksum` comparison); repair re-derives SQLite from
`history.json`. The `list_findings` ordering bug (§2 — `ORDER BY
assessment_id DESC`, random hex) is fixed as part of this work:
order by `created_at` (and `assessment_id` as a deterministic
tiebreak), so history views are chronological.

### 14h. Backward compatibility

- **Assessment JSON:** all new fields additive (§14a). Old
  assessment JSONs load unchanged: missing `project_id` derived
  from the `project` path; missing `assessment_type` defaults to
  `"repository"`; missing `lifecycle` defaults to `"existing"`;
  missing `sources` defaults to `[source_scanner]`; missing
  `first_seen` taken as the assessment's `created_at`; missing
  `possible_previous_id` defaults to `null`; missing
  `disposition_unrecoverable` defaults to `false`; missing
  `history_recovery` defaults to `null` (no recovery took place). `summary.total` keeps
  its current meaning, so the 54/0 baselines and every existing
  consumer are unaffected.
- **Old DB rows:** migrations are additive and guarded (§14g);
  existing rows read with sensible defaults (`lifecycle="existing"`,
  `assessment_type="repository"`); backfill is from data already in
  the DB.
- **Dashboard / report consumers:** the dashboard reads the same
  assessment shape plus the new fields; `first_seen`/`last_seen`
  become truthful rather than re-minted (the dashboard currently
  displays a misleading value — Phase 4 fixes the value, not the
  display). `report.py` gains no history view in Phase 4 (Phase 8
  work); the HTML report is unchanged.
- **Cache round-trips:** all new `Finding` fields are declared
  model fields with defaults (§14a), so `Finding.model_validate`
  on cache lookup preserves them. A cache entry written by a
  pre-Phase-4 build (no new fields) still loads, with defaults.
- **CLI compatibility:** existing CLI commands, flags, exit codes
  (0/2/3), and assessment format are preserved. New flags are
  additive (`--scan-timeout`, `--no-fail-on-error` already exist
  from Phase 2; no new flags are required by Phase 4 except where
  the implementation needs them, and any new flag must be
  documented in CLI help).
- **Retention (D8):** assessment snapshots keep accumulating in
  Phase 4; no automatic pruning. The 65 + 37 assessment pile grows;
  pruning is proposed as Phase 10 hygiene, not Phase 4.

### 14i. Test plan

New tests in `tests/test_history.py` (history/lifecycle), plus
additions to `tests/test_reliability.py` and `tests/test_cache.py`
where they overlap. Every test maps to an acceptance criterion;
the full suite (138 existing + new) must pass, and the fixture
baselines (vulnerable 54, clean 0) must not move.

**History and lifecycle:** backfill from existing assessments
(54 findings appear as `existing`, `first_seen` = earliest
`created_at`); repeat unchanged scan → all `existing`,
`first_seen` preserved verbatim, `last_seen` updated; new finding
appears as `new`; finding removed after full successful scan →
`resolved`, present in the `resolved` array, absent from
`summary.total`, retained in history; reappearing finding →
`reappeared`, `reappeared_count` incremented, `resolved_at`
cleared; manually `resolved` finding reappearing →
`reappeared_despite_manual_resolution` flag; `first_seen` never
rewritten by a later scan.

**Every Phase 2 failure status:** for each of `failed`, `timeout`,
`invalid_output`, `unavailable`, `not_applicable` (simulated per
scanner), assert that scanner's findings are never resolved and
carry `coverage_gap=true`, while other scanners' findings resolve
normally when their scanner was `ok` and the finding's `sources`
do not include the failed scanner. `--scanners` partial runs:
findings outside the `wanted` set never resolve.

**Change detection:** missing baseline → full scan; corrupted
`state.json` → full scan; corrupted `history.json` → backfill
recovery (§5.2, §14c): corrupt file preserved as
`history.json.corrupt.<iso-timestamp>`, `recovery_state =
"recovered-partial"`, visible warning in CLI output and in the
assessment's `history_recovery` object, recoverable dispositions
restored from the latest valid snapshots, unrecoverable dispositions
`"unknown"` — never silently reset to `open`, never silently
resolved; Git unavailable (no `.git`, and `.git` present
but broken) → content-hash diff still authoritative; hashing
failure (unreadable file) → full scan; uncertain change set →
full scan, never "no changes". Rename: identical-content rename
reported as rename; ambiguous duplicate-content rename reported
as added + deleted, no guessing; rename does not link findings
(D2).

**Corrupt-history recovery (final clarification 2):** for each of
the three human dispositions — `acknowledged`, `false-positive`,
and manually `resolved` — cover BOTH cases: (a) **recoverable:**
the latest valid assessment snapshot carries the disposition →
assert it is restored verbatim, `disposition_unrecoverable` is
`false`, the finding is not listed in `unrecoverable_dispositions`,
and the assessment carries `history_recovery` with
`recovery_state = "recovered-partial"` and the warning; (b)
**unrecoverable:** no snapshot carries the disposition (e.g. the
latest snapshot predates the disposition being set) → assert the
disposition is `"unknown"` with `disposition_unrecoverable: true`,
the id is listed in `unrecoverable_dispositions`, the warning is
emitted, a subsequent scan leaves it `"unknown"`, a PATCH on it
returns 409 `disposition_unrecoverable` and changes nothing, and
`vulnora history acknowledge-recovery` re-sets it (assert the
`recovery_acknowledgements` entry, the cleared flag, and that the
preserved corrupt file still exists and was never deleted). Also
assert: a finding present only in the corrupt file and in no
snapshot is counted in `history_recovery.unrecovered_findings`.

**Scanner selection:** scoped Semgrep only when the rule-pack
audit passes (test the gate both ways: unaudited pack → full scan;
audited pack → scoped run on changed files only); scoped results
not cached (cache lookup after a scoped run is a miss); findings
outside the target set never resolve; Gitleaks/Trivy/OSV never
scoped; checks always run whole.

**Backward compatibility:** old assessment JSONs (pre-Phase-4
shape) load and backfill correctly; old DB rows migrate with
defaults; cache entries written pre-Phase-4 load with defaulted
new fields; a cache round-trip preserves `sources`, `lifecycle`,
`disposition`, and `possible_previous_id`.

**Concurrent writers (D7, final clarification 1):** two concurrent
CLI scans on one project (assert no torn writes, no lost findings,
valid checksum afterwards); **concurrent writers serialized across
atomic replacement:** N concurrent writers each performing a
read-modify-write cycle that replaces `history.json` via
`os.replace` under `acquire_history_lock` must produce a final file
reflecting all N writes, with no lost update and a valid checksum —
this test exists specifically to prove the stable `history.lock`
discipline, and a variant that locks `history.json` itself (the
forbidden pattern) is asserted to be absent from the implementation
(no `flock` call targets `history.json`); concurrent scan + PATCH
status update (assert the disposition survives in both stores and
the API returns 200 only when the authoritative write succeeded);
**concurrent import + PATCH** (assert no lost update and no
older-over-newer overwrite in either store); simulated PATCH failure
(`history.json` made unwritable) → 5xx, SQLite untouched,
disposition unchanged.

**PATCH/import concurrency and path validation (final clarification
3):** concurrent scan + PATCH (as above); concurrent import + PATCH
(as above); **older assessment imported after a newer disposition
update** → assert the disposition is unchanged in both stores and
the import is a no-op for that finding; **project path unavailable**
(assessment's project directory deleted) → PATCH returns 503
`disposition_store_unavailable`, SQLite untouched; **project
identity mismatch** (stored `project_id` differs from the
recomputed hash, e.g. after a move) → PATCH returns 409
`project_identity_mismatch`, nothing read or written; **project
path not permitted** (path fails `_check_target` confinement) →
PATCH returns 403 `project_path_not_permitted`; **crash/failure
between the authoritative write and the SQLite projection update**
(simulated by fault injection: fail the SQLite step after a
committed `history.json` write) → assert the API returns 5xx, the
authoritative disposition is correct, the consistency check
reports a `history_checksum` mismatch, and repair re-derives the
projection so the check reports consistent.

**Disposition end-to-end (D5):** set a status via PATCH → verify
in `history.json` and SQLite; rescan → disposition preserved and
visible in the new assessment; view the finding in an older
assessment → same disposition (project-level); set status, then
re-import an older assessment → disposition not overwritten;
reconciliation endpoint reports consistent, and reports a
deliberately-introduced mismatch and repairs it.

**The 12 fixture scenarios** (incremental vs fresh full-scan
equivalence wherever complete coverage is claimed): (1) initial
full scan; (2) repeat unchanged; (3) modify one source file;
(4) add a file; (5) delete a file; (6) modify lockfile; (7) modify
a rule; (8) change a custom check; (9) simulate scanner failure;
(10) simulate incomplete assessment; (11) revert a changed file;
(12) reintroduce a resolved finding. For each: record wall-clock,
per-scanner durations, hits/misses, cache size, invalidation
reasons, execution counts; assert incremental ≡ full where coverage
is claimed, and assert no false resolution where it is not.

**Regression:** all 138 existing tests pass; dashboard build
passes; vulnerable 54 (8/21/21/4), clean 0.

### 14j. Remaining risks

| # | Risk | Mitigation | Owner |
|---|---|---|---|
| R1 | Line-drift noise: ordinary edits produce false-new / false-resolved pairs (§11.1) | Accepted deliberately (D2); `possible_previous_id` metadata aids human investigation; dashboard (Phase 8) should surface the candidate pair. | User (accepted) |
| R2 | Dual-history divergence (§11.3) | D5 design: authoritative `history.json`, write ordering, 5xx on failure, import-time comparison, consistency endpoint with `history_checksum` comparison, re-derivation repair. Residual: crash between the two writes leaves a stale projection until repaired — now detectable via checksum mismatch. | Implementer |
| R3 | Concurrent scan + PATCH lost update | Stable `history.lock` for the whole read-modify-write cycle in every writer (`acquire_history_lock`); locking `history.json` itself is forbidden; serialization-across-replacement test (§14i). `flock` releases on process death, so a stale lock file cannot wedge the system (§11.15). | Implementer |
| R4 | Scoped Semgrep silently losing coverage (§11.6) | D6 gate: documented file-locality audit, pack-hash invalidation, automatic full-scan fallback, scoped results uncached, never resolve outside target set. | Implementer (audit) / User (review of checklist) |
| R5 | Backfill timestamp approximation (§11.11) | Documented as historical approximation; ages are lower bounds. | Implementer (docs) |
| R6 | History file growth (no pruning, D8) | Resolved findings retained forever by design; note and add retention later (Phase 10 hygiene). | User (future decision) |
| R7 | Assessment pile growth (65 + 37 files, D8) | Keep accumulating in Phase 4; pruning proposed as Phase 10 hygiene. | User (future decision) |
| R8 | Project move/copy splits history (§11.14) | D1: documented limitation, mismatch warning, deferred explicit adoption mechanism. | User (future phase) |
| R9 | `status` / `lifecycle` naming collision (§11.10) | Label distinctly in report and dashboard; future rename to `disposition` is Phase 5 cleanup, not Phase 4. | Implementer (labels) |
| R10 | Per-file snapshot performance on very large trees (§11.12) | Hashing cost equals the Phase 3 tree hash (~0.6 s cold on fixtures); large-repo behaviour unmeasured — measure during implementation benchmarks. | Implementer |
| R11 | Cache-hit-as-coverage soundness (§11.7) | Resolution on a cache hit only on exact key match; OSV TTL expiry invalidates; Trivy DB metadata unreadable ⇒ uncached (runs). Both failure directions are safe. | Implementer |
| R12 | Fingerprint collision (64-bit) | Negligible at this scale; not a risk. | — |
| R13 | First-scan on a project whose assessments were deleted | No backfill source ⇒ genuine first scan; everything is `new` with `first_seen=now`. Correct by construction, but ages restart. Documented. | Implementer (docs) |
| R14 | `possible_previous_id` misread as a link by a future consumer | Field is documented investigation-only in §5.1, §7.2, §14a, §14c; no pipeline code may read it for decisions. | Implementer |
| R15 | Stale lock file after a killed process (§11.15) | `flock` is released by the kernel on process death; the lock file's existence never blocks a writer. Never delete the lock file to "fix" a stuck lock (deleting it while another process holds the `flock` on the old inode would create the two-inode hazard). Lock-file creation is race-free (`open(path, "a+")` converges on one inode). | Implementer (docs) |
| R16 | `"unknown"` disposition UX (§11.16) | Recovery warning is emitted in CLI output, in the assessment JSON (`history_recovery`), and in the server import path, so every surface showing the finding also shows the limitation; `vulnora history acknowledge-recovery` is the defined path out. Phase 8 must surface and acknowledge these in the dashboard. | Implementer (surfacing) / User (Phase 8 UI) |

No implementation file has been modified. The only commit made was
the Stage 0 sync commit `fc1b17f` on local `main`. The audit report
file itself (`PLAN-PHASE4-AUDIT.md`) is untracked and uncommitted.
This revised design awaits the user's explicit approval before any
implementation begins.
