# Assessment Store Reconciliation — Phase 8, Milestone 1

Two stores hold assessment data, and they are not the same thing. This
document records which store is authoritative for what, how they are
kept in sync, what happens when the sync is interrupted, and how to
recover. It is the decision record for the Phase 8 Milestone 1 work
(2026-12-01); the tests are in `tests/test_store_reconciliation.py`.

## 1. The two stores

| Store | Location | Shape |
|---|---|---|
| **CLI JSON (authoritative)** | Per project: `<project>/.vulnora/assessments/<id>.json`, `<project>/.vulnora/history.json`, `<project>/.vulnora/state.json` | Assessment snapshots (one file per scan) + the per-project history of every finding ever seen |
| **Server SQLite (projection)** | `server/data/vulnora.db` (schema v11) | `assessments` + `findings` (stored snapshots, one row per finding per assessment) + `finding_history` (a projection of `history.json`) + `finding_id_aliases` (a mirror of `history.json`'s `id_aliases`) + `projects` |

The SQLite database stores the assessment snapshots themselves
(`assessments.data_json`, `findings.data_json`) **and** a projection of
the history (`finding_history`). The snapshots are the durable scan
records; the projection is a queryable mirror that exists so the API
can answer "what is the live disposition of this finding" without
reading `history.json` on every request.

## 2. Authoritative-store decision (confirmed)

The Phase 4 decision (PLAN-PHASE4-AUDIT.md §5.2, §14b, §14d, decisions
D4/D5) is **confirmed** by the code as implemented. No contradiction
requiring a founder decision was found. The audit evidence:

- **(a) Assessment records.** The CLI JSON files are the records of
  what was scanned. The server stores a copy (`server/db.py:
  save_assessment`, line 1511) but never invents one: `POST /api/scans`
  imports exactly the file the scan just wrote
  (`server/app.py: run_scan`), and `POST /api/assessments/{aid}/import`
  imports the named file. Assessment ids are the CLI-issued 12-hex
  ids, preserved verbatim; a duplicate import is `INSERT OR REPLACE`
  of the same id, so it stays one stored record.
- **(b) Finding lifecycle / disposition.** `history.json` is
  authoritative. It is written atomically (temp file + `os.replace`)
  under the stable `.vulnora/history.lock` (`flock`)
  (`cli/vulnora_cli/history.py: acquire_history_lock:187`,
  `save_history:280`), with a SHA-256 checksum over the canonical JSON
  of the `findings` object (`compute_checksum:209`, verified on every
  `load_history:235`). The server never writes a disposition into
  `history.json` except through the PATCH endpoints, which write it
  **first** and only then update SQLite (`server/app.py:
  patch_finding_status:142`, `patch_finding_remediation_state`). An
  imported assessment's embedded `status` is **never** copied into
  history when an authoritative history exists
  (`server/db.py: _merge_assessment_into_history:720`,
  `_validated_disposition(..., allow_human=False)`); a new record
  starts `open`, and only the recovery state `"unknown"` is preserved
  verbatim. Scans never overwrite a human disposition.
- **(c) Remediation state.** Same store, same rule. Remediation state
  (`not_started` / `in_progress` / `completed` / `dismissed` /
  `reopened`, append-only event history) lives in the `history.json`
  record and is mirrored into `finding_history` by the same upsert
  (`server/db.py: write_history_projection:661`). The import merge
  never sources it from a snapshot; on a re-key it transfers with the
  disposition. The only scan-driven change is `completed → reopened`
  on reappearance under complete coverage.
- **(d) Risk assessments + risk-model version.** Risk lives in the
  assessment snapshot itself: each finding carries
  `risk: {score, band, model_version: "risk-model-v1", ...}`
  (`cli/vulnora_cli/risk.py: RISK_MODEL_VERSION`), stored verbatim in
  `findings.data_json` and in the queryable `findings.risk_score` /
  `risk_band` columns (migration step 11). Risk is **not** part of
  `history.json` and is **never** recomputed, re-derived, or
  overwritten by reconciliation: repair touches `finding_history`
  only, never the `findings` rows. A duplicate import rewrites the
  identical risk values; a repair leaves them untouched.
- **(e) Finding identities.** L1 fingerprints (`sha256(rule|asset|line)`)
  are the finding ids in snapshots. L2 canonical ids
  (`sha256(canonical key)[:16]`) are computed by the CLI merge and
  carried on the finding (`canonical_id`); the authoritative alias map
  is `history.json`'s `id_aliases` (old member id → canonical id).
  The server mirrors it in `finding_id_aliases`, keyed by
  `(old_id, project_id)` (Fix 0, Phase 5). Alias re-points happen only
  through a re-key the authoritative history has already performed;
  the projection-only path and migration step 9 use `INSERT OR IGNORE`
  so they can never silently re-point an alias.

One nuance, recorded rather than silently resolved: the audit (§14d)
says "every assessment import compares the imported disposition
values with the SQLite projection … a mismatch is logged with both
values". The code implements the stronger form of that rule — an
embedded disposition is never copied when authoritative history
exists, so there is no per-value comparison to log at import time;
the comparison lives in the consistency check, which this milestone
extended to assessment coverage (§5). The intent (authoritative wins,
never copy an embedded status) is fully implemented.

## 3. Import / sync flow

`POST /api/assessments/{aid}/import` and `POST /api/scans` both end in
`save_assessment` (`server/db.py:1511`), which runs in two steps:

1. **Assessment rows (own transaction).** The assessment and its
   findings rows are written with `INSERT OR REPLACE` (duplicate
   import = same rows rewritten, never duplicated). A PATCH-written
   findings-row status is preserved across re-import
   (`_preserve_patched_status:1488`): the stored (newer) status wins
   over the incoming (older) snapshot. Then the transaction commits.
2. **Projection sync (own transaction, `_sync_projection_for_import:1387`).**
   Under the project's history lock: if `history.json` exists and
   loads `ok`, the assessment is merged into the in-memory
   authoritative history (`_merge_assessment_into_history:720` —
   `last_seen` / lifecycle update only when the incoming observation
   is strictly newer; disposition, remediation state, and risk are
   never sourced from the snapshot), the history is saved if it
   changed, and the projection is upserted from the merged history
   with the new checksum (`write_history_projection:661`) plus the
   alias mirror. If `history.json` does not exist (legacy /
   pre-Phase-4 import), the projection-only path builds rows from the
   snapshot alone, records `history_checksum` as NULL, and **never
   creates `history.json`** — the CLI owns history creation. If
   `history.json` is corrupt, the merge is skipped and existing
   projection rows are left untouched.

Step 2 returns a structured report, and the import/scan endpoints
surface it as `projection_sync` (see §6). A sync failure never fails
the import — the assessment rows are already committed — and never
loses the assessment.

## 4. Duplicate imports

A duplicate import is a no-op by construction, proved by
`tests/test_store_reconciliation.py::test_duplicate_import_is_idempotent`
and `test_duplicate_import_after_patch_keeps_projection_in_sync`:

- Same assessment id → same `assessments` row and same `findings`
  rows (`INSERT OR REPLACE`); `GET /api/assessments` still lists one
  record, the findings-row count is unchanged.
- The merge is gated on `incoming_last_seen > stored_last_seen`, so
  re-merging the same snapshot changes nothing; the history checksum
  is identical before and after.
- Disposition, remediation state (including its append-only event
  history), risk columns, `risk.model_version`, and aliases are all
  preserved; a PATCH-written status survives the re-import.

## 5. Interrupted sync: detection and repair

There are two crash windows, and both are now detectable and
repairable. (Before this milestone only the first was detectable, and
only when `history.json` already knew about the finding.)

### Window 1 — crash between the `history.json` write and the projection write

The authoritative write committed; the projection is stale. Detection:
every `finding_history` row carries the `history_checksum` recorded at
the last successful projection update. `GET
/api/projects/{project_id}/history-consistency`
(`server/db.py: check_history_consistency:1962`) compares each row's
recorded checksum against the current checksum of `history.json`. A
mismatch is reported as `{"finding_id": null, "field":
"history_checksum", ...}` — and it proves the crash **even when every
per-finding value happens to look consistent**, because the checksum
covers the whole findings object. Per-finding mismatches
(`disposition`, `last_assessment_id`, `updated_at`) are reported
alongside it. Reads also flag it: findings served from the API carry
`projection_stale: true` while the projection disagrees with
`history.json` (`_overlay_dispositions:1705`).

### Window 2 — crash between the assessment commit and the history merge

The assessment rows committed; the merge never ran. `history.json`
and the projection agree with each other while the assessment's
findings are missing from **both** — so a history-vs-projection
comparison alone reports "consistent". Detection (new in this
milestone): the consistency check also verifies **assessment
coverage** (`_unmerged_assessments:1919`): every finding in every
stored assessment of the project must be known to `history.json`
(directly, or via either alias map). A finding that is not is
reported as `{"finding_id": ..., "field": "assessment_not_merged",
"history_value": null, "sqlite_value": "<assessment id>"}`. The same
window covers an import whose merge was skipped because `history.json`
was corrupt at the time.

### Repair — `POST /api/projects/{project_id}/history-consistency`

Runs under the history lock (load + repair + re-check, so no
concurrent writer can interleave). It does, in order:

1. **Re-merge** any stored assessment whose findings `history.json`
   does not know about, using the import-time merge
   (`_merge_assessment_into_history`) in `created_at` order — the same
   merge a successful import would have run, under the same rules. It
   only ever adds lifecycle / `last_seen` knowledge from stored
   assessment records; it never fabricates history, and a snapshot
   never sources a disposition, a remediation state, or a risk
   assessment. If the merge changed anything, `history.json` is saved
   (atomic, checksum recomputed).
2. **Re-derive** the projection from `history.json`: delete projection
   rows that resolve to no history record (true orphans — a row whose
   id resolves through an alias map to a history record is a migrated
   row and is kept), then upsert every history finding with the
   current checksum, and re-sync the alias table from the
   authoritative map. `history.json` always wins; SQLite is
   re-derived, never the reverse.
3. **Re-check** and return the consistency result plus a `repair`
   report: `assessments_remerged`, `history_changed`,
   `orphan_rows_removed`, `projection_rows_rederived`.

The PATCH endpoints have the same shape for window 1: a PATCH writes
`history.json` first and returns 5xx (`projection_update_failed`) if
the projection update then fails — the authoritative disposition is
committed, the divergence is detectable by the checksum, and the same
repair fixes it.

## 6. Reconciliation errors are visible, never silent

| Surface | Behaviour |
|---|---|
| `POST /api/assessments/{aid}/import`, `POST /api/scans` | Response includes `projection_sync: {"status": "ok" \| "failed" \| "skipped", "mode": ..., "error": ..., "detail": ...}`. `failed` cases: `history_corrupt` (merge skipped, rows untouched), `history_merge_failed`, `projection_upsert_failed`, `projection_sync_failed` (unexpected raise — previously an unstructured 500 for an assessment that was durably stored). The import still returns 200 when the assessment itself was stored: a 5xx would mislead a caller into thinking nothing was stored, when the assessment is durable and the projection is repairable. The failure is in the body, not hidden. |
| `GET /api/projects/{project_id}/history-consistency` | `{"consistent": bool, "mismatches": [{finding_id, field, history_value, sqlite_value}]}`. Fields: `disposition`, `last_assessment_id`, `updated_at`, `missing_in_sqlite`, `missing_in_history`, `history_checksum` (finding_id null), `assessment_not_merged` (new). 404 unknown project, 400 bad id, 503 when `history.json` is missing/corrupt or the project directory is absent. |
| `POST /api/projects/{project_id}/history-consistency` | The consistency result after repair, plus a `repair` report (§5). A repair that cannot run (corrupt history, absent project) returns the same 503 as GET — it never reports success it did not achieve. |
| Finding reads (`GET /api/assessments/{id}`, `GET /api/findings`, `GET /api/assessments/{id}/findings/{fid}`) | Each finding carries `projection_stale: true` while its project's recorded checksums disagree with `history.json`. The live disposition shown is the projection's; the flag says it may be pre-PATCH. |
| Server log | Every skipped/failed sync is logged with the assessment id and the reason. |

## 7. Recovery procedure (operator)

1. `GET /api/projects/{project_id}/history-consistency` — read the
   mismatches. `history_checksum` means window 1 (crash between the
   two writes); `assessment_not_merged` means window 2 (import
   interrupted before the merge); `missing_in_history` with no stored
   assessment behind it means a true orphan row.
2. `POST /api/projects/{project_id}/history-consistency` — repair.
   Check the `repair` report: `assessments_remerged` names the
   assessments that were re-merged into `history.json`;
   `orphan_rows_removed` counts deleted projection rows.
3. `GET` the endpoint again — it must report `{"consistent": true,
   "mismatches": []}`. If it does not, do **not** hand-edit SQLite to
   make it agree: the disagreement is real, and the next step is to
   look at the mismatches (they name the finding, the field, and both
   values) and, for a corrupt `history.json`, use the CLI recovery
   path (`history.json.corrupt.<timestamp>` is preserved; dispositions
   are restored from snapshots, unrecoverable ones stay `"unknown"`
   until `vulnora history acknowledge-recovery` re-sets them).
4. If the import itself reported `projection_sync.status == "failed"`
   with `error == "history_corrupt"`, the assessment rows are stored
   but the projection was not updated; fix or restore `history.json`
   first, then re-import the same assessment (idempotent) or run the
   repair — either converges.

Repair never deletes `history.json` records, never rewrites an
assessment snapshot, and never copies a projection value back into
`history.json`.

## 8. Failure modes

| Situation | What happens | What the caller sees |
|---|---|---|
| Crash between `history.json` write and projection write (PATCH or import) | Authoritative store correct; projection stale | `history_checksum` mismatch; `projection_stale: true` on reads; PATCH returns 5xx; import returns 200 + `projection_sync.failed` |
| Crash between assessment commit and history merge (import) | Assessment stored; finding in neither history nor projection | `assessment_not_merged`; import returns 200 + `projection_sync.failed` |
| `history.json` corrupt at import time | Assessment stored; projection untouched | `projection_sync.failed` / `history_corrupt`; consistency endpoint 503 |
| `history.json` corrupt at PATCH time | Nothing written anywhere | 503 `disposition_store_unavailable` |
| Project directory absent | Nothing written | 503 `disposition_store_unavailable` |
| Project identity mismatch (recomputed `project_id` ≠ stored) | Nothing written | 409 `project_identity_mismatch` |
| PATCH on `"unknown"` (unrecoverable) disposition | Nothing written | 409 `disposition_unrecoverable` |
| Projection-only row (legacy import, no `history.json`) | Row exists with `history_checksum` NULL | Reads as the snapshot's values; NULL means "unknown", not "stale" — it does not flag `projection_stale` and does not report a checksum mismatch (fixed this milestone; previously a NULL row made every read of the project look stale). The orphan is still reported as `missing_in_history` once a history exists, and repair removes it if no stored assessment backs it — or re-merges the assessment if one does. |
| Out-of-order / duplicate import | Older snapshot never moves a newer disposition; same snapshot is a no-op | 200 + `projection_sync.ok` |
| SQLite itself unavailable | Assessment transaction rolls back (nothing stored) or the endpoint 500s | 500; no partial assessment, no silent success |

## 9. Migration strategy

**No new migration.** The schema stays at v11
(`server/db.py: _MIGRATION_VERSIONS`, steps 1–11). Everything this
milestone needed already existed: `finding_history.history_checksum`
(step 3/8) for crash detection, `finding_id_aliases` (step 9) for
alias resolution, the remediation columns (step 10), and the risk
columns (step 11). The new machinery is behavioural, not schematic —
a consistency-check extension, a repair re-merge step, and structured
sync reports — all of it reading and writing through the existing
tables. A migration would have added a column nobody reads. If a
future milestone needs a new queryable column (e.g. a stored
`projection_sync` log), it follows the existing pattern: additive,
`ALTER TABLE … ADD COLUMN` guarded by `PRAGMA table_info`, rerun-safe,
no destructive statements, one step per version in `_migrate`.

## 10. Known limitations

- The consistency check parses every stored assessment's `data_json`
  for the project on each call (O(assessments)); fine at prototype
  scale, worth a stored marker if projects grow to hundreds of
  assessments.
- The check compares remediation state only indirectly: a
  remediation-only divergence is caught by the checksum comparison
  (any history change moves the checksum), not field-by-field. A
  forged remediation value in the projection is still repaired (the
  whole row is re-derived), but the mismatch entry will say
  `history_checksum`, not `remediation_state`.
- `history.json` has no per-record checksum: the checksum covers the
  whole `findings` object, so a mismatch names the projection as a
  whole, not the single record that diverged. Per-finding mismatches
  narrow it down in practice.
- The repair re-merge reads stored assessment snapshots from SQLite,
  not the `.vulnora/assessments/*.json` files. If the SQLite copy and
  the file disagree (they should not — the file is the import source),
  the SQLite copy is what gets merged. The files remain the CLI's
  records; the server never writes them.
- No new migration was added, so a database that has never been
  through a server start since step 11 still migrates on `connect()`
  exactly as before.
