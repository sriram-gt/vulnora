# Semgrep Rule-Pack File-Locality Audit (Phase 4, D6 / §14f)

**Date:** 2026-11-30
**Reviewer:** Muse (implementation)
**Overall verdict: SCOPED-OK** — all 5 Vulnora-owned rules are file-local.
Scoped Semgrep is permitted, subject to the constraints in §14f and the
caveats below.

**Pack hash:** `089707b68d950279213f8392452f2a439dffd20ab0223a6de4fa487f32408ffe`
(sha256 of the canonical hash of `rules/*.yaml` contents, computed with
`cache.hash_dir_files` on the rules directory.)

pack-hash: 089707b68d950279213f8392452f2a439dffd20ab0223a6de4fa487f32408ffe

## Method

Every rule in `rules/*.yaml` was checked against the §14f checklist:

1. Patterns match within a single file (no `patterns`/`pattern-either`
   referencing another file, no `metavariable-regex` on cross-file data,
   no `mode: taint` with inter-file sources/sinks).
2. No dependence on project-level context (no `paths:`/`exclude` logic
   whose result changes when the target list changes; no match depends
   on files outside the target set).
3. Rule id and finding shape (rule id, asset path, line) are identical
   between a scoped run and a full run on the same file set (verified
   by running both on the fixtures and diffing the Semgrep findings —
   see `tests/test_incremental.py`).

## Per-rule verdicts

| Rule id | File | Mode | Verdict | Evidence |
|---|---|---|---|---|
| `vulnora-nextjs-dangerously-set-inner-html` | `rules/vulnora-nextjs.yaml` | `pattern-regex` on `dangerouslySetInnerHTML` | file-local: YES | Single regex over the text of one file; no metavariables, no cross-file references, no `paths:` logic. |
| `vulnora-nextjs-eval` | `rules/vulnora-nextjs.yaml` | `pattern` `eval($X)` | file-local: YES | Single-file AST pattern; `$X` is bound within the same file; no taint mode, no cross-file references. |
| `vulnora-nextjs-sql-string-concat` | `rules/vulnora-nextjs.yaml` | `pattern-either` (`$DB.query(\`...${$X}...\`)` / `$DB.query("..." + $X + "...")`) | file-local: YES | Both alternatives are single-file AST patterns; `$X`/`$DB` bound within the same file; no taint mode, no cross-file references. |
| `vulnora-hardcoded-password` | `rules/vulnora-secrets.yaml` | `pattern-either` + `metavariable-regex` on the same `$X` | file-local: YES | `pattern-either` alternatives are single-file AST patterns; the `metavariable-regex` constrains `$X`, which is bound in the same file by the same pattern — it inspects no cross-file data. |
| `vulnora-supabase-service-role-in-code` | `rules/vulnora-supabase.yaml` | `pattern-either` (`process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`) | file-local: YES | Single-file AST pattern on one expression; no metavariables, no cross-file references, no `paths:` logic. |

Zero taint-mode rules. Zero cross-file references. Zero
`paths:`/filename-dependent logic in the pack.

## Caveats

- **This verdict is pack-specific.** Any change to `rules/*.yaml`
  changes the pack hash, invalidates this audit, and disables scoped
  Semgrep until the audit is re-run and re-recorded (§14f). The CLI
  enforces this at runtime by comparing the current pack hash with
  the `pack-hash:` recorded above.
- **Scoped runs cover only the target files.** Findings outside the
  scoped target set must never be marked resolved (§14e); scoped
  results are never cached and never reuse the full-scan cache key (D6).
- **Full-scan fallback is always available** and triggers
  automatically when the audit fails, the pack changes, or the target
  list cannot be computed exactly.
