# VULNORA — Phase 5 Stage 1 Audit & Implementation Plan: Finding Normalization / Dedup

**Status:** audit + implementation plan. No implementation files modified.
Branch `feature/finding-normalization` (created from synced `main`, no commits yet).
Local `main` at `0b6d343` ("Phase 4: incremental scanning and finding history"),
whose tree is byte-identical (blob SHA) to GitHub `main` head `73bbd70`
("Merge pull request #4"). PR #4 verified closed, merged=true.
This plan is Stage 1 only — final implementation authorization was
granted by the user on 2026-11-30 (see Stage 0 revision note below);
implementation proceeds per §14.

**Revision note (2026-11-30) — user decisions Q1–Q7 recorded, design
refined, no implementation started.** The user reviewed the 2026-11-30
Stage 1 plan and approved the architecture in principle, deciding all
seven open questions (§13, now marked DECIDED) and requiring four design
refinements before implementation: (1) a project-local, non-reversible
secret identity token so canonical identity distinguishes different
underlying credentials sharing a key name (§4.10, PD-11); (2) complete
evidence preservation — no storage cap, presentation limits only
(§4.4/PD-12, Q7 MODIFIED); (3) extended history-migration tests
(§10, T-21–T-26; §6); (4) canonical-merge safety under partial
incremental scans (§4.11, PD-13). Acceptance criteria AC10–AC13 added
(§11). All 11 §2.4 ambiguities are now resolved or moot. Where this
revision supersedes Stage 1 text (the PD-10 storage cap, the old Q7,
the old service-role key), the old text is removed, not left alongside
the new text — this document reads as one coherent revised design.
Final implementation authorization was granted by the user on
2026-11-30 (see Stage 0 revision note below).

**Revision note — Stage 0 (2026-11-30): baseline re-verified, four
refinements applied, final implementation authorization granted.** The
Stage 0 worker re-ran the baseline on branch
`feature/finding-normalization` (no implementation files touched):
full suite **243 passed, 0 failed** (54.00 s); vulnerable fixture **54
(8/21/21/4)**, warm == `--no-cache` by finding IDs; clean fixture **0**;
cache intact (15 entries, format v1, OSV TTL 24 h); history intact
(vulnerable `project_id` `c1116bb3…`, 110 records, `recovery_state` ok).
Four refinements were incorporated into this document (they override
the earlier text wherever they conflict): (1) **Env-file ambiguity
(§4.10):** the withdrawn "first file (sorted order)" rule is replaced
by a deterministic unambiguous-only precedence rule — resolve only when
the key name has exactly one distinct normalized value across all
project `.env*` files (one definition, or the same value in several
files); two or more distinct values → UNRESOLVED, never merged; new
tests T-39–T-42. (2) **Identity-key security (§4.10, §5.2, §9):** the
credential token stays 16 hex; the identity-key cache fingerprint is
raised from 8 hex to **16 hex (64 bits)** everywhere it appears; raw
credential values are held only in the narrowest local scope and
dropped immediately after the HMAC; the document states plainly that
CPython strings cannot be reliably zeroed and claims no erasure — the
mitigation is minimising lifetime/scope, not erasure. (3) **Identity
consistency (§4.1a):** the `finding_id` (L1 fingerprint, stored,
stable) vs `canonical_id` (grouping/join key) vs `id_aliases` (old
member ids → canonical) distinction is preserved through CLI history,
server projection, PATCH, disposition transfer, and re-key migration;
old member IDs stay resolvable (PATCH on a superseded member id returns
200 on the canonical with `resolved_from`); new tests T-43–T-45 prove
old-ID resolvability at each layer. (4) **AC1 corrected (§10, §11):**
the plan specifies 45 new tests (T-1–T-45, each counted once: 38
original + 4 env-ambiguity + 3 identity-consistency), so the suite
target is **243 + 45 = 288**, not ~301/≥283. **Stage 8 correction
(2026-12-01):** that target is superseded — implementation added
T-46 plus further test functions (several T-ids have multiple test
functions, e.g. T-16/T-45; Stage 8 added the Fix 0 cross-project
alias test and the T-4 HTML-render test), for **84 new test
functions total; final suite 243 + 84 = 327 passed, 0 failed.**
**Stage 9 correction (2026-12-01):** the independent review added 3
regression tests (F-R1 ×2, F-R2 ×1), for **87 new test functions
total; final suite 243 + 87 = 330 passed, 0 failed.**
Final implementation authorization was granted by the user on 2026-11-30; implementation
proceeds per §14.

**How to read this document:** §1 is the verified baseline. §2 quotes the
roadmap's Phase 5 section verbatim and lists every ambiguity found (all
resolved in this revision). §3 is the audit of the code Phase 5 will
change, with file:line evidence. §4–§6 are the design (decisions
PD-1…PD-14: PD-1–PD-10 from Stage 1, PD-11 secret identity, PD-12
evidence preservation, PD-13 partial-scan canonical safety, PD-14
migration edge cases); §7 is the file-by-file plan; §8–§11 cover
compatibility, cache/history, security, testing and acceptance criteria;
§12 is risks; §13 records the user's decisions (all DECIDED 2026-11-30);
§14 is the recommended sequence.

---

## 1. Baseline verification (all run by the coordinator on synced `main`)

| Check | Result |
|---|---|
| GitHub PR #4 | closed, merged=true; head `feature/incremental-scanning` @ `316eb532`; base `main` @ `e8c5f66b` |
| GitHub `main` head | `73bbd7013e354d0d9229f42434a65c57afdcc98b` — "Merge pull request #4 from sriram-gt/feature/incremental-scanning" |
| Local `main` sync | fast-forward `fc1b17f` → `0b6d343`; no merge commit needed (0b6d343's parent is fc1b17f, which is the Phase 4 content). Tree equality proven by blob SHA vs GitHub `main`: `cli/vulnora_cli/history.py` `01dbc07e…`, `PLAN-PHASE4-AUDIT.md` `eff06f70…`, `server/db.py` `c34c2b72…` — all three match GitHub exactly |
| Working tree | clean after sync; `git diff --check` clean |
| Full test suite | **243 passed, 0 failed** (55.34 s, 1 StarletteDeprecationWarning) — run after `rm -rf /tmp/pytest-of-root` (512 MB tmpfs; the 500 MB pre-flight floor fails real-scan tests when pytest scratch accumulates — same known limitation as Phases 2–4) |
| Vulnerable fixture | **54 findings (8 critical / 21 high / 21 medium / 4 low)**, assessment `014fe521fdb9`, `Lifecycle: new=0 existing=54 resolved=0` |
| Clean fixture | **0 findings**, assessment `f60844dfc75b` |
| Phase 3 cache | intact: warm scan == `--no-cache` scan (54 findings, same IDs); `--cache-info` lists 15 entries (gitleaks=3, osv-scanner=2, semgrep=4, trivy=3, vulnora-check=3), format v1, OSV TTL 24 h |
| Phase 4 history | intact: `fixtures/vulnerable-nextjs-supabase/.vulnora/history.json` has `project_id` `c1116bb3…`, 110 finding records (54 current + 56 stale backfilled), `format_version` 1, `sources_repair_version` 1, `recovery_state` ok |

No existing work was overwritten or discarded. The Phase 4 branch
`feature/incremental-scanning` still exists locally at `0b6d343`.

---

## 2. Phase 5 roadmap requirements (source of truth: `PLAN-PHASES.md`)

### 2.1 Phase 5 section, verbatim (PLAN-PHASES.md:562–591)

> ## Phase 5 — Finding normalization / dedup
>
> **Goal:** one underlying issue, one finding (grouped, not duplicated);
> no information lost in a merge.
>
> **Files:** `cli/vulnora_cli/normalize.py` (fingerprint, `dedupe`),
> `scanners.py` (rule-id aliasing — replace the Trivy `jwt` hack),
> `checks_nextjs_supabase.py` (check identity), new grouping model.
>
> **Work:**
> - Introduce a **canonical issue key** separate from the per-scanner
>   fingerprint: e.g. service-role exposure keyed by (secret identity,
>   exposure channel) so Gitleaks `jwt` + Semgrep service-role +
>   Vulnora `VULNORA-NEXTJS-003` on the same key merge into one
>   finding with per-source evidence. This resolves the 4× counting
>   in the audit (§Normalization, item 1) without deleting evidence.
> - Add **finding groups / related findings** for overlapping but
>   distinct checks (RLS disabled vs `USING (true)` vs missing
>   `WITH CHECK` on the same table) — group, don't merge (item 2).
> - Merge rule: union *all* fields (CVSS from every source, fixed
>   versions, remediations), not first-wins (A2/A5); record
>   disagreements (e.g. severity differs by source) explicitly.
> - Make the Trivy↔Gitleaks secret merge robust to line-number drift
>   (match on file + rule + key name, not file:line alone) (item 4).
> - Add regression tests asserting the vulnerable fixture's
>   service-role findings collapse to the intended count and that the
>   two `SUPABASE-003` findings stay distinct (item 3).
>
> **Depends on:** Phases 1, 4 (needs stable finding identity).
> **Blocks:** Phases 6–7 (remediation and risk need clean groups).

### 2.2 The Phase 5 input — normalization/dedup limitation (PLAN-PHASES.md:325–361)

- The fingerprint `(rule_id | asset | line)` "merges well for dependency
  findings (line `None`) and per-secret/per-policy splits, but it **cannot
  merge findings that describe the same underlying issue with different rule
  ids, assets, or lines**" (PLAN-PHASES.md:327–330).
- Item 1, service-role 4×: "Same root cause (a service-role key shipped to
  the browser), four findings, three rule ids, two assets. `dedupe()` cannot
  merge them: different `rule_id` ⇒ different fingerprint."
  (PLAN-PHASES.md:338–340). (The "3×" heading at :332 vs four listed findings
  is sloppy wording; the bc7b244 change makes it 4× — see §2.4 ambiguity 2.)
- Item 2, RLS: "They are distinct checks with distinct remediations, so
  merging them outright would lose information — Phase 5 needs
  *grouping/related-findings*, not just deduping." (PLAN-PHASES.md:346–349).
- Item 3: "the two `SUPABASE-003` findings have identical titles and differ
  only by evidence line; a UI that groups by title would collapse them
  incorrectly." (PLAN-PHASES.md:350–352).
- Item 4: "Trivy secret findings are intentionally aliased to rule `jwt` to
  merge with Gitleaks — a special-case hack in `run_trivy` that works only
  because both scanners report the same file:line. Any line-number drift …
  would silently un-merge them." (PLAN-PHASES.md:353–358).
- Item 5: "A merged finding keeps one scanner's CVSS, fixed version, and
  remediation; the other's are lost except for extra evidence excerpts
  (max 5)." (PLAN-PHASES.md:359–361).

### 2.3 Related roadmap constraints on Phase 5

- A2 — "Fingerprint ignores `source_scanner` by design, but `dedupe()`
  'first wins' on title/description: for merged Trivy+OSV findings the
  surviving title/description/CVSS is Trivy's (it runs first); OSV's
  fixed-version/CWE are dropped when they differ. Corroboration is recorded
  only as a confidence flag." (PLAN-PHASES.md:292–297).
- A5 — "Severity mapping is per-scanner and lossy: Semgrep ERROR→high /
  WARNING→medium / INFO→low (except service-role→critical special case);
  OSV severity comes from `database_specific.severity` with a `medium`
  default when absent. Two scanners can disagree on severity for the same
  CVE and the merge keeps the first (Trivy's GHSA-based) value silently."
  (PLAN-PHASES.md:309–313).
- A7 (Phase 7 bound, not Phase 5): "`Finding` has no `applicability` /
  `reachability` fields in the schema" (PLAN-PHASES.md:320–322). Phase 5
  must not invent reachability fields.
- Phase 4 audit §3: "That is Phase 5's canonical-issue problem, explicitly
  out of Phase 4 scope. Phase 4 must build history on the *existing*
  fingerprint and must not attempt cross-rule grouping."
  (PLAN-PHASE4-AUDIT.md:142–144). §14b: "No cross-rule grouping in Phase 4
  (that is Phase 5)." (PLAN-PHASE4-AUDIT.md:1579–1580). D2: "Do NOT
  automatically link findings using only `(rule_id, asset)` in Phase 4…
  Keep the existing fingerprint as the authoritative identity."
  (PLAN-PHASE4-AUDIT.md:1393, §13 decision table).
- Downstream: Phase 6 "Depends on: Phase 5." (PLAN-PHASES.md:611);
  Phase 7 "Depends on: Phases 4–6." (PLAN-PHASES.md:635); Phase 8:
  "finding groups from Phase 5 rendered as one row with expandable sources"
  (PLAN-PHASES.md:653–655), "Depends on: Phases 2, 4, 5, 7."
  (PLAN-PHASES.md:678).
- Standing rules (PLAN-PHASES.md:757–763): never repair/upgrade fixture
  vulnerabilities; clean fixture stays clean; never silently suppress
  findings or change severity; redaction re-verified per phase; no
  implementation without user approval per phase.
- No website/DAST in Phase 5 — confirmed absent: "website" does not occur
  in PLAN-PHASES.md; "DAST" occurs once, in a Phase 0 limitation
  (PLAN-PHASES.md:279–280). PLAN.md:3: "Local project scanning only … No
  DAST, no cloud AI, no auto-remediation, no source uploads." README.md:222
  defers the same. Phase 4 audit §12 is explicitly not Phase 5 scope.

### 2.4 Ambiguities and contradictions in the roadmap (all resolved in the 2026-11-30 revision)

1. **"Intended count" is never defined.** PLAN-PHASES.md:586–588 requires
   service-role findings to "collapse to the intended count" but gives no
   number. The goal ("one underlying issue, one finding", :564–565) and the
   merge example (:575–577, four findings "merge into one finding") imply 1,
   but 1 is never stated as the acceptance number. → **RESOLVED by Q1
   DECIDED 2026-11-30 (§13): the intended count is 1; vulnerable fixture
   target 51 (5/21/21/4), clean fixture 0.**
2. **3× vs 4× wording.** :332 says "counted 3×" then lists four findings
   (:332–340), explaining "the bc7b244 change makes it 4×" (:341–342).
   Consistent in substance, sloppy in the heading. → **RESOLVED
   (wording only): the count is 4, verified against assessment
   `014fe521fdb9` (§3.4); the roadmap heading is not corrected in this
   phase (PLAN-PHASES.md is the frozen record).**
3. **Dependency statement is incomplete.** Phase 5 says "Depends on:
   Phases 1, 4" (:590), but Phase 2 says it "Blocks: Phases 3–5"
   (:500–502), and Phase 4 "Depends on: Phases 2–3" (:559). The
   direct-vs-transitive distinction is never stated. In practice Phase 5
   also depends on Phase 2 (scanner-result statuses, `_has_coverage`) and
   Phase 3 (cache format/invalidation) — see §3.7/§5.2. → **RESOLVED
   (documented): the design treats Phases 2–3 as transitive dependencies
   (§3.10, §5.2); no roadmap text change is needed for implementation.**
4. **No explicit acceptance criteria for Phase 5**, unlike Phase 1's
   checklist (PLAN-PHASES.md:406ff). Only the regression-test bullet exists,
   and its target count is undefined (ambiguity 1). → **RESOLVED
   (criteria proposed): §11 now states AC1–AC13, including the four new
   criteria AC10–AC13 for secret identity, evidence preservation,
   migration, and partial-scan safety added in this revision; they are
   part of the design the user reviews for final implementation
   authorization.**
5. **"One finding" vs "group, don't merge" is unresolved.** The goal is one
   finding per issue, but RLS findings are grouped not merged, and the two
   `SUPABASE-003` findings must "stay distinct". The roadmap never says
   whether a group counts as one finding for totals, or how a group is
   represented in assessment JSON / `summary.total`. → **RESOLVED by
   §4.3 (unchanged in this revision): groups do NOT change totals;
   merges do. Confirmed by Q6 DECIDED 2026-11-30 (§13).**
6. **Canonical issue key is defined only by one example.** Only
   service-role keyed by "(secret identity, exposure channel)" is given
   (:572–575). No key format, no rule for other issue types (dependency
   CVEs, RLS, auth), no definition of "secret identity" or "exposure
   channel" (is `.env.local` vs `lib/supabase-client.ts` one channel or
   two?). → **RESOLVED by Q2 DECIDED 2026-11-30 (§13) + refinement 1:
   coarse channel `browser-exposed`; per-class keys in §4.2; "secret
   identity" is now fully defined as the project-local HMAC credential
   token in §4.10 (PD-11) — the token, not the key name, is the identity.**
7. **Interaction with the fingerprint / Phase 4 history is unspecified.**
   Phase 4 history is keyed by the `(rule_id|asset|line)` fingerprint,
   called "the authoritative identity (D2)" (PLAN-PHASE4-AUDIT.md:1579).
   Phase 5 introduces a canonical key "separate from the per-scanner
   fingerprint" (PLAN-PHASES.md:572–573) but never says whether it replaces
   the fingerprint as the finding `id`, becomes an additional field, or how
   merged findings map onto existing history records/dispositions. →
   **RESOLVED by §4.1 (PD-1/PD-6) and Q4 DECIDED 2026-11-30 (§13):
   fingerprint stays the stored `finding_id`; `canonical_id` is an
   additional field; an explicit migration maps the 4 old service-role
   ids to the new canonical id via `id_aliases` + server step 9.**
8. **Union-merge representation is unspecified.** "Union *all* fields …
   record disagreements … explicitly" (:581–583) gives no field names, no
   format for multiple CVSS/severity values, and no rule for which severity
   wins for display — in tension with "never … change severity"
   (:757–758). → **RESOLVED by §4.4 (PD-4) and Q5 DECIDED 2026-11-30
   (§13): max-severity display, authority recorded, disagreements as
   explicit fields; merges never lower severity.**
9. **"Key name" in the Trivy↔Gitleaks fix is undefined.** "Match on file +
   rule + key name, not file:line alone" (:584–585) never says which field
   is the "key name". → **RESOLVED by §4.2/§4.5 + §4.10 (PD-11): key
   name = the secret's identifier as reported by the scanner (Gitleaks
   key name, Trivy secret `RuleID`), carried as `key_name` metadata on
   the Finding — it is metadata, NOT identity. Identity is the
   credential token (§4.10); the exact mapping table is defined in §7
   (scanners.py).**
10. **Disposition rename appears in the audit but not in the Phase 5 plan.**
    The Phase 4 audit assigns the `status` → `disposition` rename to
    Phase 5 in three places (PLAN-PHASE4-AUDIT.md:1233–1238, 1490, 2075:
    "a future rename of the human field to `disposition` on the model
    (keeping `status` as a deprecated alias) is a Phase 5 cleanup, not
    Phase 4"), but PLAN-PHASES.md:562–591 never mentions it. →
    **RESOLVED by Q3 DECIDED 2026-11-30 (§13) + PD-8: the rename is in
    scope as a compatibility-preserving change — `disposition` becomes
    the canonical field, `status` stays as a deprecated alias, old
    assessment/API compatibility is preserved, and no destructive
    schema migration is performed (see §4.12).**
11. **"Sketched in parallel" vs "depends on".** "Phases 3–4 can be sketched
    in parallel with Phase 5 design, but neither should be implemented
    before Phase 2 lands" (PLAN-PHASES.md:748–750) sits alongside Phase 5
    depending on Phase 4 (:590); the design-vs-implementation boundary is
    not defined. → **RESOLVED (moot): Phases 2–4 are landed and merged;
    no action.**

---

## 3. Current implementation audit (what Phase 5 inherits)

All claims verified against the code on synced `main` (0b6d343) by two
read-only audits; file:line references are to that tree.

### 3.1 `dedupe()` is lossy first-wins — the core defect

`cli/vulnora_cli/normalize.py:122–155`. On a fingerprint collision only
these survive/merge: `first_seen=min`, `last_seen=max` (:134–135); evidence
unioned, deduped by `(file, line)`, **capped at 5** (:136–140);
`confidence` upgraded to `corroborated` iff `source_scanner` differs
(:142–143); `sources` = sorted union (:144–149). Everything else is
winner-take-all and the loser is silently discarded: `title`,
`description`, `category`, `severity`, `cwe`, `cve`, `package`,
`installed_version`, `fixed_version`, `cvss_score`, `cvss_source`,
`nvd_score`, `owasp`, `impact`, `remediation`, `provenance`,
`source_scanner` (kept only as a string inside `sources`), and
`status`/`lifecycle`/`disposition` (winner's pre-history defaults). The
docstring admits it: "First finding wins on title/description…"
(:122–131). The winner is order-determined, not quality-determined:
`CANONICAL_ORDER = ("gitleaks","semgrep","trivy","osv-scanner",
"vulnora-check")` (`scanners.py:201`); `__main__.py:196–198` re-assembles in
that order and `__main__.py:219` calls `sort_findings(dedupe(findings))`.
Any change to that tuple silently changes every merged finding's
severity/CVSS/remediation.

### 3.2 Fingerprint — verified consequences

`normalize.py:90–99`: `sha256(f"{rule_id}|{asset}|{line or ''}")[:16]`.
`source_scanner` is a parameter but **not in the hash** (scanner-independence
is intentional). Consequences, all verified:
- Line shift → new id: old id is not observed, so it resolves (if coverage
  allows) and the shifted finding appears as `new`, with no identity
  transfer. File rename → same (asset changes). Rule rename → same.
  Evidence/excerpt change alone → no id change (excerpt is not hashed).
  Scanner-version change → no id change unless it changes rule/line/asset —
  but it can silently change the surviving severity/CVSS/remediation via
  first-wins.
- Truncation to 16 hex chars (64 bits) is a real, if low-probability,
  collision surface; there is no collision handling in `dedupe()` — a
  collision would merge two unrelated findings.
- `possible_previous_id` (`history.py:590–604`, in `apply_scan`) covers
  only same-`(rule_id, asset)` line drift, single-candidate only (0 or ≥2
  candidates → `None`); investigation-only, never transfers
  identity/`first_seen`/disposition. It cannot help on rename (asset or
  rule differs). Backfill/recovery set it to `None` (`history.py:240,261`).

### 3.3 Confidence — a dedupe side-effect, not evidence

Definitions `normalize.py:26–32`: `verified` = deterministic retest / two
independent sources; `corroborated` = ≥2 independent sources agree;
`single-source`; `hypothesis` = AI only, unused. Every parser sets
`single_source` at construction (Gitleaks `scanners.py:750`, Semgrep
`:825`, Trivy `:901,926,940`, OSV `:1048`, all vulnora-check findings
`checks_nextjs_supabase.py:61,92,109,129,158,171,191`). Nothing ever
constructs `verified` or `hypothesis`. The **only** place `corroborated`
is set is `dedupe()` (`normalize.py:142–143`), and only when the colliding
finding has a different `source_scanner`. Same-scanner duplicates never
corroborate; cross-scanner findings with different `rule_id`/`asset`/`line`
never corroborate. Confidence has **no effect on resolution/coverage**:
`_has_coverage()` (`history.py:457–489`) gates only on `record["sources"]`.
Confidence is not stored in the history record at all
(`history.py:213–245` record fields: first/last_seen, lifecycle,
disposition, scanner, sources, rule_id, asset, severity, title — no
confidence/CVSS/package). Resolved findings rebuilt by
`_finding_from_record()` hard-code `confidence=single_source`
(`history.py:506`), losing a previously `corroborated` value along with
category/description/evidence/package/CVSS (`history.py:491–520`).

### 3.4 Same file+rule, multiple findings — verified against the live fixture

Assessment `014fe521fdb9` (54 findings, 8/21/21/4), cross-checked by the
coordinator:

- **GET vs POST, `VULNORA-NEXTJS-002`: TWO findings today, correctly
  distinct.** `checks_nextjs_supabase.py:80–98` emits one per handler
  (line 4 POST, line 9 GET — ids `5b19b25ec347dabc`, `6abae9529f270661`,
  same file `app/api/notes/route.ts`, same rule, both high). They are
  distinct endpoints. **Phase 5 must NOT merge them.** Test expectation:
  lines `{4, 9}` (`tests/test_validation.py:104–107`).
- **RLS: three distinct rules, four findings.** `SUPABASE-001`×1 (line 1,
  RLS disabled), `SUPABASE-002`×1 (line 3, `USING (true)`),
  `SUPABASE-003`×2 (lines 4 and 6, two policies without `WITH CHECK`) —
  same migration file, same root cause (RLS not enforced), counted
  separately (`checks_nextjs_supabase.py:153–194`). Roadmap: group, don't
  merge. The two `SUPABASE-003` findings must stay distinct.
- **Service-role exposure, counted 4× — VERIFIED, all critical.**
  One underlying secret produces four distinct finding ids (different
  rule ids, so `dedupe()` can never merge them):
  1. `jwt` (Gitleaks winner, Trivy corroborating) — `.env.local:3`,
     critical, `corroborated`, id `8dd2447e12d41b24`,
     sources `[gitleaks, trivy]` (`scanners.py:693–760`, `:912–935`).
  2. `VULNORA-NEXTJS-003` — `.env.local:3`, critical, single-source,
     id `6eb312f93cfd2e19` (`checks_nextjs_supabase.py:101–116`).
  3. `VULNORA-NEXTJS-003` — `lib/supabase-client.ts`, line `None`,
     critical, single-source, id `efdd380f18febe19`
     (`checks_nextjs_supabase.py:120–134`). Line is `None` because
     `_line_no(text,"service_role")` (`checks_nextjs_supabase.py:30–35,132`)
     is case-sensitive and the fixture line contains `SERVICE_ROLE`
     uppercase — a Phase 5 in-scope bug (check identity file, §7).
  4. Semgrep `rules.vulnora-supabase-service-role-in-code` —
     `lib/supabase-client.ts:5`, critical, single-source,
     id `b479de10d5e4965c` (`rules/vulnora-supabase.yaml:3`,
     `scanners.py:763–839`).
  A second `jwt` finding (`.env.local:2`, high, anon key, id
  `cb26ebbe185aae17`, corroborated) is a genuinely different secret, not a
  5th service-role count. Note the removed `VULNORA-NEXTJS-004` middleware
  check was deleted precisely for double-counting 001/002
  (`checks_nextjs_supabase.py:136–145`) — the same double-counting logic
  was not applied to 003.
- **Baseline impact of the collapse (computed, not assumed):** merging the
  four service-role findings into one removes 3 critical findings:
  **54 → 51, by_severity 8/21/21/4 → 5/21/21/4.** This is a validated
  fixture-baseline change requiring explicit user approval (§13 Q1).

### 3.5 Trivy↔OSV corroboration merging — brittle string equality

- Merge key is engineered: OSV prefers a CVE alias as canonical `rule_id`
  so it matches Trivy's CVE `rule_id` (`scanners.py:1019–1025`); both use
  `line=None`, so the fingerprint is `CVE|asset|`. Asset must match —
  Trivy uses `_rel(root, Target)` (`scanners.py:886–890`), OSV uses only
  the basename `src_path.split("/")[-1]` (`scanners.py:1008–1014`). At repo
  root both are `package-lock.json` and merge; a lockfile in a subdirectory
  would **not** merge (different asset strings).
- Canonical order makes **Trivy the winner** (`scanners.py:201`): the
  survivor keeps Trivy's title/description/severity (GHSA-based, `_cvss()`
  `scanners.py:236–249`), `package`/`installed_version`/`fixed_version`,
  `cvss_score`/`cvss_source="ghsa"`/`nvd_score`, `cwe` (first CWE),
  remediation ("Upgrade … to {FixedVersion}"), and `source_scanner="trivy"`.
  OSV's surviving contribution: its evidence excerpt (often dropped as a
  duplicate `(file,line)`), `confidence=corroborated`, and
  `sources=["osv-scanner","trivy"]`.
- Lost from OSV: its severity (from `database_specific.severity`,
  `scanners.py:1026–1028`, default `medium` when absent), its
  `fixed_version` (from affected ranges, `scanners.py:1033–1043`), its CWE
  list beyond the winner's first, its summary/details text, and its `cve`
  when it differs. OSV deliberately leaves `cvss_score` unset ("the numeric
  score comes from Trivy", `scanners.py:1044–1047`) — so if Trivy
  fails/unavailable, a surviving OSV-only finding has **no CVSS at all**.
- Failure mode: if OSV reports a GHSA with **no CVE alias**, `rule_id`
  stays the GHSA id (`scanners.py:1024–1025`) while Trivy uses the CVE —
  no merge, two findings for one vulnerability. (The reverse hazard —
  resolving while a producer failed — is why `reconstruct_sources` /
  `_has_coverage` exist; Phase 5's union must keep `sources` complete or
  F1 recurs.)

### 3.6 `first_seen` / `last_seen` — three different values today

- **Per-assessment (construction):** `Finding.new()` sets both to `now`
  (`normalize.py:102–117`). `dedupe()` only min/maxes within one scan's
  list (`normalize.py:134–135`) — nearly always still `now`.
- **History (authoritative):** `apply_scan()` (`history.py:523+`) — new
  finding: both `now`; re-observed: `first_seen` preserved verbatim,
  `last_seen=now`; resolved findings rebuilt from the record
  (`history.py:491–520`). Backfill: `first_seen=min(created_at)`,
  `last_seen=max(created_at)` across assessments (`history.py:250–308`) —
  explicitly "historical approximations". Server import mirrors min/max
  (`server/db.py:241–265,359–411`).
- **Consumers see different things:** the HTML report (`report.py:6–38`)
  reads the stored assessment JSON (written after `apply_scan()` mutated
  findings in place, `__main__.py:219` dedupe → `~230` `apply_scan` →
  `store.save_assessment`), so it sees history-enriched values — but it
  never displays `first_seen`/`last_seen` at all, only
  severity/confidence/provenance/evidence/remediation. Server/dashboard:
  `GET /api/assessments/{id}` and `list_findings` return snapshot
  `data_json`; `_overlay_dispositions()` (`server/db.py:771–822`) overrides
  only `status`/`disposition`/`projection_stale`, **not**
  `first_seen`/`last_seen`. The dashboard finding-detail page displays them
  (`web/src/pages/FindingDetail.tsx:40`, `web/src/api.ts:9`) — i.e. snapshot
  values, history-enriched for observed findings but stale for any finding
  whose history record later changed without a new assessment, and for
  resolved findings (rebuilt with record timestamps but stripped of all
  other fields, §3.3).

### 3.7 New defect found during this audit (not in the roadmap)

**`apply_scan` narrows `sources` on re-observation.**
`history.py:~640–670` sets `rec["sources"]=sorted(sources)` from the
current scan only. If a co-producer fails this scan, the record
**narrows** — the opposite of the server's union-only merge
(`server/db.py:416–419,499–501`) and of `repair_backfilled_sources`
(`history.py:310–334`). A narrowed record can then resolve on coverage
that the full history would have blocked (the F1 direction). Same
overwrite applies to `scanner`, `severity`, `title`. **Fix in Phase 5
(PD-7): union with stored sources on re-observation; never narrow on a
scan where a producer failed.** (Server merge already unions; the CLI
history path must match.)

### 3.8 Other verified hazards Phase 5 must not worsen

- **Severity is authority-inconsistent and string-match driven.**
  `normalize.py:1–8` header and `report.py:36` disclaimer state
  severity ≠ confidence ≠ exploitability, but nothing enforces it
  structurally. `severity` is a single field fed by incompatible
  authorities: Trivy GHSA score, OSV `database_specific.severity`, Semgrep
  `ERROR→high` mapping (`scanners.py:~815–822`) with a string-match
  override to `critical` when `"service-role" in check_id`, Gitleaks
  `critical iff SERVICE_ROLE in key_name` (key name read off disk,
  `scanners.py:720–735`). A Semgrep rule rename containing/losing
  "service-role" silently changes severity; a Gitleaks line-format change
  silently changes severity.
- **`reconstruct_sources()` guesses.** `history.py:179–208`: explicit
  `sources` win; otherwise corroborated CVE/GHSA → `{trivy,osv-scanner}`,
  `jwt` → `{gitleaks,trivy}`, any other corroborated class → union of
  `scanners_ran`, else **all five scanners**. A wrong superset blocks
  legitimate resolution (permanent `coverage_gap`); a wrong subset would
  allow unsafe resolution. It keys off the string
  `confidence=="corroborated"`, which itself is only a dedupe artefact
  (§3.3). Phase 5's explicit `contributing_rule_ids` + `sources` union
  (PD-4/PD-5) makes this reconstruction less load-bearing for new
  findings, but backfilled records still depend on it — do not remove it.
- **Cache stores pre-dedupe findings** (`scanners.py:1129–1160`
  `_cached_task`, per-scanner `ScannerResult`; `cache.py:427` re-validates
  via `Finding.model_validate`). Dedupe re-runs each scan, so cached
  results are safe — but any Phase 5 change to parser output changes cache
  keys only if the key inputs change; a normalization-only change would
  silently reuse stale cached findings (see §5.2).
- **Semgrep rule ids are namespaced on ingestion.** `check_id` arrives as
  `rules.vulnora-supabase-service-role-in-code` (stored assessment), not
  the bare rule id in the YAML — any Phase 5 rule-id canonicalization must
  handle the prefix or it will orphan history.
- **Trivy secret rule id is hardcoded `"jwt"`** (`scanners.py:926–930`)
  regardless of Trivy's actual `RuleID` (kept only in
  `Evidence.scanner_rule_id`). A non-JWT Trivy secret, or a Gitleaks rule
  rename, breaks the Gitleaks↔Trivy merge silently.
- **`summary.by_scanner` undercounts corroborating scanners; report never
  shows `first_seen`/`last_seen` or `sources`.** `store.py:55–64`;
  `report.py:6–38`. A corroborated Trivy+OSV finding counts once under
  `trivy`, so OSV's contribution is invisible in `by_scanner`. Fix: count
  by `sources` (PD-4 follow-up in §7; display-only, no totals change).
- **No collision handling for the 16-hex fingerprint; `source_scanner`
  param is dead.** `normalize.py:90–99`. Fix: detect collisions explicitly
  in `dedupe()` (two different `(rule_id, asset, line)` triples must never
  share an id — they can't, the id is derived from the triple; the real
  risk is two different issues hashing to the same 16 hex — log and keep
  both if ever observed); remove or use the unused parameter so a future
  reader doesn't assume scanner-scoped identity.

### 3.9 What is already implemented (Phase 5 does not start from zero)

| Phase 5 requirement | Already present | Remaining |
|---|---|---|
| Earliest `first_seen` / latest `last_seen` | `dedupe()`: min/max across merged findings; `apply_scan` preserves history `first_seen`, sets `last_seen=now` | Nothing for the merge itself — but both key on the current fingerprint, so they reset/split if identity changes (§4.1) |
| Preserving all scanner names | `Finding.sources: list[str]` (Correction A, declared field, survives cache round-trips); `dedupe()` unions `sources` sorted; `reconstruct_sources()` + server merge widens only | Scanner names yes; **rule IDs no** — only one `rule_id` (first wins) and one `source_scanner` per Finding. No `contributing_rule_ids` field exists. Per-evidence `scanner_rule_id` is the only place multiple rule IDs survive |
| Merged evidence | `dedupe()` unions evidence deduped by `(file, line)`, capped at 5 | Cap of 5 drops evidence; no ordering/justification rule; `_finding_from_record` rebuilds resolved findings with `evidence=[]` |
| Strongest justified confidence | `dedupe()` flips to `corroborated` when a second *different* scanner agrees | No severity/confidence reconciliation (first title/description/CVSS/package wins); no `verified` promotion, no downgrade on disagreement, no justification record |
| Canonical identity | Fingerprint is scanner-independent | No canonical-identity definition beyond the fingerprint; line drift creates a new ID by design; no `previous_id` → new-ID disposition/`first_seen` migration path (forbidden by D2 today — Phase 5 must decide explicitly if it wants one, §4.1) |
| Coverage-gated resolution | `_has_coverage` (`history.py:457–494`): resolves only if every scanner in `sources` is wanted, present, `ok`, and (Semgrep scoped) covered its asset | Depends on `sources` being complete — exactly what a Phase 5 rule-ID/source union must guarantee; an incomplete union risks resolving while a producer failed (F1 direction) |

### 3.10 Dependencies on Phases 0–4 (where Phase 5 stands)

- **Phase 1** (parallel execution, canonical order): `CANONICAL_ORDER`
  determines dedupe winners today; Phase 5 removes order-dependence by
  defining per-field merge rules. `run_all_scanners` re-orders to canonical
  order before returning (`scanners.py:1229–1232`) — keep that (determinism),
  but merges must no longer depend on it.
- **Phase 2** (reliability): `ScannerResult` statuses feed `_has_coverage`;
  union-merge must never treat a failed scanner's absence as evidence.
  The deadline-forced `timeout` and OSV exit-code handling stay as-is.
- **Phase 3** (caching): cache stores pre-dedupe normalized findings;
  normalization is not a key input → format-version bump required (§5.2).
  Trivy DB `UpdatedAt` in the key and the OSV 24 h TTL are unaffected.
- **Phase 4** (history): identity, lifecycle, disposition, backfill,
  repair, consistency, and the 16-hex gates all key on the fingerprint.
  Phase 5's canonical layer sits *above* the fingerprint (PD-1) so history
  continuity is preserved except for the single explicitly-migrated
  4→1 service-role collapse (PD-6).
- **Phase 0** (audit): the §Normalization items 1–5 (PLAN-PHASES.md:325–361)
  are the Phase 5 input; items A2/A5 are the merge rules to replace.

---

## 4. Proposed architecture and data flow

### 4.1 Two-level normalization (PD-1 — the central decision)

Keep the existing fingerprint as the stored finding identity and add a
canonical layer above it. This is the only design that preserves Phase 4
history continuity without a whole-tree re-key:

- **Level 1 — fingerprint dedupe (unchanged semantics).** `dedupe()` still
  groups by `fingerprint(rule_id|asset|line)` and still mints 16-hex ids.
  All existing history records, server PKs, PATCH gates (`_FID16_RE`),
  `acknowledge-recovery` regex, and dashboard routes keep working.
- **Level 2 — canonical grouping/merge.** After L1, a second pass groups
  L1 findings by **canonical issue key** and either merges them into one
  canonical finding (service-role, dependency aliases) or links them into
  a **finding group** without merging (RLS, related checks). The merged
  finding carries a new `canonical_id` (16-hex, `sha256(canonical key)[:16]`)
  and records its member L1 ids.

```
discovery → scanners (per-scanner Findings, single_source)
  → cache lookup/store (per-scanner, pre-dedupe)     [Phase 3, format v2]
  → L1 dedupe by fingerprint (existing, but with union merge — §4.4)
  → L2 canonical pass: canonical key → merge OR group
  → apply_scan (history, keyed by finding id; canonical id carried)
  → save_assessment (findings + resolved + finding_groups)
  → server import (mirror, projection keyed by finding id + canonical_id)
```

**PD-1 (proposed):** the stored `finding_id` stays the L1 fingerprint.
`canonical_id` is an additional, optional field. A merged canonical finding
replaces its members in the assessment's `findings` array (totals change
only for the approved 4→1 collapse); grouped findings stay as individual
findings and the group is an additional record (totals unchanged).

### 4.1a Identity consistency — `finding_id` vs `canonical_id` vs `id_aliases` (Stage 0, 2026-11-30)

Three identifiers, three distinct roles — they must never be conflated,
at any layer:

- **`finding_id` — the L1 fingerprint, stored, stable.** `finding_id`
  is `fingerprint(rule_id|asset|line)`, 16 hex, minted by L1 dedupe
  (§4.1). It is the stored identity of a finding: history records are
  keyed by it, server PKs and PATCH gates (`_FID16_RE`) match it, and
  `acknowledge-recovery` addresses it. It never changes for a given
  `(rule|asset|line)` — in particular, re-keying the identity key does
  **not** change any member `finding_id`, which is what makes
  `first_seen` and disposition continuity survive a re-key (§4.7 step 7).
- **`canonical_id` — the L2 grouping/join key.** `canonical_id` is
  `sha256(canonical key)[:16]`, 16 hex (§4.6). For a merged finding,
  the finding's `finding_id` in the post-merge assessment **is** the
  canonical id `C`, and the `canonical_id` field carries the same value
  `C` — the two agree by construction, and `C` is the id clients,
  history, and the server use to address the merged finding. For an
  unmerged finding, `finding_id` is the L1 fingerprint and
  `canonical_id` is `None`. For a grouped (not merged) finding,
  `finding_id` stays the L1 fingerprint, `canonical_id` is `None`, and
  membership is carried by `group_id` (§4.3). `canonical_id` is never a
  substitute for `finding_id` in history keys or PATCH gates; it is the
  join key that says "these member ids are this one issue".
- **`id_aliases` — old member ids → canonical.** `history.json` gains a
  top-level `id_aliases: {old_member_finding_id: canonical_id}` map
  (§4.7 step 2), mirrored by the server alias table (migration step 9,
  §6). Member history records are retained, marked `superseded_by: C`,
  never deleted. The map is consulted **before** every lookup, at every
  layer: CLI history lookup (`apply_scan` resolves each observed member
  id through `id_aliases` before lookup, §5.1), server projection
  (list/get finding resolves an old id to the canonical finding for
  display, §6/§8), PATCH (an old member id returns 200 on the canonical
  finding with `finding_id` = canonical id and `resolved_from` = the old
  id, §8), disposition transfer (the disposition lives on the canonical
  record, keyed by `project_id` + canonical id, and is project-level per
  Correction C — it is consistent across old and new assessment views),
  and re-key migration (the alias map is re-pointed to the new canonical
  id `C'` and the old canonical record is marked `superseded_by: C'`;
  the original member ids keep resolving — now to `C'` — §4.7 step 7).
  Old assessment snapshots are never rewritten, so an old id can arrive
  from a historical view at any time; resolving it is the normal path,
  not an error (404 only if neither the old id nor any canonical id
  exists). **Tests must prove old-ID resolvability at every layer:**
  T-43 (CLI history lookup), T-44 (server projection), T-45 (PATCH after
  a re-key), in addition to the existing T-12 (alias resolution /
  acknowledge-recovery) and T-24 (old-ID PATCH, pre-re-key).

### 4.2 Canonical issue keys (PD-3 — per-class definitions; Q2 needs approval)

| Issue class | Canonical key (components; secret-bearing components are tokens, never raw values) | Example |
|---|---|---|
| Service-role / secret exposure | `("service-role", credential_token, channel)` where `credential_token` is the project-local HMAC credential token defined in §4.10 (PD-11) — a 16-hex digest of the underlying credential value, never the value itself — and `channel` is a **coarse** exposure channel: `browser-exposed` (env file with `NEXT_PUBLIC_` + client code both ship to the browser). The key name (e.g. `SUPABASE_SERVICE_ROLE_KEY`) is recorded as `key_name` metadata on the finding and is **not** part of the identity: two distinct credentials sharing a key name produce different tokens and must NOT merge; the same credential under two different key names produces one token and merges. This yields **1 finding** for the fixture's service-role key. | `service-role:a1b2c3d4e5f60718:browser-exposed` |
| Dependency vulnerability | `("cve", alias_set, normalized_asset)` where `alias_set` is the sorted set of CVE/GHSA aliases from all sources and `normalized_asset` is the repo-relative lockfile path (fixes the Trivy-rel vs OSV-basename mismatch, §3.5). A GHSA with no CVE alias merges with the same GHSA, not with a CVE. | `cve:{CVE-2026-…,GHSA-…}:package-lock.json` |
| Secret (non-service-role) | `("secret", canonical_rule, credential_token, file)` — file-scoped, so the same credential in two files stays distinct (a credential committed in two files is two exposures); line-drift tolerant (no line in the key). A secret finding whose credential cannot be resolved (`credential_token is None`, §4.10) gets **no canonical key at all** (`canonical_id = None`) and is never merged; it may be grouped as related by `("secret-unresolved", key_name, file)` (§4.3). | `secret:secret-jwt:a1b2c3d4e5f60718:.env.local` |
| Auth check (VULNORA-NEXTJS-001/002) | No canonical merge: key = fingerprint (one finding per handler/file:line). GET vs POST stay distinct by construction. | — |
| RLS checks | No canonical merge: group key `("rls", table, migration_file)` links 001/002/003 findings into one group; members stay separate. | `rls:notes:001_init.sql` |
| Semgrep custom rules | No canonical merge beyond fingerprint, except via the classes above (service-role rule maps into the service-role key). | — |

**Q2 DECIDED 2026-11-30:** coarse channel `browser-exposed` → **1
finding**, baseline 51 (5/21/21/4). The per-asset alternative (2 findings,
baseline 52) is rejected. The user's refinement is incorporated: the
coarse channel alone does not distinguish credentials — the credential
token (§4.10, PD-11) does. Two different credentials exposed through the
same channel are two findings; the same credential exposed through an
env file and through client code is one finding.

### 4.3 Finding groups / related findings (PD-2b)

New model, stored additively in the assessment JSON and in the server's
assessment `data_json` (no new server table in Phase 5):

```python
class FindingGroup(BaseModel):
    id: str            # 16-hex sha256("group|" + group_key)[:16]
    kind: str          # "rls-table" | "related-checks" | ...
    key: str           # human-readable group key, e.g. "rls:notes:001_init.sql"
    title: str         # e.g. "Row Level Security not enforced on table notes"
    member_ids: list[str]   # L1 finding ids, sorted
    member_rule_ids: list[str]
```

Rules: a group never changes `summary.total`; members keep their own
severity/disposition/lifecycle; a group is created only when ≥2 findings
share the group key; the two `SUPABASE-003` findings are members of the same
RLS group but remain distinct findings. Phase 8 renders a group as one row
with expandable members (PLAN-PHASES.md:653–655) — Phase 5 only produces the
data.

### 4.4 Union merge rules (PD-4 — replaces first-wins)

For a canonical merge of L1 findings into one canonical finding, per field:

| Field | Merge rule | Disagreement recorded as |
|---|---|---|
| `sources` | sorted union (existing) | — |
| `contributing_rule_ids` (new) | sorted union of member `rule_id`s | — |
| `evidence` | **complete union, no storage cap (PD-12, Q7 MODIFIED 2026-11-30):** union deduped by `(file, line, scanner_rule_id)`, ordered by (file, line, scanner), every surviving excerpt retained in the stored finding and in the assessment JSON. Presentation limits apply only in report rendering (§4.4a). There is no `evidence_truncated` field on the stored model — a truncation flag must never substitute for retained evidence. | — (completeness is asserted by test, §10 T-4/T-27) |
| `title` / `description` | longest (most informative) member value; ties → canonical-order winner; losing values preserved in `merged_from: [{id, title, description}]` (new, capped at the member count) | `merged_from` |
| `severity` | **max** across members (severity order critical > high > medium > low > info); display severity never lowered by a merge | `severities_by_source: {source_scanner: severity}`; `severity_disagreement: bool` |
| `cvss_score` / `cvss_source` | keep per-source scores in `cvss_by_source: {source: score}`; display `cvss_score` = the score from the highest-authority source that has one (authority: `nvd` > `ghsa` > `osv`), `cvss_source` names it | `cvss_by_source` |
| `fixed_version` | union in `fixed_versions: list[str]` (sorted); display `fixed_version` = the highest version in the union (semver compare; non-semver values listed, display = first sorted) | `fixed_versions` |
| `remediation` | union of distinct remediations in `remediations: list[str]`; display `remediation` = the longest | `remediations` |
| `cwe` / `cve` / `package` / `installed_version` | union where multi-valued (`cwes: list[str]` new for the loser's CWEs beyond the first); single-valued fields keep the max-severity member's value and record the others in `merged_from` | `merged_from`, `cwes` |
| `confidence` | `corroborated` if ≥2 distinct scanners contributed, else `single-source`; `verified` remains unused (no deterministic retest exists) | — (derivable from `sources`) |
| `first_seen` / `last_seen` | min / max across members (existing) | — |
| `category` / `owasp` / `impact` / `provenance` / `status` / `lifecycle` / `disposition` | winner = the max-severity member's values; losers' values in `merged_from` | `merged_from` |

Invariant (testable, §10): **no information lost** — every member's
`rule_id`, `source_scanner`, evidence, CVSS, fixed version, remediation and
severity is recoverable from the merged finding's new fields. A merge must
never lower the display severity below the max member severity (standing
rule: never change severity to improve appearance).

### 4.4a Evidence preservation (PD-12 — Q7 MODIFIED 2026-11-30; supersedes the Stage 1 PD-10 storage cap)

The stored `Finding` carries the **complete** deduplicated evidence union.
There is no storage cap and no `evidence_truncated` field on the stored
model (the Stage 1 proposal of "cap 5 → 10 with `evidence_truncated`"
is withdrawn in this revision — the user explicitly forbade discarding
evidence after ten excerpts and forbade treating a truncation flag as a
substitute for retaining evidence).

- **Storage:** `dedupe()` (§3.1) loses its `len(existing.evidence) < 5`
  guard; the L2 canonical merge unions member evidence with the same
  dedupe key `(file, line, scanner_rule_id)`. The assessment JSON always
  contains every surviving excerpt. The `Evidence` model gains one
  optional field for the partial-scan rule (§4.11):
  `observed_this_scan: bool = True` (default `True`, so old evidence
  validates; carried-forward evidence is written `False` at merge time,
  §4.11).
- **Presentation only:** `report.py` renders the first 10 excerpts and
  an expand control revealing the rest — a plain HTML `<details>` element
  (`<summary>Show all N excerpts</summary>`), no JavaScript, no
  framework, works offline. The report must state the total excerpt
  count; it must never imply 10 is all there is.
- **Knock-on effects (stated, no further action):** cached findings
  (`cache.py`) carry the full evidence union, so cache entries grow by
  the size of the extra excerpts — bounded by the number of distinct
  `(file, line, scanner_rule_id)` items per finding, small in practice
  (the vulnerable fixture's largest merged finding carries ≤ 6 excerpts
  today; the growth is from previously-dropped excerpts, not new data).
  Server `findings.data_json` grows the same way. Neither changes cache
  key inputs, TTLs, or the format-version bump (§5.2); the growth is a
  storage cost, not a correctness risk. The `Finding` model change is
  the removal of `evidence_truncated` (§4.6) and the addition of
  `observed_this_scan` on `Evidence`.

### 4.4b Stage 3–4 spec-affecting deviations (recorded 2026-11-30)

The Stage 3/4 implementation pinned five behaviours the §4.4 table
leaves open; they are recorded here so the spec and the code stay
consistent (Stage 5 reuses the same helpers for the L2 merge):

- **`merged_from` includes the winner.** `merged_from` lists ALL
  members of a merge, including the max-severity winner — the §9
  invariant ("every member id appears in `merged_from`") is only
  checkable if the winner is listed, and a merge that omitted the
  winner would silently lose the winner's own record.
- **`_highest_version` non-semver rule.** When every fixed version
  parses as semver, the display `fixed_version` is the semver max;
  when ANY value is non-semver, the display is the first value in
  sorted order (not a semver max over the semver subset, which would
  silently drop the non-semver value from consideration). All values
  are listed in `fixed_versions` either way.
- **`nvd_score` keeps the winner's value.** The display `cvss_score` /
  `cvss_source` follow the nvd > ghsa > osv authority order
  (§4.4), but the separate `nvd_score` field is NOT a display
  candidate: it keeps the max-severity winner's value, so a merge
  never invents an NVD score the winner did not carry.
- **`source_scanner` = canonical-order-first member.** The merged
  finding's single `source_scanner` is the member earliest in
  canonical scanner order (`gitleaks`, `semgrep`, `trivy`,
  `osv-scanner`, `vulnora-check`) — deterministic and independent of
  input order. The full contributor list lives in `sources` (sorted
  union); `source_scanner` is only the display representative.
- **`dependency_alias_set` filters CVE-/GHSA- prefixes, no stored
  aliases field.** The dependency alias set is derived per merge from
  (`rule_id`, `cve`, `contributing_rule_ids`) and keeps only ids
  starting `CVE-`/`GHSA-`; there is no stored `aliases` field on the
  finding. Stage 5 derives the set the same way in
  `canonical_key_for`, so the L2 dependency key and the L1 alias
  logic cannot drift apart.

### 4.5 Rule-id aliasing — replacing the Trivy `jwt` hack (PD-9)

- Add a **secret-rule alias table** in `scanners.py` (or `normalize.py`,
  decide in Stage 0): maps `(scanner, native_rule_id)` → `canonical_rule`.
  Trivy secret findings use Trivy's actual `RuleID` as `rule_id` and look
  up `canonical_rule` (e.g. Trivy `jwt` → `secret-jwt`; any other Trivy
  secret rule id → its own canonical rule, no silent `jwt` fallback).
  Gitleaks `jwt` → `canonical_rule="secret-jwt"`. The L2 secret key uses
  `canonical_rule`, not the native id — so a Gitleaks rename or a non-JWT
  Trivy secret no longer silently un-merges or mis-merges.

  **Option A bridge (Stage 3, 2026-11-30 — coordinator decision, recorded
  here so the §4.5 text above is not misread as Stage 3 behaviour).**
  Trivy's native secret `RuleID` is `jwt-token`, not `jwt` (verified by
  running Trivy directly on the fixture: `.env.local` lines 2 and 3 both
  report `jwt-token`). Changing the stored `rule_id` to the native value
  in Stage 3 would split both Trivy secret findings from their Gitleaks
  counterparts (fingerprints `ee15ed89`/`83a2290f` vs `8dd2447e`/`cb26ebbe`)
  and take the fixture 54 → 56 mid-sequence, violating Stage 3's
  totals-unchanged requirement. So Stage 3 populates `canonical_rule`
  from the native `RuleID` via the alias table — `(trivy, "jwt-token") →
  "secret-jwt"`, `(gitleaks, "jwt") → "secret-jwt"` — while KEEPING the
  stored Trivy `rule_id="jwt"` as an explicitly-marked temporary bridge
  (`scanners.py`, "TEMPORARY Phase 5 bridge" comment). The alias table
  lives in `normalize.py` (pure functions the Stage 5 canonical pass
  reuses; `scanners.py` only populates `canonical_rule` at parse time).
  The stored `rule_id` becomes the native value in **Stage 5**, in the
  same change as the L2 canonical merge, so fixture totals go 54 → 51
  directly and never 56. Do not remove the bridge comment until then.
  The last bullet below ("`rule_id` itself is never rewritten by Phase
  5") is therefore superseded for the Trivy secret rule_id only, and
  only in Stage 5 as described here.

  **L2 canonical_rule recompute (Stage 5, 2026-11-30 — coordinator
  decision, recorded here and in §5.2).** A warm scan can serve a
  pre-Stage-3 v2 cache entry whose finding lacks `canonical_rule`
  (stored before Stage 3 populated it). Do NOT bump the cache format
  to v3 — that would contradict Stage 1's T-15/AC6, which promise v2
  is the Phase 5 bump. Instead the L2 pass (`canonical_key_for`)
  RECOMPUTES `canonical_rule` when it is missing, deterministically
  from (`source_scanner`, `rule_id`) via the alias table / prefix-strip
  rule, and sets it on the finding so stored output is complete.
  `canonical_rule` is a pure function of (`scanner`, `rule_id`), so
  this recomputation is exact, not a guess. The alias table also maps
  the bridge-era Trivy rule_id `"jwt"` → `"secret-jwt"`, so a stale
  cached Trivy finding (stored `rule_id="jwt"`) recomputes exactly the
  same class as a fresh parse (native `"jwt-token"`). Only the classes
  Stage 3 populated at parse time are recomputed (Semgrep findings and
  Gitleaks/Trivy secrets); dependency/misconfiguration findings never
  carried a `canonical_rule` and still do not. Regression test T-46.
  AC1's final count will be corrected at the end of Phase 5 once all
  tests exist (T-46 added in Stage 5); nothing is renumbered.

  **Stage 5 clarification — singleton secret/service-role groups
  (2026-11-30).** A secret/service-role group with a SINGLE L1 member
  still produces a canonical finding (`id` = `canonical_id` =
  `sha256(canonical key)[:16]`). Canonical identity for secrets is a
  pure function of the canonical key and must not depend on how many
  producers reported this scan or on cache warmth: a stale v2 cache
  entry L1-merges the Gitleaks+Trivy secret pair into one member,
  while a fresh parse yields two — both must produce the same
  canonical id, or the finding's id (and lifecycle) would flip with
  cache state. §4.7 already assumes this: it names the old anon L1 id
  `cb26ebbe` as joining `id_aliases` in Stage 6, i.e. the anon finding
  IS a canonical finding on every scan. Dependency singletons stay
  fingerprint-identified: L1 already unifies Trivy+OSV under one CVE
  id, so no L2 identity is needed until ≥2 members share a key (and
  re-keying every dependency finding would churn history for no
  grouping gain).
- Semgrep: `canonical_rule` strips the `rules.` namespace prefix
  (`rules.vulnora-supabase-service-role-in-code` → canonical
  `vulnora-supabase-service-role-in-code`); the stored `rule_id` is
  unchanged (fingerprint stability).
- OSV/Trivy dependency aliasing: canonical vulnerability identity uses the
  alias set (CVE + GHSA), not a single preferred id; the asset is
  normalized to the repo-relative path on both sides (fixes §3.5).
- `rule_id` itself is never rewritten by Phase 5. Only the new
  `canonical_rule` / `canonical_id` / `canonical_key` fields carry the
  normalized view.

### 4.6 New `Finding` fields (PD-5 — all optional with defaults)

Per the Correction A precedent (Pydantic drops unknown fields; new fields
must be declared with defaults or old assessments/cache entries fail
validation):

```python
canonical_id: str | None = None          # 16-hex, sha256(canonical key)[:16]; None = no canonical merge
canonical_key: str | None = None         # redacted human-readable key (token-bearing, never raw secret)
canonical_rule: str | None = None        # aliased rule class (PD-9)
credential_token: str | None = None      # 16-hex HMAC credential token (PD-11); None = unresolved
key_name: str | None = None              # secret identifier as reported (metadata, NOT identity)
contributing_rule_ids: list[str] = []    # sorted union of member rule_ids
cvss_by_source: dict[str, float] = {}    # source -> CVSS
fixed_versions: list[str] = []           # union
remediations: list[str] = []             # union
severities_by_source: dict[str, str] = {}
severity_disagreement: bool = False
cwes: list[str] = []                     # union of CWE ids
merged_from: list[dict] = []             # [{id, rule_id, source_scanner, title, description, severity, ...}]
disposition_conflict: list[dict] = []    # [{finding_id, disposition, disposition_updated_at}] (PD-6)
member_coverage: dict[str, str] = {}     # canonical only: member_id -> "observed"|"resolved"|"gap" (PD-13)
group_id: str | None = None              # FindingGroup id this finding belongs to
related_finding_ids: list[str] = []      # other members of the same group
# REMOVED in this revision (Q7 MODIFIED): evidence_truncated — no storage cap (PD-12).
```

`Evidence` gains one optional field (PD-12/PD-13):

```python
observed_this_scan: bool = True  # False = carried forward from history, not observed this scan
```

`status` / `disposition` (PD-8, Q3 DECIDED — see §4.12): `disposition`
becomes the canonical human-disposition field; `status` is kept as a
deprecated alias (see §4.12 for the exact compatibility rules). No other
existing `Finding` field changes type or meaning.

Plus top-level assessment JSON: `finding_groups: list[FindingGroup] = []`
(additive; default empty so old assessments validate).

### 4.7 History migration for the 4→1 collapse (PD-6)

The only place Phase 5 changes finding identity. On the first Phase 5 scan
of a project (and on server import of a Phase 5 assessment):

1. The CLI computes the canonical merge and produces the canonical finding
   with `canonical_id = C` and members `M1..M4` (the four old L1 ids).
2. `history.json` gains `id_aliases: {old_id: canonical_id}` (new top-level
   key, additive). `apply_scan` resolves each observed member id through
   `id_aliases` before lookup, so the canonical record is found.
3. The canonical history record is created by merging the four member
   records: `first_seen = min(member first_seen)`,
   `last_seen = now`, `sources` = union, `disposition` = per the transfer
   rule below; member records are marked `superseded_by: C` (retained, never
   deleted — audit trail) and are no longer observed as separate findings.
4. **Disposition transfer rule (Q4 DECIDED 2026-11-30):** if any member
   carries a human-set disposition (`acknowledged`, `false-positive`,
   `resolved`), the canonical record takes the **most recently updated**
   human disposition. **Equal-timestamp tie-break (PD-14, judgement call
   — the user did not specify it):** when two or more members carry
   different human dispositions with exactly equal
   `disposition_updated_at` values (including both `None`, which can
   happen for backfilled records), the winner is the member with the
   lexicographically smallest `finding_id`. The rule is deterministic
   and total: compare `(disposition_updated_at, finding_id)` with
   `None` treated as the earliest possible timestamp, and take the
   maximum timestamp, breaking ties toward the smallest id. Every
   member whose human disposition differs from the transferred one is
   recorded in the canonical record as `disposition_conflict:
   [{finding_id, disposition, disposition_updated_at}]` (all losers,
   not just the first); if all members agree (or only one carries a
   human disposition), `disposition_conflict` is empty. The user can
   re-set the disposition via PATCH afterwards. `open` never overrides
   a human disposition. `disposition_unrecoverable` transfers if any
   member has it set (and then the canonical disposition is `unknown`,
   per the Phase 4 recovery rules).
5. Server migration step 9 (§6) mirrors the mapping in SQLite; the
   consistency endpoint resolves aliases before comparing.
6. Old assessment snapshots are **never rewritten** — their `data_json`
   keeps the old ids (historical record). PATCH/`get_finding` on an old
   `aid` addresses the old id; the server resolves it through the alias
   map for display and redirects disposition writes to the canonical
   record (PD-14, §8: PATCH on an old member id returns 200 on the
   canonical finding with `resolved_from` naming the old id).
7. **Re-keying is a re-migration, not a new code path.** If the identity
   key changes (§4.10 — key file lost, corrupt, or regenerated), the
   computed `canonical_id` for the same credential changes, so the
   alias map's target for the member ids no longer matches the newly
   computed canonical id. `apply_scan` detects this (alias target ≠
   computed canonical id) and re-runs the PD-6 migration: the old
   canonical record is marked `superseded_by` the new canonical id
   (retained, never deleted), the alias map is re-pointed to the new
   canonical id, and the new canonical record is created with
   `first_seen` = min of member `first_seen` (member records are keyed
   by L1 fingerprint ids, which re-keying does not change, so first_seen
   continuity survives) and disposition transferred from the superseded
   canonical record by the same rule as step 4 (most recent wins,
   conflicts recorded). The scan prints a visible warning that the
   identity key changed and canonical ids were re-migrated. No data is
   lost; the visible discontinuity is that the canonical finding gets a
   new id and appears as `new` in that scan's lifecycle summary.

**Predecessor rule (Stage 6, coordinator decision, 2026-11-30).**
Stage 6's `_migrate_canonical` claims D2-style single-candidate
predecessors as members: a record with the same `(rule_id, asset)` as
a merged member, exactly one such candidate, unobserved this scan,
not yet superseded, not itself a canonical record (`member_ids`
absent), and not already a member elsewhere. The coordinator PROVED
this correct for the real case: `f8fa9be3` is the same
`VULNORA-NEXTJS-003` finding on `.env.local` line 3 as `6eb312f9`,
orphaned only because the pre-freeze fingerprint formula was
`sha256("rule|asset")[:16]` with no line (verified:
`sha256("VULNORA-NEXTJS-003|.env.local")[:16] == f8fa9be3ac3b5754`).
ACCEPTED with the guards as implemented (unobserved +
single-candidate + not-superseded + not-canonical +
not-a-member-elsewhere). Post-Phase-5 member records are always
superseded when migrated, so the mechanism can only catch legacy
orphans and never-migrated records. Residual risk: a legacy orphan
that is a genuinely different issue sharing `rule_id` + `asset` with
a new member could be absorbed — `first_seen` / disposition transfer
would then be wrong; the single-candidate + unobserved guards bound
but do not eliminate this. Regression test (Stage 7,
`tests/test_canonical_history.py`): two distinct unobserved records
sharing `(rule_id, asset)` with a canonical member (≥2 candidates)
→ NEITHER is absorbed (no alias entry, no `superseded_by`,
canonical `first_seen` = min of true members only).

The PD-1b fallback (grouping-only, no collapse) is **not** used — Q4
approved PD-6. It remains documented here only as the rejected
alternative.

**Stage 5 member count under Option A (§4.5 bridge — 2026-11-30).**
"4→1" in this plan refers to the **pre-Stage-5** finding count: the four
L1 service-role findings present after Stage 4 (the L1-merged Gitleaks +
Trivy `jwt` finding, 003 env, 003 client, Semgrep) collapse to one
canonical finding (54 → 51). In Stage 5 itself the L2 merge has **five**
service-role L1 members — Gitleaks `jwt`, Trivy `jwt-token` (native
`rule_id`, split from Gitleaks by the Stage 5 id change), 003 env, 003
client (with its new line from the §4.8 fix, hence a new id), Semgrep —
and **two** anon members (Gitleaks `jwt` line 2, Trivy `jwt-token` line
2, forming the separate anon finding); `merged_from` lists all members
of each canonical finding. The PD-6 migration merges the pre-existing
history records **found by member id** and **skips members with no
record**: the new Trivy `jwt-token` ids (`ee15ed89` line 3,
`83a2290f` line 2) and the new 003-client id have no pre-existing
history record, so the migration must not fail or fabricate a record
for a missing member — it merges what it finds. Their old ids (the
shared Trivy/Gitleaks `jwt` ids `8dd2447e`/`cb26ebbe` and the old
003-client id `efdd380f`) are the ones that join `id_aliases`.

### 4.8 In-scope fixes found by this audit (PD-7)

- **`apply_scan` sources narrowing** (§3.7): union with stored sources on
  re-observation; never narrow. (Server already unions.)
- **`vulnora-check` 003 line `None`** (§3.4 item 3): make `_line_no`
  case-insensitive (fixture line is `SERVICE_ROLE`). This changes that
  finding's fingerprint (`rule|asset|` → `rule|asset|5`?) — wait: the
  finding is in `lib/supabase-client.ts`; the service-role line is line 5
  (Semgrep reports line 5). After the fix the 003 client finding gains a
  line and a new fingerprint id. It is a member of the canonical merge, so
  its old id joins `id_aliases` like the others. Do this fix in the same
  change as the canonical merge, not before, so the id change is covered
  by the migration.
- **Do NOT fix in Phase 5:** `_finding_from_record` stripping resolved
  findings (§3.3) is a display-fidelity issue, not a normalization defect;
  leave it unless a Phase 5 test needs it (record as follow-up for
  Phase 8). `summary.by_scanner` undercount (§3.8) is a one-line display
  fix (count by `sources`); include it — it is a direct consequence of
  the union merge.

### 4.9 Out of scope (explicit)

- No severity re-derivation table beyond the max-wins display rule and
  recorded disagreements (a full per-class severity authority table is
  Phase 6/7 work; the string-match overrides in `scanners.py:720–735,
  ~815–822` stay, documented as tech debt).
- No `verified` confidence promotion (no deterministic retest exists).
- No applicability/reachability fields (A7, Phase 7).
- No website/DAST, no auto-remediation, no scanner isolation.
- No changes to scanner binaries, rule YAMLs (except reading them), or
  fixture files. The vulnerable fixture's *findings* change (54→51) by
  design of the approved collapse; the fixture *source files* do not change.

### 4.10 Secret identity — project-local credential token (PD-11; Q2 refinement, user-required)

**Problem.** The Stage 1 key `("service-role", key_name, channel)` is
insufficient: two distinct credentials can share the same key name (e.g.
a rotated key still called `SUPABASE_SERVICE_ROLE_KEY`, or the same
variable name in two environments with different values), and they would
wrongly merge into one finding. Key name is metadata, not identity.
Identity must be derived from the underlying credential value — without
retaining or uploading that value anywhere.

**Design (all of it normative for implementation).**

- **Token construction.** `credential_token = HMAC-SHA256(identity_key,
  normalized_value)[:16 hex]` — i.e. the first 16 hex characters (64
  bits) of the HMAC. The full HMAC is never stored; only the 16-hex
  truncation is stored (in `Finding.credential_token`, in
  `canonical_key`, and in history records). Truncation to 64 bits is
  justified three ways: (i) collision resistance is ample for
  per-project credential correlation — the birthday bound is ~2^32
  credentials for a 50% collision, and a project holds single-digit
  secrets; a collision would require two distinct credentials in the
  same project, same class, same channel, whose tokens collide
  (probability ~2^-64 per pair); (ii) 16 hex characters survive the
  defence-in-depth re-redaction in `save_history`/`save_assessment`
  (`privacy.py: _HEX_TOKEN` redacts only `\b[0-9a-f]{32,}\b` and
  `_GENERIC_TOKEN` only ≥32-char tokens), so the token is not destroyed
  when findings are re-redacted on save — a 64-hex token would be; (iii)
  a shorter stored value minimises accidental exposure surface. The
  HMAC input is the normalized credential value **only** — the token
  identifies the credential; the canonical key tuple
  `(class, token, channel)` identifies the issue. (Judgement call: the
  class/channel are deliberately *not* mixed into the HMAC, so the same
  credential value keeps one token across classes — the canonical key
  still separates the issues.)
- **Value normalization** (one shared helper, `normalize_secret_value()`,
  used by every resolution path so all scanners agree on the same value):
  strip surrounding whitespace including `\r`/`\n`; strip one layer of
  matching surrounding single or double quotes; strip surrounding
  whitespace again; empty after normalization → unresolvable. The value
  is otherwise **case-sensitive — never lowercased** (JWTs are
  case-sensitive; lowercasing would merge distinct credentials and split
  identical ones across scanners). No internal modification: no comment
  stripping, no `;` handling, no truncation. Split on the **first** `=`
  only, so base64 padding `=` at the end of a value is preserved.
- **Where the raw value comes from (read the code first — this is
  grounded, not assumed).** Scanner outputs never carry the raw value:
  Gitleaks is invoked with `--redact` (`scanners.py:705–711`), so its
  `Secret` field is already `***REDACTED***`; Trivy masks secret values
  with asterisks (`scanners.py:916`); Semgrep matches code, never a
  value; Vulnora checks hold file lines in memory. The raw value is
  therefore recovered **in memory, at scan time, from files inside the
  scanned project tree only** — never from process environment, never
  from files outside the tree, never from scanner output:
  - *Gitleaks* (`run_gitleaks`, `scanners.py:719–741`): the code already
    reads the matched line from disk to extract the key name
    (`ftext[line_no - 1].split("=", 1)[0].strip()`). Extend that same
    read: the RHS after the first `=` is the candidate raw value.
    Normalise → HMAC → drop the value. No new file reads.
  - *Trivy secrets* (`scanners.py:917–935`): the finding carries target
    file + `StartLine`; re-read that line from disk the same way. The
    `Match` field is masked and must NOT be used as a value source.
  - *Semgrep service-role* (`scanners.py:763–839`) and *Vulnora check
    003 client-code* (`checks_nextjs_supabase.py:120–134`): neither sees
    a value — both see a key *name* referenced in code. Resolve the
    name via `resolve_env_credential(key_name, root)`: scan the
    project's `.env*` files (`discovery.env_files` — files whose name
    starts with `.env`, `discovery.py:82–84`) **in memory**, parse
    `KEY=value` lines, and resolve the key name under the
    unambiguous-only precedence rule below. The env-var name is extracted
    from the matched code: for Semgrep, from the matched excerpt
    (`process.env.<NAME>` / `import.meta.env.<NAME>` references, or a
    `[A-Z][A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*` token in the excerpt); for
    the 003 client-code check, from the client file text (same pattern,
    first match in file order). If no env-var name can be extracted, or
    the name is not defined in any project `.env*` file, the finding is
    unresolved (below).
  - **Env-var name extraction preference rule (Stages 1–2, 2026-11-30;
    implemented in `identity.extract_env_var_name`).** When the matched
    code contains several `process.env.<NAME>` / `import.meta.env.<NAME>`
    references, prefer one whose name contains `SERVICE_ROLE` (a client
    file also references e.g. the public URL first); otherwise take the
    first reference; if there is no `process.env` / `import.meta.env`
    reference at all, fall back to a bare
    `[A-Z][A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*` token in the text. This is
    the rule the code already implements; it is recorded here so the doc
    and the code stay consistent.
  - **Env-file precedence rule (unambiguous-only — Stage 0, 2026-11-30;
    supersedes and withdraws the earlier "first file (sorted order)"
    rule).** `resolve_env_credential` collects *every* definition of
    the exact key name across *all* project `.env*` files. Sorted file
    order is used only for deterministic iteration, never to select a
    winner. Each candidate value is normalized with
    `normalize_secret_value()` first; candidates empty after
    normalization are discarded. Let D be the set of distinct normalized
    values: (a) exactly one definition → resolves to that value; (b)
    several definitions with exactly one distinct value (the same
    credential repeated in multiple files) → resolves to that value;
    (c) two or more distinct values — whether across different files,
    within a single file, or a majority agreeing with one dissenting
    value — → **UNRESOLVED**: no token is computed, the finding gets
    `credential_token = None` and `canonical_id = None`, and it is never
    merged on key-name alone (see the unresolved fallback below). No
    file precedence, no majority vote, and no "first definition wins"
    may pick between distinct values: env loading order varies by
    framework and tooling, so no file order can be trusted to identify
    the credential actually used at runtime, and guessing would silently
    merge distinct credentials or attribute the wrong credential. The
    unresolved state is visible in the finding (`canonical_key` is
    `None`) and the report renders "credential identity unresolved —
    ambiguous env definitions" for this case, distinct from the
    not-found case. Tests T-39–T-42 (§10) pin this rule.
  - *Vulnora check 003 env-file* (`checks_nextjs_supabase.py:101–116`):
    the check already holds the matched line; key = LHS, value = RHS
    after the first `=` — normalise → HMAC → drop.
  - The resolution helper reads files only under `root`, honours the
    same symlink-safety as discovery, logs nothing, and stores nothing:
    parsed values exist only as function-local variables and are
    dropped (references released) immediately after the HMAC.
    Resolution is best-effort and never fails the scan.
- **Raw-value lifetime in memory (Stage 0, 2026-11-30).** A raw
  credential value is held only in the narrowest local scope needed to
  compute its HMAC: it is passed only as a function argument to
  `normalize_secret_value()` / `credential_token()` /
  `resolve_env_credential()`, and the reference is dropped immediately
  after the HMAC returns. A raw value is never stored in an object
  attribute, a `Finding` field, a cache entry, an assessment, a log
  line, an error message, or an exception, and is never copied beyond
  the single normalization step. **No secure erasure is claimed, and
  none is attempted: CPython strings are immutable and may be interned
  or copied by the interpreter, so they cannot be reliably zeroed.**
  The mitigation is minimising lifetime and scope — compute the HMAC
  and drop the value immediately — not erasure. Any earlier wording in
  this document suggesting a value is "overwritten" in memory is
  withdrawn; "dropped" means the reference is released, not that the
  bytes are wiped.
- **Unresolved credentials (conservative fallback).** If the value cannot
  be resolved — no `=` on the matched line, empty after normalization,
  line unreadable, key name not found in any project `.env*` file, the
  key name has two or more distinct values across the project's `.env*`
  files (ambiguous — precedence rule above), or
  the scanner that produced the finding is served from cache with no
  token recorded — the finding gets `credential_token = None` and
  `canonical_id = None`: it is **never merged** with any other finding,
  token-bearing or not, on key-name alone. Unresolved findings with the
  same key name in the same file may be *grouped* as related
  (`("secret-unresolved", key_name, file)`, §4.3), never merged. The
  assessment and the CLI output must make the unresolved state visible
  (the finding's `canonical_key` is `None`; the report renders
  "credential identity unresolved — not merged" rather than silently
  presenting it as a singleton).
- **Key storage.** File: `<project>/.vulnora/identity.key`. Contents:
  exactly 64 lowercase hex characters (32 random bytes,
  `secrets.token_hex(32)`) plus a trailing newline. Created once, on
  first need, with `os.open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600)`
  (atomic creation; on `FileExistsError`, read the existing file —
  race-safe). Permissions are `0600` and are verified on every read
  (`stat.S_IMODE == 0o600`; if more permissive, `chmod` to `0600` and
  warn — never fail). The file lives under `.vulnora/`, which
  `.gitignore` excludes wholesale (`.vulnora/` line, verified) — it is
  never committed. It is never included in assessments, HTML reports,
  server uploads, or CLI output, and its contents are never logged or
  printed — not even in diagnostics. The key is loaded **once per scan**
  in `__main__.py` before `run_all_scanners` and passed to the scanner
  parsers and `run_checks`, so every finding in one scan uses the same
  key. The key file travels with the project tree on move/copy (unlike
  `project_id`, which is path-derived): tokens stay stable across a
  move, and a copied tree keeps correlating — that is intended, the key
  identifies credentials *in that tree*.
- **Key lifecycle.** Generation: `secrets` module (CSPRNG). No rotation
  in Phase 5 (rotation is deferred to a future phase). Missing file →
  generate + print a visible warning (`identity key created`). Corrupt
  file (wrong length, non-hex characters, empty) → generate a new key,
  atomically overwrite the file (temp file + `os.replace`, mode `0600`
  preserved), print a visible warning. There is **no backup** of the old
  key — a backup would be a second copy of key material, and the old
  key is unrecoverable by design. Unreadable/unwritable file (OSError
  on read or write) → fall back to an ephemeral in-memory key for this
  scan only, print a visible warning, and continue: findings still merge
  *within* this scan (one key for the whole scan), but tokens will not
  match history, so previously merged canonical findings split for this
  scan (see re-keying, below). **No identity-key problem ever fails a
  scan** — correlation continuity is best-effort; scanning is not.
- **Re-keying consequence (known limitation, explicit).** Losing or
  regenerating the key changes every credential token, so previously
  merged canonical findings split on the next scan. This is handled as
  a re-migration through the PD-6 machinery (§4.7 step 7): the old
  canonical record is marked `superseded_by` the new canonical id, the
  alias map is re-pointed, `first_seen` and disposition carry over from
  the member/superseded records, and the scan prints a warning. No data
  is lost; the visible discontinuity is a new canonical id and a `new`
  lifecycle entry for that finding in that scan. Key loss must be rare
  (the file is stable, git-ignored, never deleted by Vulnora), and
  rotation remains a future-phase design task.
- **Cache interaction (judgement call — the user did not specify it).**
  Cached findings store their `credential_token` (16 hex,
  redaction-safe). A re-keyed project serving stale-key cached entries
  would correlate against the wrong key. Therefore the cache key
  material gains `identity_key_id = sha256(identity_key_bytes)[:16]`
  (16 hex, 64 bits — a public fingerprint used only as a cache-busting
  version marker, not reversible to the 256-bit key, never logged).
  The 16-hex length is chosen deliberately (Stage 0, 2026-11-30): the
  earlier 8-hex (32-bit) fingerprint is insufficient for a
  cache-invalidation marker that must distinguish re-keyed projects
  reliably. It is the same length as the 16-hex credential token by
  coincidence, not by construction — the two are different values
  (SHA-256 of the key bytes vs HMAC of a credential value) and must
  never be used in each other's place.
  Re-keying invalidates all cache entries (cold scan, fresh tokens).
  The fingerprint is internal to `.vulnora/cache/` (git-ignored, local
  only) and is never printed.
- **What the token is not.** It is not a secret, not a password, not
  reversible: without the 256-bit project key it cannot be inverted to
  the credential value (HMAC-SHA256 preimage resistance + 256-bit key).
  It may appear in assessment JSON, `history.json`, and the server DB —
  that is its purpose (correlation) — but it must never appear in logs,
  and it must never appear alongside key material (the two are never in
  the same payload, by construction: the key file is never read into a
  finding payload).
- **New module.** `cli/vulnora_cli/identity.py` (~150 lines):
  `load_or_create_identity_key(root)` (all lifecycle cases above),
  `normalize_secret_value(raw)`, `credential_token(value, key)`,
  `resolve_env_credential(key_name, root, key)` (in-memory `.env*`
  parse), `identity_key_id(key)` (cache fingerprint). The four parse
  sites (Gitleaks, Trivy secrets, Semgrep, Vulnora checks) call into
  it; no parser re-implements HMAC or normalization.

### 4.11 Canonical merge under partial incremental scans (PD-13; user-required refinement 4)

A partial/incremental scan must never silently discard unobserved member
evidence and must never resolve the canonical finding on partial
coverage. The rules:

- **Evidence is carried forward, flagged.** The canonical finding's
  evidence is the union over *all* members, not only the members
  observed this scan. Evidence for members not observed this scan is
  carried forward from the canonical history record (see below) and
  marked `observed_this_scan = False` on the `Evidence` item (PD-12,
  §4.6); evidence observed this scan is marked `True`. The flag is
  computed at merge time — the history record stores evidence items
  without the flag (plain file/line/excerpt/scanner_rule_id), and the
  flag is derived by membership in this scan's observed-evidence set,
  so it is always truthful for the current scan and never goes stale.
- **Where carried-forward evidence lives.** Canonical history records
  carry an additive `evidence` field: the full redacted evidence union
  of the canonical finding, updated on every scan in which the canonical
  finding is written (union of stored + newly observed, deduped by
  `(file, line, scanner_rule_id)`). Member (non-canonical) records do
  not carry evidence — only canonical records do, so `history.json`
  growth is bounded to merged findings. Evidence excerpts are already
  redacted; storing them in the history record adds no new privacy
  surface (they are the same strings already stored in assessment
  JSON). `apply_scan` unions the record's stored evidence into the
  canonical finding before writing the record back.
- **Absence with coverage vs absence without coverage — the crux.**
  A member not observed this scan is in exactly one of two states:
  (a) *absent with coverage* — every scanner that could produce it ran
  `ok` (or cache-hit with an exact valid key) and it was not reported:
  the member is genuinely gone (e.g. its file was deleted). Its
  evidence is **removed** from the canonical union, the member record
  resolves per the normal Phase 4 rules, and the member is recorded in
  the canonical finding's `member_coverage` as `"resolved"`.
  (b) *absent without coverage* — some producer failed, timed out, was
  unavailable, was `not_applicable`, or (for Semgrep) the scan was
  scoped and the member's asset was outside the target set: the member
  is **not** resolved, its evidence is **carried forward** with
  `observed_this_scan = False`, and the member is recorded as `"gap"`.
  The canonical finding is never resolved while any member is `"gap"`.
- **Resolution rule (canonical).** The canonical finding resolves only
  when *every* member is either still observed or resolved-with-coverage
  (i.e. `member_coverage` contains no `"gap"` and no `"observed"` member
  remains) — equivalently, `_has_coverage` applied to the canonical's
  full source set (the union of member sources, §5.1), not the observed
  subset. A scoped Semgrep run must not resolve or drop members outside
  its target set: out-of-target members are `"gap"` by definition on a
  scoped scan. A cache hit counts only with an exact valid key per
  member source (Phase 3 semantics, §5.2). This is the Phase 4
  `_has_coverage` rule lifted to the canonical's full source set.
- **`member_coverage` (canonical findings only).** A dict
  `{member_id: "observed" | "resolved" | "gap"}` on the canonical
  finding (§4.6), recomputed every scan and stored in the assessment
  JSON, so any consumer can see exactly which members were seen, which
  resolved cleanly, and which are missing coverage. The existing
  Phase 4 `coverage_gap` boolean on the finding is `True` iff any
  member is `"gap"` (missing coverage); a cleanly resolved member
  (`"resolved"`) does **not** set `coverage_gap`. (Judgement call on
  the user's "with coverage-gap recorded" phrasing for the deleted-member
  test: the recording instrument is the per-member `member_coverage`
  map, which records both gaps and resolutions precisely; the boolean
  `coverage_gap` keeps its Phase 4 meaning of *missing coverage* only.)
- **Canonical survival.** If a member resolves (file deleted) but other
  members remain, the canonical finding survives with the reduced member
  set; its `canonical_id` is unchanged (the canonical key is derived
  from the credential token + class + channel, none of which change when
  a member location disappears). If all members resolve, the canonical
  finding resolves. A superseded member reappearing as a standalone
  observation re-enters as a member of the canonical finding (resolved
  through `id_aliases`); it never resurrects the old member id as a
  canonical finding (§10, T-26).

### 4.12 Disposition rename — compatibility-preserving (PD-8; Q3 DECIDED 2026-11-30)

`disposition` becomes the canonical human-disposition field;
`status` is kept as a deprecated alias. Exact rules (no destructive
schema migration):

- **Model (`normalize.py`).** `Finding.disposition: str = "open"` is the
  field all new code reads and writes. `Finding.status: str = "open"`
  remains a declared field and is kept in sync with `disposition` on
  every write path (construction, `dedupe`/`canonical_merge`,
  `apply_scan`, server overlay, PATCH): whenever one is set, the other
  is set to the same value. The two fields are never allowed to diverge
  in stored output. `disposition` additionally accepts `"unknown"`
  (corrupt-recovery); `status` accepts the same value for symmetry, so
  old readers see it too.
- **Assessments.** Old assessment JSONs (with only `status`) validate
  unchanged: `disposition` defaults from `status` on load (if
  `disposition` is absent, copy `status`; if both are present and
  disagree — which cannot happen for Vulnora-written files — `disposition`
  wins and a warning is logged). New assessments carry both fields with
  identical values.
- **API.** PATCH accepts `status` in the request payload (existing
  clients) and returns both `status` and `disposition` with identical
  values (the response shape is unchanged, §8). `GET` responses likewise
  carry both. No endpoint, error code, or route changes.
- **Server storage.** No column is dropped or renamed. `findings.status`
  keeps its name; `finding_history` keeps `disposition` (added in
  Phase 4, migration step 3). Migration step 9 (§6) adds only nullable
  columns and the alias table; it does not rename anything. A future
  phase may drop `status` — Phase 5 explicitly does not.
- **Cache.** Cached findings store both fields (they are ordinary
  `Finding` fields); the format bump (§5.2) invalidates old entries
  anyway.

### 5.1 History (Phase 4)

- History stays keyed by L1 fingerprint id (PD-1). The canonical layer is
  resolved *before* `apply_scan` looks records up (via `id_aliases`), so
  `apply_scan`, `_has_coverage`, lifecycle transitions, and disposition
  logic are unchanged except: (a) the alias resolution step; (b) the
  sources-union fix (PD-7); (c) the canonical record's `sources` is the
  union of member sources, so `_has_coverage` correctly demands all
  producers be `ok` — this *strengthens* the F1 protection.
- `possible_previous_id` (D2) is unchanged and stays investigation-only.
  The canonical merge is an explicit, approved identity change, not a D2
  link — it must not reuse the D2 mechanism.
- `reconstruct_sources` stays as the backfill path for pre-Phase-5 records;
  do not remove it. New canonical records carry explicit `sources`, so
  reconstruction is less load-bearing going forward.
- `history.json` format: additive `id_aliases` key; `format_version`
  stays 1 (the file is still readable by the same loader; the alias map is
  optional). If the alias map ever becomes required, bump to 2 — not in
  this phase.

### 5.2 Cache (Phase 3) — format bump required

- Cache stores **pre-dedupe, per-scanner normalized findings**
  (`cache.py:461–500`; `scanners.py:1129–1177`; `__main__.py` dedupes after
  lookup). Normalization is **not** a cache-key input
  (`build_cache_keys`, `cache.py:596–668`), so a normalization-only change
  would silently serve stale (old-ID, old-confidence, old-evidence)
  findings as hits, and undeclared new fields would be dropped on the
  cache round-trip (`Finding.model_validate` drops unknown fields —
  verified in the Phase 4 review).
- **Required in the same change: bump `CACHE_FORMAT_VERSION` 1 → 2**
  (`cache.py:47`). Enforcement exists in `_validate_entry`
  (`cache.py:442–459`, rejects mismatched format) and the version is baked
  into key material (`_canonical_key_material`, `cache.py:172–177`), so old
  entries become misses/orphans, reclaimed by `Cache.cleanup()` /
  `--clear-cache`. First scan after the upgrade is cold (full rescan);
  document this in the PR and README.
- **Identity-key fingerprint in the key material (PD-11).** Cached
  findings store their `credential_token`. A re-keyed project serving
  stale-key cached entries would correlate against the wrong key, so
  the canonical key material gains `identity_key_id =
  sha256(identity_key_bytes)[:16]` (16 hex, 64 bits — a public fingerprint used
  only as a cache-busting version marker, not reversible to
  the 256-bit key, never logged, never printed). Re-keying invalidates
  all cache entries (cold scan, fresh tokens). No other key-input change
  is needed (tree/lockfile/rules hashes, scanner versions, Trivy DB
  `UpdatedAt`, OSV TTL are unaffected). The new `Finding` fields are
  declared with defaults, so old entries would load — but the bump makes
  them invalid anyway, which is the safe direction.
- **Stale v2 entries and the L2 recompute (Stage 5, §4.5).** Format v2
  entries written before Stage 3 lack `canonical_rule`; they are
  still valid v2 entries and are served warm. The L2 pass recomputes
  `canonical_rule` from (`source_scanner`, `rule_id`) when it is
  missing (exact — a pure function of that pair), so stored output is
  complete without a v3 bump. A stale entry also stores the Trivy
  secret `rule_id` as `"jwt"` (Stage 3 bridge), so a warm scan L1-
  merges the Gitleaks+Trivy secret pair into one member while a fresh
  parse yields two; both canonicalize to the same canonical id (Stage
  5 clarification, §4.5), so warm == `--no-cache` finding IDs still
  hold (asserted by T-8).

### 5.3 State / incremental scanning (Phase 4)

- `state.json` does not depend on finding IDs (`state.py:32–100`) — no
  change needed. Scoped Semgrep still runs on changed files; its findings
  flow through the new L2 pass like any other.
- **Partial member coverage is specified in full in §4.11 (PD-13), which
  governs here:** an incremental scan whose changed-file set produces
  only *some* members of a canonical merge must still emit the canonical
  finding with the full evidence union — observed members' evidence plus
  carried-forward evidence for unobserved members flagged
  `observed_this_scan = False` — and must record per-member state in
  `member_coverage`. A member absent without coverage is `"gap"` and the
  canonical finding is never resolved; a member absent with coverage is
  `"resolved"` and its evidence drops from the union. A scoped Semgrep
  run puts out-of-target members in `"gap"` by definition. (See §10,
  tests T-14, T-27–T-29.)

---

## 6. Database / schema changes and migrations

**Migration step 9: `_step9_finding_normalization`** (add `9` to
`_MIGRATION_VERSIONS`, `server/db.py:29`; follow the existing per-step
transaction + `PRAGMA table_info` guard pattern):

1. `ALTER TABLE findings ADD COLUMN canonical_id TEXT` (nullable);
   `ALTER TABLE finding_history ADD COLUMN canonical_id TEXT` (nullable).
2. Backfill `canonical_id` from `data_json` (new canonical id if the
   finding carries one, else the existing `finding_id`).
3. `CREATE INDEX idx_finding_history_canonical ON
   finding_history(project_id, canonical_id)`.
4. New table `finding_id_aliases(old_id TEXT NOT NULL,
   canonical_id TEXT NOT NULL, project_id TEXT NOT NULL,
   migrated_at TEXT, PRIMARY KEY (old_id, project_id))` —
   populated by the CLI migration via import, and by step 9 from any
   alias map embedded in imported assessments. This is the
   server-side mirror of `history.json`'s `id_aliases`.
   **Correction (Fix 0, Stage 8 — supersedes the original
   single-column `old_id TEXT PRIMARY KEY` spec above):** the key
   MUST be composite `(old_id, project_id)`. Finding-id
   fingerprints are `sha256(rule|asset|line)` over a RELATIVE asset,
   so two different projects with the same file layout produce
   IDENTICAL member ids; with a global `old_id` PK the second
   project's alias insert was silently dropped (`INSERT OR
   IGNORE`) and the (now removed) global fallback in
   `resolve_alias` could resolve project B's old id to project A's
   canonical id — a cross-project disposition leak on PATCH.
   `resolve_alias` is strictly project-scoped (unknown project →
   id unchanged, no global fallback) and `_alias_map_for_project`
   returns `{}` without a project id. Regression test
   `test_fix0_aliases_are_project_scoped` (test_server_phase5.py):
   two projects sharing one fingerprint id, each resolving to its
   own canonical id; PATCH on B's old id updates only B.
5. **Do not** rebuild the `(assessment_id, finding_id)` /
   `(project_id, finding_id)` PKs. A true identity change cannot be done
   with `ADD COLUMN` (SQLite PKs can't be altered in place); the design
   keeps `finding_id` as the stored key and adds `canonical_id` as the new
   join key (§4.1). Old assessment snapshots keep old ids in `data_json`.
6. The history-projection merge whitelist (`_merge_assessment_into_history`,
   `db.py:355–435`; `_upsert_projection_from_assessment`, `db.py:438–516`;
   `_history_record_from_finding_row`, `db.py:213–238`) must be extended to
   copy the new Phase 5 fields that the projection needs: `canonical_id`,
   `sources` (already), `contributing_rule_ids`, `severities_by_source`
   (as JSON), `severity_disagreement`. Evidence/CVSS-by-source stay in
   `findings.data_json` only (not queryable — acceptable for Phase 5).
7. `check_history_consistency` / `repair_history_projection`
   (`db.py:881–955`) must resolve aliases before comparing, or every
   migrated finding reports `missing_in_sqlite` / `missing_in_history`
   and repair would delete the old disposition rows. Test this explicitly
   (§10, T-11).

8. **Alias-target validation on import (re-key case, PD-11/§4.7 step 7).**
   When an imported assessment's `id_aliases` map points a member id at
   a canonical id that differs from the canonical id computed from the
   imported finding's `credential_token`, the import treats it as a
   re-key: the old canonical row is marked superseded (never deleted),
   the alias table is re-pointed to the new canonical id, and the new
   canonical row is created with disposition transferred per §4.7 step 4.
   The import must never silently merge two different canonical ids for
   the same member set.
9. **Disposition rename (PD-8, §4.12): no destructive migration.** Step 9
   adds only nullable columns and the alias table; it does not rename or
   drop any column. `findings.status` keeps its name; the projection
   writes both `status` and `disposition` with identical values.

The PD-1b fallback (grouping-only, no collapse) is **not** used — Q4
approved PD-6 (see §4.7). Migration tests are specified in §10
(T-10–T-12, T-16, T-21–T-26).

---

## 7. File-by-file implementation plan

| File | Change | Size |
|---|---|---|
| `cli/vulnora_cli/normalize.py` | `Finding`: add PD-5 fields (all optional, defaults) per §4.6 as revised — `credential_token`, `key_name`, `disposition_conflict`, `member_coverage`; `Evidence.observed_this_scan` (default `True`); `disposition` canonical with `status` kept as a deprecated alias, synced on every write (PD-8, §4.12). **No `evidence_truncated` field** (removed, PD-12). `FindingGroup` model (new). `dedupe()`: replace first-wins with PD-4 union rules (evidence key `(file,line,scanner_rule_id)`, **no storage cap** — remove the `len(...) < 5` guard, `merged_from`, `severities_by_source`, `cvss_by_source`, `fixed_versions`, `remediations`, `cwes`). New `canonical_key_for(finding) -> str \| None` (per-class keys, §4.2; returns `None` for unresolved credentials) and `canonical_merge(findings) -> (findings, groups)` (L2 pass). Collision guard: log if two distinct triples ever share an id. Keep `fingerprint()` byte-identical. | ~280 lines |
| `cli/vulnora_cli/identity.py` | **New module (PD-11, §4.10):** `load_or_create_identity_key(root)` (create 0600 / read+validate / corrupt→regenerate+overwrite / unreadable→ephemeral fallback; never fails the scan), `normalize_secret_value(raw)`, `credential_token(value, key)`, `resolve_env_credential(key_name, root, key)` (in-memory `.env*` parse, project tree only), `identity_key_id(key)` (cache fingerprint). No key material is ever logged, printed, or returned in a finding payload. | ~150 lines |
| `cli/vulnora_cli/scanners.py` | Secret-rule alias table (PD-9); Trivy secret findings use native `RuleID` as `rule_id` + `canonical_rule` lookup (remove hardcoded `"jwt"`); Semgrep `canonical_rule` strips `rules.` prefix; OSV/Trivy asset normalization to repo-relative path for the dependency canonical key; severity overrides unchanged. **Token wiring (PD-11):** Gitleaks and Trivy-secret parsers compute `credential_token` from the matched line's RHS via `identity.py` (the line is already read from disk); Semgrep service-role findings resolve via `resolve_env_credential` from the env-var name in the matched code; unresolved → `credential_token=None`. Parsers take the loaded identity key as a parameter (from `__main__`). | ~130 lines |
| `cli/vulnora_cli/checks_nextjs_supabase.py` | Case-insensitive `_line_no` (PD-7, 003 client finding gains its line); check identity otherwise unchanged. No new checks. **Token wiring (PD-11):** 003 env-file findings compute `credential_token` from the matched line's RHS; 003 client-code findings resolve via `resolve_env_credential` from the env-var name in the client code; unresolved → `credential_token=None`. `run_checks` takes the loaded identity key as a parameter. | ~30 lines |
| `cli/vulnora_cli/history.py` | `id_aliases` support in `load_history`/`save_history`/`apply_scan` (alias resolution before lookup, PD-6); `apply_scan` sources union on re-observation (PD-7, never narrow); canonical-record merge of member records (first_seen min, disposition transfer rule with the PD-14 equal-timestamp tie-break, `superseded_by` marking, `disposition_conflict` recording); re-key detection + re-migration (§4.7 step 7); canonical-record `evidence` union carried forward with `observed_this_scan` flags and per-member `member_coverage` (PD-13, §4.11); `acknowledge_recovery` accepts canonical ids (16-hex unchanged). | ~220 lines |
| `cli/vulnora_cli/store.py` | `save_assessment`: add `finding_groups` (default `[]`); `summary.by_scanner` counts by `sources` union (PD-7 follow-up); `summary.total` still counts observed findings only. | ~25 lines |
| `cli/vulnora_cli/cache.py` | `CACHE_FORMAT_VERSION` 1 → 2 (PD-5/§5.2). Nothing else. | 1 line |
| `cli/vulnora_cli/__main__.py` | Load the identity key once per scan (`load_or_create_identity_key`, PD-11) before `run_all_scanners` and pass it to the scanner parsers and `run_checks`; print identity-key warnings visibly (created/regenerated/ephemeral fallback) without ever printing key material. Scan wiring: insert L2 canonical pass after `dedupe()` and before `apply_scan` (`__main__.py:~219`); pass groups through to `save_assessment`; `Lifecycle:` line unchanged in format (add `groups=N` if cheap — optional, decide in Stage 0). | ~40 lines |
| `server/db.py` | Migration step 9 (§6); extend projection merge whitelist with `canonical_id` etc.; alias resolution in `check_history_consistency` / `repair_history_projection`; `_overlay_dispositions` joins on canonical id when present (fallback to finding id); `save_assessment` writes `canonical_id` column; alias-target validation on import (re-key case, §6 item 8); projection writes both `status` and `disposition` with identical values (PD-8). | ~220 lines |
| `server/app.py` | PATCH: resolve old ids through the alias map — **200 on the canonical finding with `resolved_from` naming the old id** (PD-14; 404 only if neither old nor canonical exists); `GET /api/assessments/{aid}` overlay uses canonical-aware join; PATCH accepts `status` and returns both `status` and `disposition` identical (PD-8); no new endpoints; no other error-code changes. | ~50 lines |
| `server/schemas.py` | Add `FindingGroup` response shape if groups are exposed (decide Stage 0; assessment JSON already carries them in `data_json`). | ~0–15 lines |
| `cli/vulnora_cli/report.py` | Render merged finding with per-source evidence + `contributing_rule_ids` + disagreement note; render groups (members listed, not merged). **Evidence rendering (PD-12): first 10 excerpts + `<details>` expand control with the total count; assessment JSON always complete.** Render unresolved-credential findings with an explicit "credential identity unresolved — not merged" note. Display-only. | ~60 lines |
| `PLAN-PHASES.md` | Mark Phase 5 complete with actual results (same pattern as Phases 0–4). | docs |
| `README.md` | Document canonical merge, the 54→51 baseline change with justification, cache format v2 + cold first scan, groups. | docs |
| `PLAN-PHASE4-AUDIT.md` | Do **not** edit (frozen spec). Phase 5 decisions live in this document. | — |
| `rules/*.yaml`, `rules/FILE-LOCALITY-AUDIT.md` | No changes. (Rule text unchanged; aliasing is in code, not rules.) | — |
| `fixtures/**`, `web/**` | No changes in Phase 5. Dashboard rendering of groups is Phase 8. | — |
| **New files** | | |
| `tests/test_normalization.py` | Unit tests for canonical keys, union merge, disagreement recording, complete evidence (no cap), collision guard, secret-identity token behaviour (§10). | ~450 lines |
| `tests/test_identity.py` | **New:** identity key lifecycle, token properties, normalization, resolution, unresolved fallback, key-file permissions/exclusion, no-raw-material guarantees (§10, T-30–T-38). | ~300 lines |
| `tests/test_canonical_history.py` | History migration: 4→1 collapse, disposition transfer + conflict + equal-timestamp tie-break, repeated/interrupted migration, old-ID PATCH, superseded reappearance, `id_aliases`, alias resolution in `apply_scan`, re-key re-migration, no-unsafe-resolution on partial member coverage, evidence carry-forward (§10). | ~500 lines |
| `tests/test_server_phase5.py` | Migration step 9, alias-aware consistency/repair, PATCH on old + canonical ids (200 + `resolved_from`), projection whitelist, `status`/`disposition` sync (§10). | ~350 lines |

Estimated: ~1,050 lines implementation + ~1,600 lines tests + docs.

---

## 8. CLI and API compatibility requirements

- **Assessment JSON is additive.** All new `Finding` fields are optional
  with defaults; `finding_groups` defaults to `[]`. Old assessments
  (pre-Phase-5) still validate via `Finding.model_validate` (server
  `app.py:72–101`, cache `cache.py:401–440`). A new *required* field would
  break import of old assessments and cache lookup — forbidden.
- **`finding_id` format unchanged:** 16-hex (`_FID16_RE`,
  `app.py:52`; `acknowledge_recovery`, `history.py:728`). `canonical_id`
  is also 16-hex from the same hash construction, so no gate changes are
  needed. Assessment id stays 12-hex, project id 64-hex.
- **`summary.total` semantics unchanged:** counts observed findings only;
  the `resolved` array is never counted. Groups do not change totals.
  The only totals change is the approved 4→1 collapse (54→51).
- **CLI commands unchanged:** `scan`, `report`, `serve`, `history
  acknowledge-recovery` keep their flags; add no new flags in Phase 5
  (cache commands `--no-cache`/`--clear-cache`/`--cache-info` unchanged).
- **API shapes unchanged except one additive field:** same endpoints,
  same error codes (400/403/404/409/500/503). PATCH accepts an old member
  id and resolves it through the alias map — **200 on the canonical
  finding** (PD-14, Q4 DECIDED): the response is `{assessment_id,
  finding_id, status, disposition, disposition_updated_at, project_id,
  resolved_from}` where `finding_id` is the canonical id and
  `resolved_from` is the old member id that was addressed (present only
  when an alias was resolved; absent for direct canonical PATCHes). 404
  only if neither the old id nor any canonical id exists. Rationale: the
  old id is not an error — it is a known alias for a finding the user
  sees in a historical assessment view; the disposition lands on the
  canonical record, which is the only place it is meaningful, and
  returning 409 would force every client to re-resolve and retry.
  PATCH accepts `status` in the request and returns both `status` and
  `disposition` with identical values (PD-8, §4.12).
- **Dashboard (Phase 8) is the consumer of groups**; Phase 5 does not
  change `web/`. The finding-detail page keeps working because finding ids
  stay 16-hex.
- **Backwards-compat rule:** a Phase 5 server must import a pre-Phase-5
  assessment (no canonical fields) without error, and a pre-Phase-5 CLI
  assessment must load under the new code (defaults fill the new fields).
  Test both directions (§10, T-15).

## 9. Security, reliability, and performance considerations

- **Privacy — secret identity (PD-11, §4.10).** Canonical keys must
  never contain secret material: the service-role key carries the
  16-hex HMAC credential token, never the credential value; the key
  name is metadata, not identity. The identity key file
  (`.vulnora/identity.key`, mode `0600`, git-ignored) is never read
  into any finding/assessment/report/server payload, never logged, never
  printed — its contents exist only in the scanner process's memory
  during a scan. Raw credential values exist only as function-local
  variables during token computation and are dropped immediately after
  the HMAC — no erasure is claimed, because CPython strings cannot be
  reliably zeroed (§4.10, raw-value lifetime rules); resolution reads
  only files inside the scanned project
  tree (never process environment, never files outside the tree).
  Re-verify redaction per phase (standing rule): grep the new fields in
  stored assessments for secret patterns; add regression tests that a
  merged service-role finding contains no raw secret value, no HMAC
  preimage, and no key material in any field (assessment JSON, HTML
  report, server DB) — §10, T-18 (strengthened), T-33, T-34. The
  16-hex token itself is safe to store (keyed digest, 64-bit
  truncation, §4.10) and is the only secret-derived value that may
  appear in stored output.
- **No silent suppression:** the union invariant (§4.4) is enforced by
  test (every member field recoverable from the merged finding). A merge
  bug that drops a member must fail loudly — add an assertion in
  `canonical_merge` that `len(merged.contributing_rule_ids) ==
  len(set(member rule_ids))` and that every member id appears in
  `merged_from`.
- **No unsafe resolution:** the canonical record's `sources` is the union
  of member sources, so `_has_coverage` demands every producer be `ok`
  (F1 direction). Partial member coverage on an incremental scan must
  produce `coverage_gap`, never resolution (§5.3, test T-14). The PD-7
  sources-union fix closes the narrowing hole found in §3.7.
- **No severity games:** display severity is max-wins; merges never lower
  severity; disagreements are explicit fields. The standing rule ("never
  change severity to improve dashboard appearance") is preserved by
  construction, and the 54→51 change is a *count* change (duplicate
  removal), not a severity change.
- **Reliability:** the history migration (PD-6) runs under
  `acquire_history_lock` like every other history write; `id_aliases` is
  written atomically with the rest of `history.json` (same
  temp-file + `os.replace` + checksum). A crash mid-migration leaves the
  old file intact (atomic replace) — the next scan retries the migration
  idempotently. The migration must be idempotent: re-running it on an
  already-migrated history is a no-op (tested, T-22/T-23). **Identity
  key failures never fail a scan** (§4.10): missing → create, corrupt →
  regenerate, unreadable → ephemeral in-memory key — each with a visible
  warning. A re-key splits previously merged canonical findings for the
  next scan (handled as a re-migration, §4.7 step 7); it never loses
  dispositions or `first_seen`, and it never blocks scanning.
- **Performance:** L2 canonical pass is O(n) over findings (dict group-by);
  negligible vs scanner runtime. Cache format bump makes the first
  post-upgrade scan cold (~4–6 s on fixtures) — one-off, documented.
  No new dependencies. No new network calls.
- **Isolation / loopback / auth:** unchanged (not implemented / loopback /
  no API auth — same warnings as before; Phase 5 does not claim otherwise).

## 10. Testing strategy

New tests (final, Stage 9: +87 test functions; suite 243 → 330 passed,
0 failed. The T-1–T-46 table below specifies the behaviours; several
T-ids have multiple test functions, and Stage 8 added two further
tests listed after T-46 — nothing renumbered):

| ID | Test | File |
|---|---|---|
| T-1 | Canonical keys: service-role 4 findings → same key; anon-key jwt → different key; two SUPABASE-003 → different keys; GET vs POST 002 → different keys | test_normalization.py |
| T-2 | Union merge: merged finding carries all 4 `contributing_rule_ids`, all sources, both assets' evidence, `severities_by_source`, `cvss_by_source`, `fixed_versions`, `remediations`; nothing lost (field-by-field assertion vs members) | test_normalization.py |
| T-3 | Severity disagreement recorded: synthetic Trivy(high)/OSV(critical) merge → display critical, `severity_disagreement=True`, both severities in `severities_by_source` | test_normalization.py |
| T-4 | Evidence preservation (PD-12, Q7 MODIFIED): 12 excerpts in → **all 12 present in the stored finding and in the assessment JSON**; no `evidence_truncated` field exists on the model; dedupe key `(file,line,scanner_rule_id)` keeps same-line different-rule excerpts; the HTML report renders 10 excerpts plus an expand control showing the total count | test_normalization.py |
| T-5 | Line-drift tolerance: Gitleaks jwt at line 3 + Trivy jwt at line 5 (same file/key) → same canonical key, one merged secret finding | test_normalization.py |
| T-6 | Dependency alias: OSV GHSA-no-CVE-alias + Trivy CVE for the same vuln do NOT merge (different alias sets); same-GHSA pair merges | test_normalization.py |
| T-7 | Asset normalization: Trivy rel-path vs OSV basename lockfile in a subdirectory → same canonical key | test_normalization.py |
| T-8 | Vulnerable fixture regression: service-role findings collapse to **1** (Q1); total **51 (5/21/21/4)**; clean fixture stays **0** | test_normalization.py (fixture) |
| T-9 | Two SUPABASE-003 stay distinct; RLS 001/002/003 grouped (one group, 4 members) not merged; GET/POST 002 stay distinct | test_normalization.py (fixture) |
| T-10 | History migration: first Phase 5 scan on a Phase 4 history → canonical record with `first_seen` = min of members, disposition transferred per PD-6, `id_aliases` written, member records marked `superseded_by`; second scan is a no-op | test_canonical_history.py |
| T-11 | Disposition conflict: two members with different human dispositions → most recent wins, conflict recorded in `disposition_conflict` | test_canonical_history.py |
| T-12 | Alias resolution: PATCH on an old member id updates the canonical record; `acknowledge-recovery` accepts canonical ids; old-id lookups don't 404 after migration | test_canonical_history.py + test_server_phase5.py |
| T-13 | No-unsafe-resolution: scan with OSV failed → canonical CVE finding not resolved, `coverage_gap` set (F1 regression, canonical variant) | test_canonical_history.py |
| T-14 | Partial member coverage (incremental scan, only some canonical members observed) → canonical finding kept, `coverage_gap=True`, never resolved | test_canonical_history.py |
| T-15 | Backwards compat: import a pre-Phase-5 assessment JSON (no new fields) → validates; old cache entries (format v1) → invalidated, fresh scan, no crash; new fields survive a cache round-trip | test_server_phase5.py + test_cache.py additions |
| T-16 | Server migration step 9: fresh DB, Phase 4 DB, and hand-built old DB all migrate; `canonical_id` backfilled; alias table populated; consistency endpoint consistent after migration; repair doesn't delete migrated rows | test_server_phase5.py |
| T-17 | Sources never narrow: scan 1 all-ok → scan 2 with a producer failed → history record keeps the full `sources` union (PD-7 regression) | test_canonical_history.py |
| T-18 | Redaction: merged service-role finding contains no raw secret value, no HMAC preimage, and no key material in any new field (grep for the fixture's seeded secret value, its known hashes, and the identity-key contents across the assessment JSON, HTML report, and server DB) | test_normalization.py |
| T-19 | `summary.by_scanner` counts by `sources` (corroborated finding counted under both scanners) | test_normalization.py |
| T-20 | 003 line fix: `vulnora-check` 003 client finding now carries line 5; its old id is in `id_aliases` | test_canonical_history.py |
| T-21 | Migration tie-break (PD-14): two members with different human dispositions and exactly equal `disposition_updated_at` (including both `None`) → deterministic winner = lexicographically smallest member `finding_id`; `disposition_conflict` records the loser(s) | test_canonical_history.py |
| T-22 | Repeated migration is a no-op: run the PD-6 migration twice → alias map, dispositions, `first_seen`, and `superseded_by` markings identical after the second run; no duplicate records | test_canonical_history.py |
| T-23 | Interrupted migration recovers: fault-inject a crash (monkeypatched `save_history` raising) mid-migration → history file is either the old or the new version (atomic replace), never half-written; re-running the migration completes cleanly with no partial aliases and no lost dispositions | test_canonical_history.py |
| T-24 | Old-ID PATCH (PD-14): PATCH against a superseded member id returns **200 on the canonical finding** with `finding_id` = canonical id and `resolved_from` = old id; PATCH on a nonexistent id still 404; PATCH on an old id after a re-key resolves to the *new* canonical id | test_server_phase5.py |
| T-25 | Superseded reappearance: a superseded member observed again as a standalone finding re-enters as a member of the canonical finding (resolved through `id_aliases`); the old member id is never resurrected as a canonical finding | test_canonical_history.py |
| T-26 | Re-key re-migration: delete/corrupt `.vulnora/identity.key`, re-scan → warning printed, alias map re-pointed to the new canonical id, old canonical record marked `superseded_by`, `first_seen` and disposition carried over, no data lost | test_canonical_history.py |
| T-27 | Partial scan keeps evidence (PD-13): incremental scan where a member file is untouched → canonical finding keeps the full evidence union; carried-forward excerpts have `observed_this_scan=False`; observed excerpts `True` | test_canonical_history.py |
| T-28 | Deleted member resolves only itself (PD-13): delete a member file, incremental scan → that member resolves, the canonical finding survives with the reduced member set, `member_coverage` records the member as `"resolved"` and the others as `"observed"`, `coverage_gap` stays `False` (no missing coverage) | test_canonical_history.py |
| T-29 | OSV failure in an incremental scan (PD-13): canonical finding is **not** resolved, `coverage_gap=True`, the OSV-produced member is `"gap"` in `member_coverage`, its evidence is carried forward flagged `False` | test_canonical_history.py |
| T-30 | Secret identity — same credential, two files: the same credential value under the same key name in two files correlates to one canonical finding (same `credential_token`) | test_identity.py |
| T-31 | Secret identity — distinct credentials, same key name: two different credential values under the same key name produce different tokens and **do not merge** (two canonical findings) | test_identity.py |
| T-32 | Secret identity — cross-scanner: the same credential observed by Gitleaks + Semgrep + Vulnora check merges to one canonical finding with all three sources | test_identity.py |
| T-33 | Secret identity — unresolved never merges: a finding whose credential cannot be resolved (`credential_token=None`) does not merge with a resolved finding on key-name alone; it stays separate with `canonical_id=None` | test_identity.py |
| T-34 | Key file: `.vulnora/identity.key` is created mode `0600`, is excluded by `.gitignore` (`git check-ignore`), and is never included in any assessment/report/server payload (assert on file lists) | test_identity.py |
| T-35 | No raw material anywhere: grep the assessment JSON, the HTML report, and the server DB for the raw secret value, for the full (untruncated) HMAC, and for the identity-key bytes — zero matches; the stored 16-hex token is the only secret-derived value present | test_identity.py |
| T-36 | Key loss: delete `identity.key`, re-scan → scan succeeds (exit 0), a warning is printed, identities split for that scan, and the next scan re-merges under the new key with history intact | test_identity.py |
| T-37 | Tampered key: corrupt `identity.key` (non-hex / wrong length) → a new key is generated and written atomically, a warning is printed, the scan succeeds | test_identity.py |
| T-38 | Normalization: the same credential written with different surrounding quotes/whitespace correlates (one token); the same letters in different case do **not** correlate (case-sensitive, JWT rule) | test_identity.py |
| T-39 | Env ambiguity across files (Stage 0, §4.10 precedence rule): the same key name defined with two distinct values in two different project `.env*` files → UNRESOLVED (`credential_token=None`, `canonical_id=None`); the finding merges with neither resolved finding nor with another unresolved finding on key-name alone | test_identity.py |
| T-40 | Env ambiguity within one file (Stage 0, §4.10 precedence rule): the same key name defined twice with two distinct values in a single `.env` file → UNRESOLVED, never merged on key-name alone | test_identity.py |
| T-41 | Env ambiguity — no majority vote (Stage 0, §4.10 precedence rule): the same key name in three `.env*` files, two agreeing and one different → UNRESOLVED; agreement of a majority never selects a winner | test_identity.py |
| T-42 | Env ambiguity — normalization first (Stage 0, §4.10 precedence rule): values differing only by surrounding quotes/whitespace normalize to one distinct value → resolves to the same token as the unquoted form; a single definition resolves (T-30 already covers the same value repeated in two files) | test_identity.py |
| T-43 | Identity consistency — CLI history lookup (Stage 0, §4.1a): after migration, a history lookup by an old member id resolves through `id_aliases` to the canonical record (disposition and `first_seen` read from the canonical record, not a miss/404); the member record stays marked `superseded_by` | test_canonical_history.py |
| T-44 | Identity consistency — server projection (Stage 0, §4.1a): server list/get finding addressed by an old member id returns the canonical finding with `finding_id` = canonical id and `resolved_from` = the old id | test_server_phase5.py |
| T-45 | Identity consistency — old id after re-key (Stage 0, §4.1a/§4.7 step 7): after a re-key re-migration, PATCH against the original old member id still returns 200, with `finding_id` = the *new* canonical id and `resolved_from` = the old id; disposition and `first_seen` carried over from the superseded canonical record | test_server_phase5.py + test_canonical_history.py |
| T-46 | Stale v2 cache recompute (Stage 5, §4.5/§5.2 — coordinator decision, no v3 bump): a stale v2-style cached finding (`canonical_rule=None`, stored before Stage 3 populated it) derives its `canonical_rule` in the L2 pass, deterministically from (`source_scanner`, `rule_id`), and merges correctly — including a bridge-era Trivy finding with stored `rule_id="jwt"`, which maps to `secret-jwt` exactly like the native `jwt-token` | test_normalization.py |
| Stage 8 — Fix 0 | Cross-project alias isolation (§6 item 4, corrected): two projects sharing one fingerprint member id, each with its own alias → each resolves to its own canonical id; `resolve_alias` with an unknown project returns the id unchanged (no global fallback); PATCH on project B's old id updates only B's canonical (never A's). Verified failing against the pre-fix code. | test_server_phase5.py |
| Stage 8 — T-4 HTML | Report rendering (PD-12, Stage 8): 12 excerpts → first 10 inline, rest behind `<details><summary>Show all 12 excerpts</summary>`; stored finding keeps all 12; severity-disagreement note, merged contributing rules, group listing, and the unresolved-credential note (secret finding only) all render | test_normalization.py |

Regression strategy: full suite on every change (243 existing must stay
green except the two intentional fixture-count assertions that move 54→51
— those tests are updated in the same change with the justification in the
commit message, never silently); both fixtures scanned warm + `--no-cache`;
cache equivalence (warm == no-cache finding IDs); dashboard builds;
`git diff --check`; no orphaned scanner processes. The pre-Phase-5
baselines (54/0, 243 tests) are recorded in §1 so any drift is visible.

## 11. Acceptance criteria (measurable; proposed for approval — the roadmap states none, §2.4.4)

- **AC1 — Suite green:** 243 existing tests pass plus 87 new test functions
  (suite **330 passed, 0 failed**) on the exact final tree. (Stage 9
  correction: the Stage 8 count of 327 is superseded — the independent
  review added 3 regression tests for F-R1/F-R2; the 288 target from
  Stage 0 is superseded — T-46 was added in Stage 5, several T-ids have
  multiple test functions, and Stage 8 added the Fix 0 cross-project
  alias test and the T-4 HTML-render test; nothing renumbered.)
- **AC2 — Fixture collapse:** vulnerable fixture **51 findings
  (5/21/21/4)** on warm and `--no-cache` scans (was 54 / 8/21/21/4); the
  3 removed findings are exactly the 3 redundant service-role findings;
  clean fixture **0** (unchanged).
- **AC3 — Distinctness preserved:** two `SUPABASE-003` findings stay
  distinct; GET/POST `VULNORA-NEXTJS-002` stay distinct; RLS 001/002/003
  are grouped (1 group, 4 members) not merged; the anon-key `jwt`
  (`.env.local:2`) stays a separate finding.
- **AC4 — No information lost:** the merged service-role finding carries
  all 4 contributing rule ids, all 4 sources (gitleaks, trivy, semgrep,
  vulnora-check), evidence from both assets, and every member's severity
  in `severities_by_source`; a test asserts field-by-field recoverability.
- **AC5 — History continuity:** after the first Phase 5 scan, the
  canonical record's `first_seen` equals the earliest member `first_seen`;
  any human disposition on a member survives on the canonical record;
  no finding is wrongly resolved or wrongly marked `new` by the migration.
- **AC6 — Cache:** first post-upgrade scan is cold (format v2 miss);
  second scan is warm with identical finding IDs to `--no-cache`.
- **AC7 — Server:** migration step 9 applies cleanly to fresh, Phase 4,
  and hand-built old DBs; consistency endpoint reports consistent after
  migration; PATCH works on old member ids and canonical ids.
- **AC8 — Safety invariants:** no merged finding's display severity is
  below its max member severity; no scanner failure produces a clean
  result; no partial coverage resolves a finding (T-13/T-14).
- **AC9 — Docs:** PLAN-PHASES.md Phase 5 marked complete with actual
  results; README documents the 54→51 change, the cache bump, and groups.
- **AC10 — Secret identity (PD-11):** the same credential observed by
  Gitleaks + Semgrep + Vulnora check merges to one canonical finding;
  two distinct credentials under the same key name never merge;
  unresolved-credential findings never merge on key-name alone; no raw
  secret value, no HMAC preimage, and no key material appears in any
  assessment JSON, HTML report, or server DB (T-30–T-35, T-38–T-42 pass);
  the identity key file is mode `0600` and git-ignored (T-34).
- **AC11 — Evidence (PD-12):** the stored assessment JSON contains the
  complete deduplicated evidence union for every merged finding (no
  cap, no `evidence_truncated` field); the HTML report renders the
  first 10 excerpts with an expand control and the total count (T-4).
- **AC12 — Migration (PD-6/PD-14):** the six new migration tests pass
  (T-21 tie-break, T-22 repeated migration is a no-op, T-23 interrupted
  migration recovers with no partial aliases and no lost dispositions,
  T-24 old-ID PATCH returns 200 on the canonical with `resolved_from`,
  T-25 superseded reappearance re-enters as a member, T-26 re-key
  re-migration preserves `first_seen` and disposition, T-43 CLI history
  lookup by an old member id resolves to the canonical record, T-45 an
  old member id still resolves to the *new* canonical id after a re-key);
  no member record is ever deleted.
- **AC13 — Partial-scan safety (PD-13):** on any partial/incremental
  scan the canonical finding never resolves while a member lacks
  coverage, and never loses member evidence — carried-forward excerpts
  are present and flagged `observed_this_scan=False` (T-27–T-29).

## 12. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Baseline change (54→51) surprises the user / breaks their expectations | Medium — the headline number changes | Explicit approval gate (Q1); justification in the plan, commit message, PR body, and README; the collapse is duplicate removal, not detection loss (evidence preserved) |
| History migration corrupts dispositions / `first_seen` | High — silent data loss, the exact failure Phase 4 was designed to prevent | PD-6 transfer rule + `superseded_by` retention (never delete member records); idempotent migration under the history lock; T-10/T-11/T-12; server step 9 mirrors it; consistency endpoint verifies |
| Canonical key definition is wrong for a class (e.g. two different secrets share a key) | High — distinct issues merged, information lost | Per-class keys with the most specific discriminator available (key name + file where applicable); T-1/T-5/T-6 negative tests (things that must NOT merge); the union invariant assertion in `canonical_merge` |
| Severity max-wins hides a real disagreement | Low — display only; disagreement is recorded | `severities_by_source` + `severity_disagreement` are explicit fields; report renders them; Phase 6/7 can revisit precedence with the recorded data |
| Cache bump forgotten → stale findings served | Medium — nondeterministic results (old IDs on hits, new on fresh) | Bump is item 1 in the implementation sequence (§14) and a test (T-15) asserts v1 entries are invalidated |
| Scope creep (severity authority table, `verified` promotion, reachability) | Medium — Phase 5 balloons into Phase 6/7 | §4.9 out-of-scope list; anything beyond it needs a roadmap change, not an implementation decision |
| `apply_scan` sources fix (PD-7) changes resolution behaviour on existing histories | Low — it only *widens* sources (resolution becomes harder, never easier); F1 direction | T-17 regression; server already unions, so this aligns the CLI with the server |
| 003 line fix changes a fingerprint id outside the canonical merge | Low — that id is a merge member, covered by `id_aliases` | Do the fix in the same change as the merge (PD-7); T-20 |
| Group representation doesn't fit Phase 8's needs | Low — groups are additive data; Phase 8 can reshape rendering | Keep the group model minimal (id/kind/key/title/members); Phase 8 may extend, not rewrite |
| `/tmp` 512 MB tmpfs vs 500 MB pre-flight floor | Low — known; fails real-scan tests spuriously | Clean `/tmp/pytest-of-root` before full runs (established practice) |
| Identity key lost or corrupted | Medium — previously merged canonical findings split for one scan; user-visible discontinuity | Re-key handled as a re-migration (§4.7 step 7): dispositions and `first_seen` carry over, nothing is deleted, a warning is printed; key file is stable, git-ignored, never deleted by Vulnora; rotation deferred to a future phase |
| 64-bit token collision merges two distinct credentials | Negligible (~2^-64 per pair, same class + channel + project) — but silent if it ever happened | Token is one component of the canonical key (class + channel also required); tests assert distinct credentials under the same key name do not merge (T-31); a collision would additionally require identical class and channel |
| Credential resolution fails for a real credential (e.g. value only in process env, or a non-`KEY=value` line) | Low — the finding stays unmerged (conservative) but the collapse count is higher than 1 for that credential | Unresolved is the safe default (never merge without matching tokens); the unresolved state is visible in the finding/report rather than silent; process-env resolution is explicitly out of scope for Phase 5 |
| Evidence union grows unboundedly for pathological findings | Low — storage cost only; a finding with hundreds of distinct evidence locations grows its JSON/cache entry | No cap by design (Q7 MODIFIED); the dedupe key bounds growth to distinct (file, line, rule) triples; monitor sizes in verification and report them |

## 13. Decisions — all DECIDED by the user 2026-11-30

- **Q1 — DECIDED (APPROVED): one canonical service-role finding.**
  The vulnerable fixture target is **51 findings (5 critical, 21 high,
  21 medium, 4 low)**; the clean fixture remains at **0**. The four
  service-role findings merge into one. (AC2.)
- **Q2 — DECIDED (APPROVED): coarse channel `browser-exposed`.**
  With the user's refinement: canonical identity must distinguish
  different underlying credentials even when they share the same key
  name — implemented by the credential token (§4.10, PD-11). Key name
  is metadata, not identity.
- **Q3 — DECIDED (APPROVED): include the `status` → `disposition`
  compatibility-preserving rename.** `disposition` becomes the canonical
  field; `status` stays as a deprecated alias, kept in sync on every
  write path; old assessment/API compatibility is preserved; **no
  destructive schema migration** (see §4.12).
- **Q4 — DECIDED (APPROVED): PD-6 with `id_aliases`, server migration
  step 9, and `superseded_by` records.** Transfer the most recently
  updated human disposition to the canonical finding; preserve
  conflicting dispositions in `disposition_conflict`; never delete old
  records. Migration must be atomic, locked, idempotent, and
  recoverable (see §4.7, §6, and the new migration tests T-21–T-26, T-43, T-45).
  The PD-1b grouping-only fallback is rejected.
- **Q5 — DECIDED (APPROVED): maximum severity wins for display.**
  Record all source severities (`severities_by_source`) and
  disagreements (`severity_disagreement`); never lower severity during
  merging.
- **Q6 — DECIDED (APPROVED): preserve all proposed non-merges.**
  GET and POST handlers remain separate; RLS checks are grouped, not
  merged; both `SUPABASE-003` findings remain distinct; the anon-key
  JWT remains separate from the service-role exposure. Asserted by
  regression tests (T-1, T-9, AC3).
- **Q7 — DECIDED (MODIFIED by the user): do NOT discard evidence after
  ten excerpts.** Store the complete deduplicated evidence union using
  `(file, line, scanner_rule_id)` in the assessment JSON. The HTML
  report may initially display ten excerpts with an expand option, but
  all evidence must remain available in the assessment JSON. Do not
  treat a truncation flag as a substitute for retaining evidence. This
  supersedes the Stage 1 PD-10 storage cap 5→10 and removes
  `evidence_truncated` from the stored model (PD-12, §4.4a).

No other decision is needed to start implementation. Final
implementation authorization was granted by the user on 2026-11-30
(Stage 0); implementation proceeds per §14.

## 14. Recommended implementation sequence

1. **Stage 0 — readiness (this revision, 2026-11-30).** Q1–Q7 recorded as DECIDED
   (§13); refinements specified (§4.10–§4.12, PD-11–PD-14); AC10–AC13
   added. Stage 0 refinements applied: env-file unambiguous-only
   precedence rule (§4.10, T-39–T-42); 16-hex identity-key fingerprint
   + raw-value lifetime rules (§4.10, §5.2, §9); identity consistency
   (§4.1a, T-43–T-45); AC1 corrected to 288 (45 new tests; superseded
   in Stage 8 (327), then Stage 9 — final 330, see §10/§11). Baseline
   re-run by the Stage 0 worker (243 tests passed, vulnerable 54
   (8/21/21/4), clean 0, cache/history intact) confirms the tree is
   unchanged since §1. **Final implementation authorization was granted
   by the user on 2026-11-30; implementation proceeds per the stages
   below.**
2. **Stage 1 — `Finding` model + cache bump + disposition rename.**
   Add PD-5 fields (optional, defaults) and `FindingGroup`; `disposition`
   canonical with `status` kept as a deprecated alias, synced on every
   write (PD-8, §4.12); bump `CACHE_FORMAT_VERSION` 1 → 2 *first*,
   before any behaviour depends on it. Tests: old assessments validate;
   v1 cache entries invalidate (T-15); `status`/`disposition` stay in
   sync.
3. **Stage 2 — secret identity (PD-11) — prerequisite for the
   canonical-key work.** New `identity.py`: key load/create (0600),
   normalization, HMAC token, in-memory `.env*` resolution, cache
   fingerprint. Wire token computation into the four parse sites
   (Gitleaks, Trivy secrets, Semgrep, Vulnora checks) via the loaded
   key in `__main__.py`. No merging behaviour yet — findings only gain
   `credential_token` / `key_name` fields. Tests: T-30–T-42. **Nothing
   in Stages 4–5 can start before this stage lands: the canonical keys
   for secret classes are defined over the token.**
4. **Stage 3 — rule-id aliasing (PD-9).** Alias table; Semgrep prefix
   strip for `canonical_rule` only; asset normalization for
   dependencies. Trivy's native `RuleID` is NOT stored in Stage 3:
   per the Option A bridge (§4.5) the stored Trivy secret `rule_id`
   stays `"jwt"` in Stage 3 (so the L1 dedupe still merges Trivy
   secrets with their Gitleaks counterparts and totals stay 54) while
   `canonical_rule` is populated from the native id; the stored
   `rule_id` becomes the native value in **Stage 5**, in the same
   change as the L2 canonical merge. Tests: T-6, T-7. No behaviour
   change yet (fields populated, not yet used for merging).
5. **Stage 4 — L1 union merge (PD-4) + evidence preservation (PD-12).**
   Replace first-wins in `dedupe()` with per-field union rules +
   disagreement fields; remove the evidence cap (complete union, no
   `evidence_truncated`). Tests: T-2, T-3, T-4, T-19. Fixture totals
   unchanged at this stage (L1 only).
6. **Stage 5 — L2 canonical pass (PD-1/PD-2/PD-3).** `canonical_key_for`
   + `canonical_merge`; wire into `__main__.py` after `dedupe()`; groups
   into `save_assessment`; 003 line fix (PD-7) in the same stage.
   Tests: T-1, T-5, T-8, T-9, T-18, T-20, T-30–T-33 (merge behaviour),
   T-46 (stale v2 cache recompute). Fixture becomes 51 (5/21/21/4).
7. **Stage 6 — history migration + sources fix + partial-scan safety
   (PD-6/PD-7/PD-13/PD-14).** `id_aliases`, alias resolution,
   disposition transfer with the equal-timestamp tie-break,
   `superseded_by`, sources union, canonical-record evidence
   carry-forward with `observed_this_scan` flags and `member_coverage`,
   re-key re-migration. Tests: T-10–T-14, T-17, T-21–T-29, T-43, T-45.
8. **Stage 7 — server (step 9 + alias-aware endpoints/projection).**
   Migration, whitelist extension, consistency/repair alias resolution,
   PATCH alias resolution (200 + `resolved_from`), `status`/`disposition`
   sync. Tests: T-12, T-15, T-16, T-24, T-44.
9. **Stage 8 — report rendering + docs.** Per-source evidence and
   disagreement rendering in `report.py` (first 10 excerpts +
   `<details>` expand, PD-12); unresolved-credential note; PLAN-PHASES.md
   + README.md. Full verification: suite, both fixtures (warm +
   `--no-cache`), cache equivalence, dashboard build, `git diff --check`,
   no orphans. **Done 2026-12-01:** report rendering, Fix 0 (composite
   alias PK + project-scoped resolution, §6 item 4 corrected), and
   docs; suite **327 passed**, fixtures **51 (5/21/21/4) / 0**, AC1
   corrected to 327 (§10/§11). **Done 2026-12-01 (Stage 9):**
   independent review found and fixed F-R1 (save-time redaction
   destroyed secret-class canonical_key) and F-R2 (predecessor rule
   absorbed members of another canonical), +3 regression tests;
   suite **330 passed**, fixtures **51 (5/21/21/4) / 0**, AC1
   corrected to 330 (§10/§11). PR preparation on user approval.
10. **Stage 9 — independent review (same pattern as Phase 4).** Focused
    correctness review before PR: union invariant, secret-identity
    token properties (no raw/reversible material anywhere), history
    migration (incl. tie-break, interruption, re-key), partial-scan
    safety, no-unsafe-resolution, cache bump. Then PR preparation on
    user approval. **Done 2026-12-01** — see Stage 8 row above for the
    outcome (F-R1, F-R2 fixed; suite 330).

**Estimated size:** ~1,050 lines implementation, ~1,600 lines tests, docs.
**Branch:** `feature/finding-normalization` (created, no commits).
**Do not start Phase 6.** Do not merge anything without explicit approval.
