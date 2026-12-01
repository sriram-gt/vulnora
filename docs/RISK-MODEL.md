# VULNORA Risk Model — Phase 7 (risk-model-v1)

Deterministic, evidence-bound risk assessment for canonical findings.
Implemented in `cli/vulnora_cli/risk.py`; the model is versioned
(`RISK_MODEL_VERSION = "risk-model-v1"`) and every assessment records
the version it was computed under, so a future model change never
silently reinterprets a stored score.

## 1. What risk is, and what it is not

- **Risk is not severity.** `Finding.severity` stays the
  vulnerability's severity (GHSA/CVSS where available) and is never
  changed by the risk engine. Risk is a separate, additive field
  (`Finding.risk`). A critical-severity dependency whose precondition
  is not met in this configuration still shows severity critical —
  next to a lower risk score.
- **Risk is not exploitability.** Nothing in this model claims a
  finding is exploitable, or safe. "Not applicable in this scanned
  configuration" is a statement about a documented precondition, not
  a proof of safety. "Unproven reachability" is not "unreachable".
- **Risk is not AI.** No LLM, no provider, no model call anywhere.
  Every value derives from scanner output, local file checks, or a
  curated human-verified verdict whose provenance is recorded on the
  assessment itself.
- **Risk is not a probability.** Confidence stays categorical
  (verified / corroborated / single-source / hypothesis) and is never
  rendered as a percentage or a calibrated probability.

## 2. Formula

```
score = clamp(SEVERITY_BASE[severity]
              + APPLICABILITY_ADJ[applicability]
              + REACHABILITY_ADJ[reachability]
              + CONFIDENCE_ADJ[confidence]
              + EXPOSURE_ADJ[exposure], 0, 100)
```

| Factor | Values |
|---|---|
| Severity base | critical 100, high 75, medium 50, low 25, info 5 |
| Applicability | applicable 0, unknown −5, not_applicable_in_config −40 |
| Reachability | proven 0, unproven −10, unreachable −50 |
| Confidence | verified 0, corroborated 0, single-source −5, hypothesis −15 |
| Exposure | high +10, medium +5, low 0, unknown 0 |

Every adjustment is recorded in `risk.contributions` (factor →
points), so a reader can reproduce the score by hand from the stored
fields. Identical inputs produce identical scores; the only
non-deterministic field is the `computed_at` timestamp.

### Bands

| Band | Score |
|---|---|
| critical | ≥ 75 |
| high | ≥ 50 |
| medium | ≥ 25 |
| low | ≥ 10 |
| minimal | < 10 |

A critical-severity finding whose precondition is not met in this
configuration therefore lands at high, not critical — the severity is
still shown as critical next to it.

### Worked examples

- **CVE-2026-75604** (next 14.2.32, critical, corroborated):
  100 (critical) − 40 (not applicable in this configuration) − 10
  (reachability unproven) + 0 (corroborated) + 0 (exposure unknown)
  = **50.0, high**. Severity stays critical.
- **Service-role credential in the browser** (critical,
  corroborated): 100 + 0 (applicable) + 0 (reachability proven) + 0
  + 10 (exposure high) = 110 → clamped to **100.0, critical**.
- **Critical dependency, everything unknown** (single-source, no
  installed version recorded): 100 − 5 (applicability unknown) − 10
  (reachability unproven) − 5 (single-source) + 0 = **80.0,
  critical**. Unknowns never make a critical finding minimal.
- **Critical dependency, corroborated, applicable, unproven**:
  100 + 0 − 10 + 0 + 0 = **90.0, critical**.

## 3. Applicability — `risk.applicability`

Status: `applicable` / `not_applicable_in_config` / `unknown`.

- Never `applicable` merely because a package exists. A dependency
  finding is `applicable` only when the scanner confirmed the
  installed version is in the affected range.
- Never `not_applicable_in_config` without concrete evidence. The
  only such verdict in the system is the curated CVE-2026-75604
  verdict (§5), which requires live evidence.
- Missing or incomplete evidence is `unknown`, and `unknown` costs
  only −5: the finding is treated as if it applies until evidence
  says otherwise.
- Code findings (Vulnora checks, Semgrep rules, secrets) are
  `applicable` when the check fired on code present in this project —
  the pattern's presence is the evidence.
- Distinct from `Remediation.applicability`, a free-text fix
  rationale. The risk concept is always referenced as
  `risk.applicability`, never bare `applicability`.

## 4. Reachability — `risk.reachability`

Status: `proven` / `unproven` / `unreachable`.

- `proven` requires positive evidence: a credential referenced in
  client-side code, an endpoint callable without authentication
  (static auth check), or a configuration state (RLS disabled).
  A secret merely present in scanned source is `unproven`: presence
  proves the value is in the repository, not that an attacker can
  reach it (review fix D1 — the old code returned `proven` here while
  its own explanation admitted reachability "is not established").
- Dependency reachability stays `unproven` unless a call-graph or
  static-analysis check actually proves usage. **Phase 7 does not
  implement a call-graph scanner** — there is no import graph, no
  call graph, and no runtime evidence anywhere in the system, so
  dependency reachability is `unproven` for every dependency finding
  by construction. Installation is never proof of use.
- `unreachable` is never assigned by this engine: no evidence source
  exists that could justify it. A failed or incomplete analysis never
  produces `unreachable`, and reachability is never inferred from
  missing search results.
- RLS 002/003 (permissive policies) are `unproven` and inert while
  RLS is disabled — a policy that cannot fire evidences no reachable
  path.

## 5. CVE-2026-75604 migration — the evidence decision

VALIDATION.md §2 records the human-verified verdict: the exploit
requires a Windows-hosted server **and** both Pages Router and App
Router; the fixture is App-Router-only with no `pages/` directory, so
the verdict is "not applicable in this scanned configuration",
reachability unproven, severity kept critical.

**Decision: re-derive live at risk-computation time.** Discovery now
records `has_pages_dir`, `pages_files`, `next_config_present` and
`app_router_only`, re-derived from the scanned tree on every scan.
The curated verdict table (`KNOWN_CONFIG_VERDICTS`) records only the
precondition and its VALIDATION.md source; it is applied only when
the live evidence matches:

- discovery present and no `pages/` dir → `not_applicable_in_config`,
  evidence `["no-pages-dir", "no-windows-hosting-evidence"]`, plus
  `"app-router-only"` only when discovery confirms the project is
  App-Router-only (review fix D3 — the old code recorded
  `"app-router-only"` unconditionally, even for a project that is not
  App-Router-only at all); source
  `vulnora-check+human-verified`;
- discovery present and a `pages/` dir exists → `unknown` (the Pages
  half may be met; Windows hosting is still not evidenced);
- no discovery available → `unknown`, with the VALIDATION.md verdict
  cited as external human evidence and explicitly NOT applied from
  prose alone.

The Windows half has no observable signal in scanned source, so it
is recorded as absent-evidence, never as a proven fact. No evidence
is invented: the `pages/` check is re-run on the scanned tree, not
copied from VALIDATION.md prose. Regression tests pin all three
branches (`tests/test_risk.py`, `tests/test_risk_integration.py`
live-scan test).

Sibling verdicts GHSA-2464-fhr4-w9xw and GHSA-2xp9-vwfh-vxw4
("likely not reachable in this scanned configuration") are NOT
migrated to `unreachable`: "likely not reachable" rests on ad-hoc
grep evidence (no `next/image` usage, no `sharp`, no `next.config`,
no AVIF) that is not stored per-finding, and absence of a usage grep
is not proof of unreachability. They stay `unproven` reachability
with `unknown` exposure, like every other dependency finding.

## 6. Confidence — `risk.confidence`

The finding's categorical confidence, restated with evidence:

| Level | Meaning |
|---|---|
| verified | Deterministic retest / two independent sources. Never auto-assigned in this prototype (no deterministic retest exists). |
| corroborated | ≥2 independent sources agree (assigned by the L1/L2 merge). |
| single-source | Reported by one scanner only. |
| hypothesis | AI-only. Never used in this prototype (no AI). |

Confidence is about the evidence for the finding, not about
exploitability. The engine never overwrites `Finding.confidence` and
never presents a numeric scale: a percentage would imply a precision
the evidence does not support. Invalid confidence or severity input
raises `ValueError` — the engine never guesses at a malformed
finding.

## 7. CVSS provenance

Previously discarded at parse time; now preserved per authority:

- Trivy: GHSA and NVD scores **and** vector strings (`V3Vector` /
  `V40Vector`), with the version parsed from the vector prefix
  (`CVSS:3.1` → `"3.1"`, `CVSS:4.0` → `"4.0"`). A V4 score is never
  stored indistinguishably from a V3 score. A score with no vector
  carries version `None` — never invented. A score is paired only
  with its own version's vector: a V3 score is never labelled with a
  V4 vector (or vice versa), and the display vector is the GHSA
  vector behind the display score, never borrowed from NVD (review
  fix D4). An authority that reported neither a score nor a vector
  gets no entry at all — no empty provenance records (review fix D5).
- OSV: the `severity[]` array's vector string + type are now read
  (previously never read). OSV reports no numeric score, so the score
  stays `None` — none is invented from the vector.
- `cvss_by_authority`: `{ghsa|nvd|osv: {score, version, vector,
  authority}}`. The display score still follows the nvd > ghsa > osv
  authority order.
- `cvss_disagreement`: structured flag, `True` when the spread across
  all recorded numeric scores is ≥ 1.0 (the threshold VALIDATION.md
  used), with the spread in `cvss_disagreement_amount`. The 10
  fixture findings with |GHSA − NVD| ≥ 1.0 are visible as data now,
  not prose. Missing CVSS is unavailable, never invented.
- All CVE/GHSA aliases are kept in `cve_aliases` (OSV aliases beyond
  the first CVE used to be dropped); all CWE ids are kept in `cwes`
  (only `[0]` used to be kept per member).

## 8. Exposure — `risk.exposure`

Categories, each with its evidence requirement:

| Category | Level | Evidence required |
|---|---|---|
| browser-exposed-credential | high | Privileged credential referenced in client-side code (service-role canonical). |
| unauthenticated-endpoint | high | Server Action / API route callable without auth (VULNORA-NEXTJS-001/002). |
| rls-disabled | high | RLS disabled on the table (VULNORA-SUPABASE-001). |
| permissive-policy-inert-while-rls-off | low | RLS 002/003 only. Inert while RLS is off — deliberately NOT double-counted as live exposure alongside 001. |
| secret-in-source | medium | Secret value present in scanned source; whether the file ships to clients is not evidenced, so exposure is medium, not low. |
| dependency-reachability-unproven | unknown | No deployment/hosting/network metadata exists, and dependency reachability is unproven. Unknown, never low. |
| no-exposure-evidence | unknown | No exposure evidence available. Unknown, never low. |

Browser-visible is never equated with proven exploitability, and
credential liveness is unknowable by design (values are HMAC'd away).

## 9. Coverage and failure handling

Risk respects the Phase 2 reliability model:

- A failed, timed-out, unavailable or malformed scanner is never
  proof of absence. The engine receives the scanner results and sets
  `coverage_limited=True` with a limitation naming the failed
  scanners when any requested scanner is incomplete.
- A partial scan never resolves a finding, never marks anything safe,
  and never changes severity, applicability, reachability, or
  exposure. The one factor coverage can move is confidence:
  corroboration the failed scanner never provided cannot be observed,
  so a finding that would have been corroborated is scored
  single-source instead — a drop bounded to 5 points, always disclosed
  via `coverage_limited`, the limitation, and `contributions`.
  (D6, decided 2026-12-01: the earlier guarantee "a partial scan
  never lowers risk" was false end-to-end — with Trivy unavailable,
  CVE-2026-75604 dropped 50.0 high → 45.0 medium — and is narrowed
  here to what the engine actually holds.)
- Unknown applicability/reachability is never converted to safe:
  see §2 worked examples and the "incomplete evidence cannot reduce
  risk" tests.

## 10. Computation point, cache, history, identity

- **Computation point:** post-merge (after L1 dedupe + L2 canonical
  merge), pre-`apply_scan` — one risk record per canonical finding,
  from the union of member evidence, like Phase 6 remediation. The
  merge resets any member risk to `None`; risk is never inherited
  from a member.
- **Cache:** risk never enters the Phase 3 cache (cache stores
  per-scanner L1 findings only), so warm and `--no-cache` scans
  compute it from the same inputs and agree apart from the
  `computed_at` timestamp. The cache format was bumped 2 → 3 in
  Phase 7 for the **parse-time CVSS provenance fields** (a stale v2
  entry cannot recompute a vector string), not for risk.
- **History:** the history record stores the risk dict verbatim;
  resolved findings carry back the risk they had when last observed.
  Risk never changes identity, lifecycle, disposition, remediation
  state, or aliases.
- **Server:** migration step 11 adds queryable `risk_score` /
  `risk_band` columns to `findings`; the full structured assessment
  already flows through `data_json` in existing API responses.
  Pre-Phase-7 rows read back as NULL / unassessed.

## 11. Reporting and dashboard

- The HTML report has a Risk column (score + band) next to the
  unchanged Severity column, a per-finding risk block (applicability,
  reachability, confidence, exposure, explanation, limitations), and
  a CVSS provenance block. Pre-Phase-7 assessments render "Risk not
  assessed" instead of a fabricated score.
- The dashboard Finding detail page renders the same structured risk
  from real backend data (no mocks, no hardcoded scores), plus the
  CVSS provenance block. `reachabilityFor` prefers the structured
  risk when present and falls back to the old derivation for old
  assessments. No Phase 8 redesign; no risk visualisation dashboard.

## 12. Limitations

- No call-graph or runtime evidence: dependency reachability is
  always `unproven`; `unreachable` is never assigned.
- No deployment, hosting, or network metadata: exposure for
  dependencies is always `unknown`.
- No credential liveness: exposure is reasoned from where a
  credential is referenced, never from the value.
- The CVE-2026-75604 verdict's Windows half cannot be observed in
  scanned source; it is recorded as absent-evidence.
- OSV fixed versions can still arrive comma-joined in one list entry
  (pre-existing data wart, unchanged by Phase 7).
- `risk.computed_at` / `assessed_at` timestamps differ between
  otherwise identical scans; equivalence checks normalise them away
  (same convention as Phase 6's `verified_at`).
- The dashboard does not yet surface risk bands in list views, and
  does not surface lifecycle/disposition for risk (Phase 8).
