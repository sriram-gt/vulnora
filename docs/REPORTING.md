# Reporting & comparison — Phase 8, Milestones 6–7

One source of truth, three export shapes, and a comparison that
refuses to over-claim. This document records the design decisions
for the Milestone 6–7 work (2026-12-01); the tests are in
`tests/test_reporting.py` and `web/src/test/Reports.test.tsx`.

## 1. One source of truth

Every export and every comparison reads the **stored assessment**
(`assessments.data_json` in SQLite, imported verbatim from the CLI
assessment JSON) through `store.get_assessment` — the same function
the dashboard's `GET /api/assessments/{aid}` uses, including the
live disposition/remediation overlay. There is no second rendering
of the findings in the frontend and no reimplementation of the
report renderer: the HTML export is `cli/vulnora_cli/report.py:
render_html` run server-side over that data.

Consequence, tested explicitly
(`test_json_export_matches_dashboard_data`,
`test_html_export_matches_dashboard_data`): for the same assessment
the export and the dashboard agree on total, `by_severity`,
`by_risk_band`, scanner status, lifecycle summary, and the exact set
of finding ids. If they ever disagree, the export is wrong, not the
dashboard — the dashboard reads the same row.

## 2. Exports

| Export | Endpoint | What it is |
|---|---|---|
| HTML | `GET /api/assessments/{aid}/export/html` | `render_html` over the stored assessment. `Content-Type: text/html`. |
| JSON | `GET /api/assessments/{aid}/export/json` | The assessment JSON itself, `Content-Disposition: attachment`. Identical to `GET /api/assessments/{aid}`. |
| PDF | — (see §3) | The browser's Print → Save as PDF on the HTML export. |

Every export contains: assessment metadata, project info, scanner
status + coverage, finding summaries, canonical finding groups,
severity + risk distributions, applicability/reachability,
confidence/exposure, CVSS provenance, remediation details +
lifecycle, evidence, limitations — with all honesty labels
preserved. Two additions were made to `render_html` for this
milestone (additive only, no rendering logic changed): an explicit
**PARTIAL banner** naming the failed scanners whenever
`incomplete_scanners` is non-empty, and a **lifecycle section**
(`lifecycle_summary` counts plus the findings in the assessment's
`resolved` array). A report printed from a partial scan therefore
cannot be read as a complete scan.

## 3. PDF: print-to-PDF, and why

The PDF route is the browser's print flow on the HTML export, not a
generated file. The HTML report carries a print stylesheet
(`@media print` in `report.py`: white background, dark text, light
table borders) and both the Reports page and the report itself state
the route: "To save this report as PDF, use your browser's
Print → Save as PDF. There is no separate PDF file."

Why not a PDF library: the HTML report already is the report — the
same data, the same honesty labels, the same escaping and provenance
rules. A server-side PDF generator (WeasyPrint, ReportLab, headless
Chromium) would be a second renderer that has to re-implement the
escaping, the evidence `<details>` collapsing, the per-authority
CVSS rendering and the remediation provenance links, and would drift
from the HTML report the moment either changed. Print-to-PDF keeps
one renderer and one source of truth.

**Limitation, stated where the action is:** producing a PDF requires
the browser's print flow — there is no "Download PDF" file, no
headless generation, and no PDF on a machine without a browser.
The test asserts exactly what was built: the HTML export contains
the `@media print` stylesheet and the Print → Save as PDF
instruction (`test_html_export_matches_dashboard_data`). It does not
assert a PDF exists, because none does.

## 4. Assessment history

`GET /api/assessments` returns, per assessment, the history data the
Assessments page renders: `project_id`, `by_risk_band` (from the
stored summary), `lifecycle_summary`, `incomplete_scanners`,
`scan_mode`, `previous_assessment_id`, and `remediation_changes` —
the count of remediation-state events whose `assessment_id` is this
assessment, read from the `finding_history` projection's append-only
event histories. All of it comes from stored data; nothing is
recomputed or guessed. The assessment detail page additionally shows
the lifecycle summary and the remediation-state changes the
assessment's id carries (events read off the findings' overlaid
`remediation_state_history`).

Overall status is derived, and only from these fields: an
assessment is **partial** iff `incomplete_scanners` is non-empty
(the failed scanners are named); otherwise **completed**. There is
no stored "failed" assessment — a scan that fails writes no
assessment at all, so the history never has to invent a status.

## 5. Comparison

`GET /api/assessments/compare?a=<id>&b=<id>` (implementation:
`server/db.py: compare_assessments`). Rules:

- **Same project only.** Different `project_id`s are 400. Comparing
  an assessment with itself is 400; an unknown id is 404.
- **Baseline = earlier scan.** The pair is ordered by `created_at`;
  a reversed request is swapped and the response reports
  `swapped: true` with the ordered `baseline` / `comparison`.
- **Introduced / resolved.** Keyed by canonical id (`canonical_id`
  else the finding's own id), so a re-keyed finding is not reported
  as introduced-and-resolved at once.
- **"Resolved" requires coverage.** A finding present in the
  baseline but absent from the later assessment is `resolved` only
  when the later scan had coverage of **every contributing scanner**
  of the finding (`sources` / `merged_from` scanners, falling back
  to its single `source_scanner`): each one's status in the later
  assessment is `ok` **and** the later scan's `scan_mode` is `full`
  — or the later assessment's own `resolved` array names it (the
  CLI's coverage rules already decided that one; reported as
  `resolved_by_history: true`). This is the CLI's PD-13 rule: a
  canonical merged from several scanners is a coverage gap, not a
  resolution, when any member lacks coverage. (Fixed in the Phase 8
  review, F2: the first version checked only the canonical's single
  `source_scanner`, so a finding could be called resolved while a
  contributing scanner had failed.)
  Otherwise it is `not_observed` with the reason named: the scanner
  did not complete, or the later scan was incremental/scoped. A
  finding absent under incomplete coverage is never evidence of
  resolution — this is enforced in the endpoint, so no UI can
  misread it.
- **Severity / risk / applicability / reachability changes** are
  per-canonical-id, before → after, from the stored snapshots.
- **Risk-model versions.** The model version set of each assessment
  is collected from its findings' `risk.model_version`. Scores are
  compared only when both sets are non-empty and identical
  (`risk_scores_comparable`). When they differ — or when one
  assessment predates the risk engine and carries no version — the
  response names both versions in `risk_model_warning` and
  `risk_changed` is empty. Scores from different model versions are
  never compared as if equivalent. (Severity, applicability and
  reachability comparisons are unaffected: they do not depend on the
  risk model.)
- **Remediation changes** come from the `finding_history`
  projection's append-only event histories in the
  `(baseline.created_at, comparison.created_at]` window — the live
  overlay would erase the difference, since it applies the current
  state to both snapshots. Events outside the window are excluded.
- **Scanner coverage differences** list every scanner whose status
  differs between the two assessments (including "not run" on one
  side), plus each side's `incomplete_scanners`.

## 6. Known limitations

- The JSON export is the stored assessment JSON, so it carries the
  live disposition/remediation overlay the dashboard shows — a
  re-export after a PATCH shows the new disposition, not the
  scan-time one. That is the intended behaviour (one source of
  truth), but an export is not a frozen scan-time record.
- Comparison reads stored snapshots; it does not re-run scanners
  and does not re-derive risk. Two assessments compared after a
  risk-model change report the version difference honestly rather
  than recomputing old scores under the new model.
- The remediation-change window compares ISO timestamps as strings;
  both sides use the same `datetime.now(timezone.utc).isoformat()`
  format, so ordering is well-defined, but an event timestamped
  exactly at the baseline's `created_at` is excluded (the window is
  open on the left).
- The print stylesheet is the only PDF support; paged-media details
  (page breaks, headers/footers) are left to the browser.
