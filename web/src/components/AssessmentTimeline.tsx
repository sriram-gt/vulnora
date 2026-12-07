import { Link } from "react-router-dom";
import type { AssessmentSummary } from "../api";

/** One assessment in a project's history timeline (Phase 10
 * quality correction): a flat entry carrying the same data the
 * old history table did — date, totals and severity breakdown,
 * PARTIAL status naming the failed scanners, scanner coverage,
 * risk bands, lifecycle counts and remediation changes — plus a
 * View link. The timeline rail (dot + vertical line) stays: it is
 * the timeline's structure, not decoration. Grouping is by
 * project identity (project_id), never by name; that grouping
 * lives in the Assessments page. */

function coverage(a: AssessmentSummary): string {
  const entries = Object.entries(a.scanner_status);
  const ok = entries.filter(([, v]) => v === "ok").length;
  return `${ok}/${entries.length} scanners ok`;
}

function riskBands(a: AssessmentSummary): string {
  return Object.entries(a.by_risk_band ?? {}).map(([k, v]) => `${k}: ${v}`).join(" · ") || "not assessed";
}

function lifecycle(a: AssessmentSummary): string {
  const ls = a.lifecycle_summary;
  // Pre-Phase-4 rows carry an empty lifecycle_summary {}; an object
  // with no counts is "not recorded", never "undefined".
  if (!ls || typeof ls.new !== "number") return "—";
  return `new ${ls.new} · existing ${ls.existing} · resolved ${ls.resolved} · reappeared ${ls.reappeared}${ls.coverage_gap ? ` · gap ${ls.coverage_gap}` : ""}`;
}

export function AssessmentTimelineEntry({ a, latest }: { a: AssessmentSummary; latest?: boolean }) {
  const failed = a.incomplete_scanners ?? [];
  const sev = a.by_severity;
  return (
    <li className="relative pl-6 pb-6 last:pb-0">
      <span
        aria-hidden="true"
        className={`absolute left-0 top-1.5 h-2.5 w-2.5 rounded-full border-2 ${
          failed.length > 0 ? "border-warn bg-warn/30" : "border-primary bg-primary/30"
        }`}
      />
      <span aria-hidden="true" className="absolute left-[4px] top-5 bottom-0 w-px bg-line" />
      <div>
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <p className="text-sm font-semibold text-ink">
            {new Date(a.created_at).toLocaleString()}
            {latest && <span className="ml-2 vn-badge border-line-strong text-ink-muted">latest</span>}
          </p>
          <p className="text-sm text-ink-body">
            <span className="vn-stat-value !text-xl">{a.total}</span>{" "}
            <span className="text-ink-muted">finding{a.total === 1 ? "" : "s"}</span>
          </p>
        </div>
        <p className="text-sm text-ink-body mt-2 tabular-nums">
          <span className="text-sev-critical">{sev.critical ?? 0} critical</span>
          {" · "}
          <span className="text-sev-high">{sev.high ?? 0} high</span>
          {" · "}
          <span className="text-sev-medium">{sev.medium ?? 0} medium</span>
          {" · "}
          <span className="text-sev-low">{sev.low ?? 0} low</span>
        </p>
        <dl className="vn-dl mt-3 grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2 text-sm">
          <div>
            <dt>Status</dt>
            <dd>{failed.length > 0 ? <span className="text-warn">PARTIAL — {failed.join(", ")} incomplete</span> : "Completed"}</dd>
          </div>
          <div>
            <dt>Coverage</dt>
            <dd className="text-ink-muted">{coverage(a)}</dd>
          </div>
          <div>
            <dt>Risk bands</dt>
            <dd className="text-ink-muted">{riskBands(a)}</dd>
          </div>
          <div>
            <dt>Lifecycle</dt>
            <dd className="text-ink-muted">{lifecycle(a)}</dd>
          </div>
          <div>
            <dt>Remediation changes</dt>
            <dd>{a.remediation_changes ?? 0}</dd>
          </div>
          <div>
            <dt>Assessment id</dt>
            <dd><code className="vn-code">{a.id}</code></dd>
          </div>
        </dl>
        <p className="mt-3">
          <Link to={`/assessments/${a.id}`} className="vn-link text-sm">View →</Link>
        </p>
      </div>
    </li>
  );
}

export default function AssessmentTimeline({ assessments }: { assessments: AssessmentSummary[] }) {
  return (
    <ol className="mt-4">
      {assessments.map((a, i) => (
        <AssessmentTimelineEntry key={a.id} a={a} latest={i === 0} />
      ))}
    </ol>
  );
}
