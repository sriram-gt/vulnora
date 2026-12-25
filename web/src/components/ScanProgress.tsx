import { Link } from "react-router-dom";
import type { ScanJob } from "../api";
import { PartialBanner, ScannerStatusBadge } from "./ScannerBadge";
import { isIntegrityFailure } from "./SecurityStatus";

/** Stage-based progress only — there is no percentage anywhere in
 * this model, because no stage has a knowable fraction. The steps
 * below are the job's own stage labels, rendered as a checklist. */
const STEPS = ["Queued", "Scanning", "Importing", "Done"];
function stageIndex(stage: string): number {
  switch (stage) {
    case "queued": return 0;
    case "starting": case "scanning": return 1;
    case "importing": return 2;
    case "done": return 3;
    default: return -1;
  }
}

/** Live scan progress: a stage checklist with a subtly animated
 * current step (no percentages), the honest status sentence, the
 * failed / partial banners, the assessment-result line, and
 * per-scanner states as flat rows in the ScannerCoverage layout
 * — never a default table. A pending scanner is labelled as
 * waiting for a result, never as running. The stage pills keep
 * their border + text colour (the state) but no tinted fill. */
export default function ScanProgress({ job }: { job: ScanJob }) {
  const idx = stageIndex(job.stage);
  const terminal = job.status === "completed" || job.status === "partial" || job.status === "failed";
  return (
    <div>
      <ol className="flex flex-wrap gap-2" aria-label="Scan progress">
        {STEPS.map((label, i) => {
          const done = terminal ? i <= 3 && job.status !== "failed" : i < idx;
          const current = !terminal && i === idx;
          return (
            <li
              key={label}
              aria-current={current ? "step" : undefined}
              className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold ${done ? "border-ok/40 text-ok" : current ? "border-primary/60 text-primary-bright" : "border-line-strong text-ink-muted"}`}
            >
              {current && (
                <span className="inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-primary" aria-hidden="true" />
              )}
              {done ? "✓ " : ""}{label}{current ? "…" : ""}
            </li>
          );
        })}
      </ol>
      <p className="vn-lede mt-4">
        {job.status === "failed" ? "Scan failed." : job.status === "partial" ? "Scan finished with incomplete coverage." : job.status === "completed" ? "Scan complete." : "Scan running — this page polls the job every 1.5 seconds. Do not close the backend while a scan runs; jobs do not survive a server restart."}
      </p>

      {job.status === "failed" && job.error && (
        <div className="vn-banner-danger mt-4 text-sm" role="alert">
          <p className="font-semibold text-danger">Scan failed</p>
          <p className="text-ink-body mt-1 break-words">{job.error}</p>
          <p className="text-ink-muted text-xs mt-2">No assessment was produced. Fix the cause and scan again — a failed scan never reports zero findings.</p>
        </div>
      )}
      {job.status === "partial" && (
        <div className="mt-4"><PartialBanner incompleteScanners={job.incomplete_scanners} context={`scan job ${job.id}`} osvUnavailable={job.scanners.some((s) => s.name === "osv-scanner" && /OSV offline|offline vulnerability DBs/i.test(s.detail ?? ""))} /></div>
      )}
      {(job.status === "completed" || job.status === "partial") && job.assessment_id && (
        <div className="mt-4 border-t border-line pt-3">
          <p className="text-sm">
            Assessment <Link to={`/assessments/${job.assessment_id}`} className="vn-link font-semibold">{job.assessment_id} →</Link>
            {" "}· {job.summary?.total ?? 0} findings
            {job.summary ? ` (critical ${job.summary.by_severity.critical ?? 0}, high ${job.summary.by_severity.high ?? 0}, medium ${job.summary.by_severity.medium ?? 0}, low ${job.summary.by_severity.low ?? 0})` : ""}
          </p>
          {job.projection_sync && job.projection_sync.status !== "ok" && (
            <p className="text-warn text-sm mt-1">History projection sync: {job.projection_sync.status} ({job.projection_sync.error ?? job.projection_sync.detail ?? "see history-consistency"}). The assessment is stored; the projection is repairable.</p>
          )}
        </div>
      )}

      <h3 className="vn-card-title mt-8 mb-3">Scanners</h3>
      {job.scanners.length === 0 ? (
        <p className="text-sm text-ink-muted">No scanner has reported yet — the CLI is still in discovery / pre-flight. Scanners appear here as the CLI announces them.</p>
      ) : (
        <ul className="divide-y divide-line border-y border-line">
          {job.scanners.map((s) => (
            <li key={s.name} className="py-3 first:pt-3 last:pb-3">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                <span className="font-mono text-sm font-medium text-ink">{s.name}</span>
                {s.cached && <span className="vn-meta">cached</span>}
                {s.scoped && <span className="vn-meta">scoped</span>}
                <span className="ml-auto flex items-center gap-4">
                  <ScannerStatusBadge status={s.status} />
                  <span className="text-sm text-ink-body tabular-nums">
                    {s.findings ?? "—"} finding{s.findings === 1 ? "" : "s"}
                  </span>
                  <span className="w-14 text-right text-sm text-ink-muted tabular-nums">
                    {s.duration_s != null ? `${s.duration_s.toFixed(1)}s` : "—"}
                  </span>
                </span>
              </div>
              {(() => {
                const detail = s.status === "pending" ? "Waiting for a result — not a claim it is running." : s.detail;
                if (!detail) return null;
                // An integrity-gate refusal is called out as such:
                // the binary was NOT executed, so its findings are
                // absent — never a silent gap.
                return isIntegrityFailure(s.detail) ? (
                  <p className="mt-1 text-xs font-semibold text-warn break-words">Integrity failure — scanner was not executed: {detail}</p>
                ) : (
                  <p className="mt-1 text-xs text-ink-muted break-words">{detail}</p>
                );
              })()}
            </li>
          ))}
        </ul>
      )}
      <p className="vn-meta mt-4">
        Job {job.id} · started {job.started_at ? new Date(job.started_at).toLocaleString() : "—"}
        {job.duration_s != null ? ` · took ${job.duration_s.toFixed(1)}s` : ""}
        {job.finished_at ? ` · finished ${new Date(job.finished_at).toLocaleString()}` : ""}
      </p>
    </div>
  );
}
