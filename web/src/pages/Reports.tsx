import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, AssessmentSummary } from "../api";
import PageHeader from "../components/PageHeader";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/States";

/** Reports & exports (Phase 8 Milestone 6). Every export comes from
 * the same stored assessment the dashboard shows — the HTML export
 * is the CLI report renderer run server-side, the JSON export is the
 * assessment JSON itself, and the PDF route is the browser's
 * Print → Save as PDF on the HTML export (it carries a print
 * stylesheet; there is no separate PDF file, and the page says so).
 * Nothing here is decorative: every entry is a stored assessment
 * and every button is a real GET to a real endpoint. */
function statusLabel(a: AssessmentSummary): string {
  const failed = a.incomplete_scanners ?? [];
  return failed.length > 0 ? `PARTIAL — ${failed.join(", ")} incomplete` : "Completed";
}

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

export default function Reports() {
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [error, setError] = useState("");
  const load = () => {
    setError("");
    api.assessments().then(setItems).catch((e) => setError(String(e)));
  };
  useEffect(() => { load(); }, []);

  return (
    <div className="vn-page">
      <PageHeader
        title="Reports"
        description="Exports are generated from the same stored assessment the dashboard shows — same finding counts, same risk bands, same scanner coverage."
      />
      <p className="vn-lede -mt-4 mb-8 max-w-3xl">
        PDF: there is no separate PDF file. Open the HTML report and use your browser&rsquo;s Print → Save as PDF — the report carries a print stylesheet, and the printed page is the report, with the same findings, risk scores and honesty labels.
      </p>

      {error ? (
        <ErrorState message={error} onRetry={load} />
      ) : !items ? (
        <LoadingState label="Loading assessments…" />
      ) : items.length === 0 ? (
        <EmptyState title="No assessments yet">
          <p>Run a scan from the <Link to="/scans" className="vn-link">Scans page</Link>.</p>
        </EmptyState>
      ) : (
        <ul className="border-b border-line">
          {items.map((a) => {
            const partial = (a.incomplete_scanners ?? []).length > 0;
            return (
              <li key={a.id} className="border-t border-line py-5 vn-anim-in">
                <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
                  <div className="min-w-0">
                    <p className="vn-card-title">{a.project_name}</p>
                    <p className="vn-code mt-0.5 break-all">{a.target}</p>
                    <p className="vn-meta mt-1">{new Date(a.created_at).toLocaleString()}</p>
                  </div>
                  <span className={`text-sm font-semibold ${partial ? "text-warn" : "text-ok"}`}>{statusLabel(a)}</span>
                </div>

                <div className="mt-4 flex flex-wrap items-baseline gap-x-6 gap-y-2 border-t border-line pt-4">
                  <span>
                    <span className="vn-stat-value">{a.total}</span>{" "}
                    <span className="text-sm text-ink-muted">finding{a.total === 1 ? "" : "s"}</span>
                  </span>
                  <span className="flex flex-wrap items-center gap-x-4 gap-y-2">
                    {SEVERITIES.map((sev) => (
                      <span key={sev} className="inline-flex items-center gap-1.5">
                        <SeverityBadge severity={sev} />
                        <span className="text-sm font-semibold text-ink tabular-nums">{a.by_severity[sev] ?? 0}</span>
                      </span>
                    ))}
                  </span>
                </div>

                <p className="mt-3 text-sm text-ink-muted">
                  <span className="text-sm text-ink-muted mr-2">Risk bands</span>
                  {Object.entries(a.by_risk_band ?? {}).map(([k, v]) => `${k}: ${v}`).join(" · ") || "not assessed"}
                </p>

                <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-line pt-4">
                  <a href={api.exportHtmlUrl(a.id)} target="_blank" rel="noreferrer" className="vn-link text-sm font-semibold">HTML</a>
                  <a href={api.exportJsonUrl(a.id)} className="vn-link text-sm font-semibold">JSON</a>
                  <a href={api.exportHtmlUrl(a.id)} target="_blank" rel="noreferrer" className="vn-link text-sm font-semibold" title="Opens the printable HTML report — use Print → Save as PDF">Print / PDF</a>
                  <Link to={`/assessments/${a.id}`} className="ml-auto text-sm text-ink-muted hover:underline">View in dashboard →</Link>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
