import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, AssessmentSummary } from "../api";
import "../styles/workspace-tools.css";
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

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export default function Reports() {
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const load = () => {
    setError("");
    api.assessments().then(setItems).catch((e) => setError(String(e)));
  };
  useEffect(() => { load(); }, []);

  const search = query.trim().toLowerCase();
  const visible = !search ? (items ?? []) : (items ?? []).filter((item) =>
    [item.project_name, item.target, item.id].some((value) =>
      typeof value === "string" && value.toLowerCase().includes(search)),
  );

  return (
    <div className="vn-page vn-report-library">
      <PageHeader
        title="Reports"
        description="Open or export a saved assessment. Each report keeps the same findings, risk bands, and scanner coverage shown in the dashboard."
      />
      {error ? (
        <ErrorState message={error} onRetry={load} />
      ) : !items ? (
        <LoadingState label="Loading assessments…" />
      ) : items.length === 0 ? (
        <EmptyState title="No assessments yet">
          <p>Run a scan from the <Link to="/scans" className="vn-link">Scans page</Link>.</p>
        </EmptyState>
      ) : (
        <>
          <div className="vn-library-tools">
            <div>
              <h2 className="vn-section-title">Saved reports</h2>
              <p className="text-sm text-ink-muted" role="status">{visible.length} of {items.length} shown</p>
            </div>
            <label className="vn-library-search">
              <span>Filter reports</span>
              <input className="vn-field" type="search" autoComplete="off" value={query}
                onChange={(e) => setQuery(e.target.value)} placeholder="Project, path, or ID" />
            </label>
          </div>
          {visible.length === 0 && (
            <div className="vn-library-empty">
              <h3 className="vn-card-title">No matching reports</h3>
              <button type="button" className="vn-btn vn-btn-ghost mt-3" onClick={() => setQuery("")}>Clear filter</button>
            </div>
          )}
          <ul className="vn-report-list" aria-label="Saved reports">
            {visible.map((a) => {
              const partial = (a.incomplete_scanners ?? []).length > 0;
              return (
                <li key={a.id} className="vn-report-row">
                  <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
                    <div className="min-w-0">
                      <h3 className="vn-card-title">{a.project_name || a.id}</h3>
                      <p className="vn-code mt-0.5 break-all">{a.target}</p>
                      <p className="vn-meta mt-1"><time dateTime={a.created_at}>{new Date(a.created_at).toLocaleString()}</time> · <code>{a.id}</code></p>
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

                  <div className="vn-report-actions">
                    <a href={api.exportHtmlUrl(a.id)} target="_blank" rel="noreferrer" className="vn-btn vn-btn-ghost" title="Open HTML in a new tab">HTML</a>
                    <a href={api.exportJsonUrl(a.id)} className="vn-btn vn-btn-ghost">JSON</a>
                    <a href={api.exportHtmlUrl(a.id)} target="_blank" rel="noreferrer" className="vn-btn vn-btn-ghost" title="Opens the printable HTML report — use Print → Save as PDF">Print / PDF</a>
                    <Link to={`/assessments/${a.id}`} className="vn-link text-sm vn-report-detail">View in dashboard →</Link>
                  </div>
                </li>
              );
            })}
          </ul>
          <p className="vn-library-note">For a PDF, open the printable HTML report and choose <strong>Print → Save as PDF</strong>. There is no separate PDF file.</p>
        </>
      )}
    </div>
  );
}
