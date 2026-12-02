import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, Assessment, AssessmentSummary } from "../api";
import { PartialBanner } from "../components/ScannerBadge";
import { SecurityStatusBanner, osvUnavailable } from "../components/SecurityStatus";
import { RiskDistribution, SeverityDistribution } from "../components/Distribution";
import { ScannerCoverage } from "../components/ScannerCoverage";
import { EmptyState, ErrorState, LoadingState } from "../components/States";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const RISK_BANDS = ["critical", "high", "medium", "low", "minimal"] as const;

/** Overview (redesign §4): a cinematic command centre, not a grid
 * of identical stat cards. A hero opens the page, a large editorial
 * posture panel carries the headline numbers, and the severity and
 * risk distributions are kept SEPARATE — risk is a ranking, never a
 * severity. Every number comes from api.assessments() /
 * api.assessment() only; nothing here is invented. */
export default function Dashboard() {
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [itemsError, setItemsError] = useState("");
  const [latest, setLatest] = useState<Assessment | null>(null);
  const [latestError, setLatestError] = useState("");

  const loadList = () => {
    setItemsError("");
    api.assessments().then(setItems).catch((e) => setItemsError(String(e)));
  };
  useEffect(() => { loadList(); }, []);
  useEffect(() => {
    if (!items || items.length === 0) { setLatest(null); return; }
    setLatestError("");
    api.assessment(items[0].id).then(setLatest).catch((e) => setLatestError(String(e)));
  }, [items]);

  const bySeverity = latest?.summary?.by_severity ?? latest?.by_severity ?? {};
  // GET /api/assessments/{id} carries the total only inside summary
  // (the list endpoint has a top-level total); fall back to the
  // findings array so the headline stat never renders blank.
  const total = latest?.summary?.total ?? latest?.total ?? latest?.findings.length ?? 0;
  const riskCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    let withRisk = 0;
    for (const f of latest?.findings ?? []) {
      if (f.risk) { counts[f.risk.band] = (counts[f.risk.band] ?? 0) + 1; withRisk += 1; }
    }
    return { counts, withRisk, total: latest?.findings.length ?? 0 };
  }, [latest]);

  const latestId = items && items.length > 0 ? items[0].id : null;

  return (
    <div className="vn-page">
      <header className="vn-hero vn-anim-in">
        <p className="vn-eyebrow mb-3">Vulnora — local security auditing</p>
        <h1 className="vn-hero-title max-w-3xl">Your application&rsquo;s security, understood.</h1>
        <p className="vn-lede mt-4 max-w-2xl">
          Local project scanning only. No source uploads, no DAST, no cloud AI. Findings come from
          real scanner runs or labelled Vulnora checks — audited on this machine, under your control.
        </p>
        <div className="mt-6 flex flex-wrap gap-2">
          <Link to="/scans" className="vn-btn vn-btn-primary">Start a scan</Link>
          {latestId && (
            <Link to={`/assessments/${latestId}`} className="vn-btn vn-btn-ghost">View latest assessment</Link>
          )}
        </div>
      </header>

      {/* Live security status (Phase 9 §10): the sandbox probe,
       * OSV-DB state and integrity state read from the backend —
       * replaces the stale "isolation is NOT implemented" warning. */}
      <SecurityStatusBanner />

      {itemsError ? (
        <div className="mt-6"><ErrorState message={itemsError} onRetry={loadList} /></div>
      ) : !items ? (
        <div className="mt-6"><LoadingState label="Loading assessments…" /></div>
      ) : items.length === 0 ? (
        <div className="mt-6">
          <EmptyState title="No assessments yet">
            <p>Run a scan from the <Link to="/scans" className="vn-link">Scans page</Link>, or from the CLI: <code className="text-primary-bright">python -m vulnora_cli scan fixtures/vulnerable-nextjs-supabase</code></p>
          </EmptyState>
        </div>
      ) : (
        <>
          {latestError ? (
            <div className="mt-6"><ErrorState message={latestError} onRetry={() => api.assessment(items[0].id).then(setLatest).catch((e) => setLatestError(String(e)))} /></div>
          ) : !latest ? (
            <div className="mt-6"><LoadingState label="Loading latest assessment…" /></div>
          ) : (
            <>
              {(latest.incomplete_scanners?.length ?? 0) > 0 && (
                <div className="mt-6"><PartialBanner incompleteScanners={latest.incomplete_scanners ?? []} context="latest assessment" osvUnavailable={osvUnavailable(latest.scanner_details, latest.scanner_status)} /></div>
              )}

              {/* Posture: one editorial panel with the headline numbers. */}
              <section aria-label="Security posture" className="vn-panel vn-anim-in mt-6">
                <p className="vn-eyebrow mb-4">Latest assessment</p>
                <p className="text-sm text-ink-body">
                  {items[0].project_name} · <span className="break-all">{items[0].target}</span> ·{" "}
                  {new Date(items[0].created_at).toLocaleString()}
                  {" · "}
                  <Link to={`/assessments/${items[0].id}`} className="vn-link">View →</Link>
                </p>
                <dl className="mt-6 grid grid-cols-3 gap-4">
                  <div>
                    <dt className="vn-stat-label">Total findings</dt>
                    <dd className="vn-stat-value mt-1">{total}</dd>
                  </div>
                  <div>
                    <dt className="vn-stat-label">Critical</dt>
                    <dd className="vn-stat-value mt-1 text-sev-critical">{bySeverity.critical ?? 0}</dd>
                  </div>
                  <div>
                    <dt className="vn-stat-label">High</dt>
                    <dd className="vn-stat-value mt-1 text-sev-high">{bySeverity.high ?? 0}</dd>
                  </div>
                </dl>
              </section>

              <div className="mt-4 grid gap-4 md:grid-cols-2">
                <div className="vn-card">
                  <SeverityDistribution
                    title={`Severity distribution — ${total} findings`}
                    counts={bySeverity}
                    note={
                      <p className="mt-3 text-xs leading-relaxed text-ink-muted">Severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available), not proof it is exploitable in this application. Dependency findings: the installed version is in the affected range, but reachability in this application is unproven. A critical dependency finding is not a confirmed exploitable vulnerability.</p>
                    }
                  />
                </div>
                <div className="vn-card">
                  {riskCounts.total > 0 && riskCounts.withRisk === 0 ? (
                    <>
                      <h3 className="vn-card-title mb-3">Risk-band distribution (risk-model-v1)</h3>
                      <p className="text-sm text-ink-muted">Risk data is not available for this assessment — it was scanned before Phase 7 added the risk engine. Re-scan the project to get risk bands.</p>
                    </>
                  ) : (
                    <RiskDistribution
                      title="Risk-band distribution (risk-model-v1)"
                      counts={riskCounts.counts}
                      unassessed={riskCounts.total - riskCounts.withRisk}
                      note={
                        <>
                          {riskCounts.withRisk < riskCounts.total && (
                            <p className="mt-3 text-xs leading-relaxed text-ink-muted">{riskCounts.total - riskCounts.withRisk} of {riskCounts.total} findings carry no risk assessment (pre-Phase-7 records).</p>
                          )}
                          <p className="mt-2 text-xs leading-relaxed text-ink-muted">
                            Risk is a ranking, not a severity: a critical-severity finding can sit in a lower band when
                            it is not applicable in this configuration. See the finding detail for the applicability,
                            reachability, confidence and exposure behind each score.
                          </p>
                        </>
                      }
                    />
                  )}
                </div>
              </div>

              <div className="vn-card mt-4">
                <h3 className="vn-card-title mb-3">Scanner coverage — latest assessment</h3>
                <ScannerCoverage details={latest.scanner_details} status={latest.scanner_status} />
              </div>
            </>
          )}

          <h2 className="vn-section-title mt-10 mb-4">Recent assessments</h2>
          <ul className="divide-y divide-line border-y border-line">
            {items.slice(0, 5).map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-x-6 gap-y-1 py-3">
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium text-ink">{a.project_name}</span>
                  <span className="block text-xs text-ink-muted">{new Date(a.created_at).toLocaleString()}</span>
                </span>
                <span className="text-sm text-ink-body tabular-nums">
                  {a.total} finding{a.total === 1 ? "" : "s"}
                  {" · "}
                  <span className="text-sev-critical">{a.by_severity.critical ?? 0} critical</span>
                  {" · "}
                  <span className="text-sev-high">{a.by_severity.high ?? 0} high</span>
                </span>
                <Link to={`/assessments/${a.id}`} className="vn-link text-sm">View →</Link>
              </li>
            ))}
          </ul>
          {items.length > 5 && (
            <p className="mt-3 text-sm text-ink-muted"><Link to="/assessments" className="vn-link">All {items.length} assessments →</Link></p>
          )}
        </>
      )}
    </div>
  );
}
