import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, Assessment, AssessmentSummary } from "../api";
import { PartialBanner } from "../components/ScannerBadge";
import { SecurityStatusBanner, osvUnavailable } from "../components/SecurityStatus";
import { RiskDistribution, SeverityDistribution } from "../components/Distribution";
import { ScannerCoverage } from "../components/ScannerCoverage";
import { EmptyState, ErrorState, LoadingState } from "../components/States";

function WorkspaceIntro() {
  return (
    <header className="vn-overview-mast">
      <svg className="vn-overview-art" viewBox="0 0 280 220" preserveAspectRatio="xMaxYMid slice" aria-hidden="true" focusable="false">
        <path className="fold" d="M56-24h47l77 138-24 42z M187-17h47L91 237H44z" />
        <path className="edge" d="m10-24 120 213 M34-24l109 193 M56-24l100 180 M104-24l76 138 M190-21 42 242 M212-18 66 242 M235-20 90 240 M258-18 111 242 M282-18 137 240" />
        <path className="spine" d="M216-20h4L72 242h-4z" />
      </svg>
      <div className="vn-overview-content">
        <p className="vn-overview-kicker">Vulnora workspace</p>
        <h1>Security overview</h1>
        <p className="vn-overview-copy">
          Scan a repository on this machine, or check one public page you’re authorized to audit.
        </p>
        <div className="mt-5 flex flex-wrap gap-2">
          <Link to="/scans" className="vn-btn vn-btn-primary">Start a scan</Link>
          <Link to="/website-audits" className="vn-btn vn-btn-ghost">Audit a website</Link>
        </div>
      </div>
    </header>
  );
}

function LatestAssessment({ latest, summary }: { latest: Assessment; summary: AssessmentSummary }) {
  const bySeverity = latest.summary?.by_severity ?? latest.by_severity ?? {};
  const total = latest.summary?.total ?? latest.total ?? latest.findings.length;
  const risk = useMemo(() => {
    const counts: Record<string, number> = {};
    let withRisk = 0;
    for (const finding of latest.findings) {
      if (finding.risk) {
        counts[finding.risk.band] = (counts[finding.risk.band] ?? 0) + 1;
        withRisk++;
      }
    }
    return { counts, withRisk, total: latest.findings.length };
  }, [latest]);
  return (
    <>
      <section className="vn-latest" aria-label="Security posture">
        <div className="vn-latest-head">
          <div>
            <h2 className="text-sm font-medium text-ink-body">Latest assessment</h2>
            <p className="vn-latest-title">{summary.project_name}</p>
            <p className="vn-latest-meta">
              <code>{summary.target}</code>
              <time dateTime={summary.created_at}>{new Date(summary.created_at).toLocaleString()}</time>
            </p>
          </div>
          <Link to={`/assessments/${summary.id}`} className="vn-btn vn-btn-ghost">View latest assessment</Link>
        </div>
        {(latest.incomplete_scanners?.length ?? 0) > 0 && (
          <div className="mt-5">
            <PartialBanner incompleteScanners={latest.incomplete_scanners ?? []} context="latest assessment" osvUnavailable={osvUnavailable(latest.scanner_details, latest.scanner_status)} />
          </div>
        )}
        <dl>
          <div><dt>Total findings</dt><dd className="vn-stat-value mt-1">{total}</dd></div>
          <div><dt>Critical</dt><dd className="vn-stat-value mt-1 text-sev-critical">{bySeverity.critical ?? 0}</dd></div>
          <div><dt>High</dt><dd className="vn-stat-value mt-1 text-sev-high">{bySeverity.high ?? 0}</dd></div>
        </dl>
      </section>
      <section className="vn-overview-section" aria-labelledby="ov-findings">
        <h2 id="ov-findings" className="vn-section-title mb-4">Finding breakdown</h2>
        <div className="grid gap-8 md:grid-cols-2">
          <SeverityDistribution
            title={`Severity distribution — ${total} findings`}
            counts={bySeverity}
            note={<p className="mt-3 text-xs leading-relaxed text-ink-muted">
              A vulnerability's severity is not proof it is exploitable in this application. A dependency finding means the installed
              version is affected; reachability in this application is unproven.
            </p>}
          />
          {risk.total > 0 && risk.withRisk === 0 ? (
            <div>
              <h3 className="vn-card-title mb-3">Risk-band distribution (risk-model-v1)</h3>
              <p className="text-sm text-ink-muted">This assessment predates risk scoring. Re-scan the project to get risk bands.</p>
            </div>
          ) : (
            <RiskDistribution title="Risk-band distribution (risk-model-v1)" counts={risk.counts}
              unassessed={risk.total - risk.withRisk}
              note={<>
                {risk.withRisk < risk.total && <p className="mt-3 text-xs leading-relaxed text-ink-muted">
                  {risk.total - risk.withRisk} of {risk.total} findings carry no risk assessment (pre-Phase-7 records).
                </p>}
                <p className="mt-2 text-xs leading-relaxed text-ink-muted">
                  Risk ranks findings by applicability, reachability, confidence and exposure. A critical-severity finding can have a lower risk band.
                </p>
              </>}
            />
          )}
        </div>
      </section>
      <section className="vn-overview-section vn-section" aria-labelledby="ov-coverage">
        <h2 id="ov-coverage" className="vn-section-title mb-4">Scanner coverage — latest assessment</h2>
        <ScannerCoverage details={latest.scanner_details} status={latest.scanner_status} />
      </section>
    </>
  );
}

function RecentAssessments({ items }: { items: AssessmentSummary[] }) {
  return (
    <section className="vn-overview-section" aria-labelledby="ov-history">
      <div className="vn-overview-rail">
        <h2 id="ov-history" className="vn-section-title">Recent assessments</h2>
        <Link to="/assessments" className="vn-link text-sm">View all assessments</Link>
      </div>
      <ul className="vn-recent-list">
        {items.slice(0, 5).map((a) => (
          <li key={a.id}>
            <Link to={`/assessments/${a.id}`} className="vn-recent-row">
              <span>
                <span className="font-semibold">{a.project_name}</span>
                <time dateTime={a.created_at}>{new Date(a.created_at).toLocaleString()}</time>
              </span>
              <span className="vn-recent-numbers">
                <span>{a.total} finding{a.total === 1 ? "" : "s"}</span>
                <span className="text-sev-critical">{a.by_severity.critical ?? 0} critical</span>
                <span className="text-sev-high">{a.by_severity.high ?? 0} high</span>
                {(a.incomplete_scanners?.length ?? 0) > 0 && <span className="text-warn">Partial</span>}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function Dashboard() {
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [itemsError, setItemsError] = useState("");
  const [latest, setLatest] = useState<Assessment | null>(null);
  const [latestError, setLatestError] = useState("");
  const [listAttempt, retryList] = useState(0);
  const [detailAttempt, retryDetail] = useState(0);
  const latestId = items?.[0]?.id;

  useEffect(() => {
    let active = true;
    setItemsError("");
    api.assessments().then((result) => { if (active) setItems(result); })
      .catch((e) => { if (active) setItemsError(String(e)); });
    return () => { active = false; };
  }, [listAttempt]);
  useEffect(() => {
    let active = true;
    setLatest(null);
    setLatestError("");
    if (latestId) {
      api.assessment(latestId).then((result) => { if (active) setLatest(result); })
        .catch((e) => { if (active) setLatestError(String(e)); });
    }
    return () => { active = false; };
  }, [latestId, detailAttempt]);

  return (
    <div className="vn-page">
      <WorkspaceIntro />
      <div className="vn-overview-status"><SecurityStatusBanner /></div>
      {itemsError ? (
        <ErrorState message={itemsError} onRetry={() => retryList((n) => n + 1)} />
      ) : !items ? (
        <LoadingState label="Loading assessments…" />
      ) : items.length === 0 ? (
        <EmptyState title="No assessments yet">
          <p>Run your first local scan to see findings, scanner coverage and assessment history here.
            Website audits are separate and don’t create repository assessments.</p>
        </EmptyState>
      ) : (
        <>
          {latestError ? (
            <ErrorState message={latestError} onRetry={() => retryDetail((n) => n + 1)} />
          ) : latest ? (
            <LatestAssessment latest={latest} summary={items[0]} />
          ) : (
            <LoadingState label="Loading latest assessment…" />
          )}
          <RecentAssessments items={items} />
        </>
      )}
    </div>
  );
}
