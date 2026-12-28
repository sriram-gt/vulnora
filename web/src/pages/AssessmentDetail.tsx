import "../styles/repository.css";
import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, Assessment, reachabilityFor } from "../api";
import { ConfidenceBadge, SeverityBadge } from "../components/SeverityBadge";
import { RiskBadge } from "../components/ScannerBadge";
import { RiskDistribution, SeverityDistribution } from "../components/Distribution";
import PageHeader from "../components/PageHeader";
import { PartialBanner } from "../components/ScannerBadge";
import { LoadingState, ErrorState, EmptyState } from "../components/States";
import { ScannerCoverage } from "../components/ScannerCoverage";

export default function AssessmentDetail() {
  const { id } = useParams<{ id: string }>();
  const [a, setA] = useState<Assessment | null>(null);
  const [error, setError] = useState("");
  const [sevFilter, setSevFilter] = useState("all");
  const [scannerFilter, setScannerFilter] = useState("all");
  useEffect(() => {
    let current = true;
    setA(null); setError(""); setSevFilter("all"); setScannerFilter("all");
    if (id) api.assessment(id).then((value) => { if (current) setA(value); })
      .catch((e) => { if (current) setError(String(e)); });
    return () => { current = false; };
  }, [id]);
  const findings = useMemo(() => {
    if (!a) return [];
    return a.findings.filter((f) => (sevFilter === "all" || f.severity === sevFilter) && (scannerFilter === "all" || f.source_scanner === scannerFilter));
  }, [a, sevFilter, scannerFilter]);
  if (error) return <div className="vn-page"><Link className="vn-link" to="/assessments">← Assessments</Link><ErrorState message={`Could not load assessment: ${error}`} /></div>;
  if (!a) return <div className="vn-page"><LoadingState label="Loading assessment…" /></div>;
  const scanners = [...new Set(a.findings.map((f) => f.source_scanner))];
  const disc = a.discovery as Record<string, unknown>;
  const ls = a.lifecycle_summary;
  // Pre-Phase-4 rows carry an empty lifecycle_summary {}; an object
  // with no counts is "not recorded", never "undefined".
  const hasLifecycle = !!ls && typeof ls.new === "number";
  const failed = a.incomplete_scanners ?? [];
  // Remediation-state changes this assessment's id carries in the
  // findings' append-only event histories (Phase 8 Milestone 7).
  const remChanges = a.findings.flatMap((f) =>
    (f.remediation_state_history ?? [])
      .filter((e) => e.assessment_id === a.id)
      .map((e) => ({ finding: f, ...e })));
  const riskBands = a.summary?.by_risk_band ?? a.by_risk_band ?? {};
  const sevCounts = a.summary?.by_severity ?? a.by_severity ?? {};
  // The detail endpoint returns no top-level `total` — only
  // `summary.total` (same latent gap the Overview works around).
  // Fall back to the findings array so the count is never blank.
  const total = a.summary?.total ?? a.total ?? a.findings.length;
  const unassessed = Math.max(0, total - Object.values(riskBands).reduce((s, v) => s + (v ?? 0), 0));
  return (
    <div className="vn-page repo-workspace">
      <Link to="/assessments" className="vn-link text-sm">← Assessments</Link>
      <PageHeader
        title={a.project_name}
        description={
          <span className="break-all">
            {a.target} · {new Date(a.created_at).toLocaleString()} · {total} findings
          </span>
        }
        actions={
          <>
            <a href={api.exportHtmlUrl(a.id)} target="_blank" rel="noreferrer" className="vn-btn vn-btn-ghost">HTML</a>
            <a href={api.exportJsonUrl(a.id)} className="vn-btn vn-btn-ghost">JSON</a>
            <a href={api.exportHtmlUrl(a.id)} target="_blank" rel="noreferrer" className="vn-btn vn-btn-ghost" title="Opens the printable HTML report — use Print → Save as PDF">Print / PDF</a>
          </>
        }
      />

      <nav className="repo-jumps" aria-label="Assessment sections">
        <a href="#repo-posture">Summary</a>
        <a href="#repo-coverage">Coverage</a>
        <a href="#repo-findings">Findings</a>
      </nav>
      <PartialBanner incompleteScanners={failed} context="this assessment" />

      {/* Posture strip: totals, severity + risk distributions, coverage */}
      <section id="repo-posture" tabIndex={-1} className="repo-posture vn-anim-in" aria-label="Assessment posture">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div>
            <p className="text-sm text-ink-muted">Findings</p>
            <p className="vn-stat-value mt-1">{total}</p>
            <p className="text-sm text-ink-muted mt-2">
              Status: {failed.length > 0 ? <span className="text-warn">PARTIAL — {failed.join(", ")} incomplete</span> : "Completed"}
            </p>
            <p className="text-sm text-ink-muted mt-1">
              Frameworks: {String((disc.frameworks as string[] | undefined)?.join(", ") || "none")} · Routes: {String(disc.routes ?? "")}
            </p>
            <p className="text-sm text-ink-muted mt-1">
              Risk bands: {Object.entries(riskBands).map(([k, v]) => `${k}: ${v}`).join(" · ") || "not assessed"}
            </p>
          </div>
          <SeverityDistribution title="By severity" counts={sevCounts} />
          <RiskDistribution title="By risk band" counts={riskBands} unassessed={unassessed > 0 ? unassessed : undefined} />
        </div>
      </section>

      <section id="repo-coverage" tabIndex={-1} className="vn-section mt-8" aria-label="Scanner coverage">
        <h2 className="vn-card-title mb-3">Scanner coverage</h2>
        <ScannerCoverage details={a.scanner_details} status={a.scanner_status} />
      </section>

      {hasLifecycle && (
        <section className="vn-section mt-8 text-sm" aria-label="Finding lifecycle">
          <p className="font-semibold text-ink">Finding lifecycle — this scan</p>
          <p className="text-ink-muted mt-1">New: {ls!.new} · Existing: {ls!.existing} · Resolved: {ls!.resolved} · Reappeared: {ls!.reappeared} · Coverage gap: {ls!.coverage_gap}</p>
          <p className="text-ink-muted mt-1">“Resolved” means the finding was seen before and this scan had coverage of its source and did not observe it. A finding absent under incomplete coverage is a coverage gap, not a resolution.</p>
        </section>
      )}

      {remChanges.length > 0 && (
        <section className="vn-section mt-8 text-sm" aria-label="Remediation changes">
          <p className="font-semibold text-ink">Remediation-state changes in this assessment ({remChanges.length})</p>
          <ul className="mt-1">
            {remChanges.map((c, i) => (
              <li key={`${c.finding.id}-${i}`} className="border-t border-line py-1">
                {c.finding.title} — {c.from_state} → {c.to_state}
                <span className="text-ink-muted"> · {new Date(c.at).toLocaleString()}{c.reason ? ` · ${c.reason}` : ""}{c.note ? ` · ${c.note}` : ""}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <h2 id="repo-findings" tabIndex={-1} className="vn-section-title mt-10">Findings</h2>
      <div className="repo-note mt-4 text-sm text-ink-body">
        <p className="font-semibold text-ink">How to read severity here</p>
        <p className="mt-1">Severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available) — not proof it is exploitable in this application. Dependency findings show the installed version is in the affected range; their reachability in this application is unproven unless app code is shown calling the vulnerable function. A critical dependency finding is therefore not a confirmed exploitable vulnerability.</p>
      </div>

      <div className="flex gap-2 mt-6 flex-wrap">
        <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="vn-field" aria-label="Filter by severity">
          <option value="all">All severities</option>{["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={scannerFilter} onChange={(e) => setScannerFilter(e.target.value)} className="vn-field" aria-label="Filter by source">
          <option value="all">All sources</option>{scanners.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="text-sm text-ink-muted self-center">{findings.length} shown</span>
      </div>

      {findings.length === 0 ? (
        <EmptyState title={a.findings.length ? "No findings match these filters." : "No findings recorded"}>
          <p>{a.findings.length ? "Change the severity or source to broaden the results." : "Check scanner coverage above to see which checks ran."}</p>
        </EmptyState>
      ) : (
        <ul className="mt-4 border-b border-line">
          {findings.map((f) => (
            <li key={f.id}>
              <Link to={`/assessments/${a.id}/findings/${f.id}`} className="vn-finding-row block no-underline !py-4">
                <span className="flex flex-wrap items-start gap-x-4 gap-y-2">
                  <span className="w-2 shrink-0 self-stretch rounded-full" aria-hidden="true" style={{ background: `var(--color-sev-${f.severity})` }} />
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      {f.risk && <RiskBadge band={f.risk.band} />}
                      <span className="font-medium text-ink">{f.title}</span>
                    </span>
                    <span className="block text-xs text-ink-muted mt-1">{f.category} · {f.asset}</span>
                    <span className="block text-xs text-ink-muted mt-0.5">
                      {f.source_scanner}{f.rule_id ? ` / ${f.rule_id}` : ""} · Reachability: {reachabilityFor(f).reachabilityShort}
                    </span>
                  </span>
                  <span className="flex flex-col items-end gap-1 shrink-0">
                    <ConfidenceBadge confidence={f.confidence} />
                    <span className="vn-link text-sm">Detail →</span>
                  </span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
