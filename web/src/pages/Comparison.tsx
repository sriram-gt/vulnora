import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, AssessmentSummary, ComparisonFinding, ComparisonResult } from "../api";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import "../styles/workspace-tools.css";
import PageHeader from "../components/PageHeader";
import { SeverityBadge } from "../components/SeverityBadge";
import { RiskBadge } from "../components/ScannerBadge";

/** Assessment comparison (Phase 8 Milestone 7, restyled in the
 * redesign §7). Two assessments of the same project, baseline = the
 * earlier scan. "Resolved" means the later scan had full coverage
 * of the finding's source and did not observe it; "Not observed"
 * means the finding is absent but the later scan lacked that
 * coverage — absence is never presented as resolution. Risk scores
 * are compared only when both assessments share one risk-model
 * version; when they differ the page says so and shows no score
 * comparison. Everything here is server data.
 *
 * Each outcome category is a flat section separated by a
 * hairline; the count keeps its tone colour, so introduced /
 * resolved / not-observed / changed stay distinguishable at a
 * glance without a coloured card border per section. */

function FindingList({ items, empty }: { items: ComparisonFinding[]; empty: string }) {
  if (items.length === 0) return <p className="text-ink-muted text-sm">{empty}</p>;
  return (
    <ul className="text-sm space-y-1">
      {items.map((f) => (
        <li key={f.canonical_id} className="border-t border-line py-2 first:border-t-0 first:pt-0">
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity ?? "info"} />
            <span className="font-medium text-ink">{f.title ?? f.rule_id ?? f.id}</span>
            {f.risk_score !== null && f.risk_score !== undefined && (
              <span className="text-ink-muted">risk {f.risk_score} ({f.risk_band ?? "?"})</span>
            )}
          </span>
          <span className="block text-xs text-ink-muted mt-1">
            {f.source_scanner ?? ""}{f.rule_id ? ` / ${f.rule_id}` : ""}
            {"reason" in f && (f as { reason?: string }).reason && (
              <span className="text-warn"> — {(f as { reason?: string }).reason}</span>
            )}
            {"resolved_by_history" in f && (f as { resolved_by_history?: boolean }).resolved_by_history && (
              <span> (confirmed by this scan&rsquo;s resolved list)</span>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}

type Tone = "danger" | "ok" | "warn" | "severity" | "risk" | "neutral" | "primary";
const TONE_COUNT: Record<Tone, string> = {
  danger: "text-danger",
  ok: "text-ok",
  warn: "text-warn",
  severity: "text-sev-high",
  risk: "text-secondary",
  neutral: "text-ink-muted",
  primary: "text-primary",
};

function Section({ title, count, tone, children }: { title: string; count: number; tone: Tone; children: React.ReactNode }) {
  return (
    <section className="vn-section mt-8">
      <h2 className="vn-card-title">
        {title}{" "}
        <span className={`font-semibold tabular-nums ${TONE_COUNT[tone]}`}>({count})</span>
      </h2>
      <div className="mt-3">{children}</div>
    </section>
  );
}

export default function Comparison() {
  const [params] = useSearchParams();
  const a = params.get("a") ?? "";
  const b = params.get("b") ?? "";
  // A navigation between comparison pairs must not keep the previous pair's
  // outcome in view while the new request is in flight.
  return <ComparisonView key={JSON.stringify([a, b])} a={a} b={b} />;
}

function ComparisonView({ a, b }: { a: string; b: string }) {
  const [result, setResult] = useState<ComparisonResult | null>(null);
  const [error, setError] = useState("");
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [pickA, setPickA] = useState("");
  const [pickB, setPickB] = useState("");

  useEffect(() => {
    let active = true;
    const fail = (e: unknown) => { if (active) setError(String(e)); };
    if (a && b) {
      api.compare(a, b).then((data) => { if (active) setResult(data); }).catch(fail);
    } else {
      api.assessments().then((data) => { if (active) setItems(data); }).catch(fail);
    }
    return () => { active = false; };
  }, [a, b]);

  const picked = useMemo(() => {
    if (!items) return null;
    const pa = items.find((x) => x.id === pickA);
    const pb = items.find((x) => x.id === pickB);
    if (!pa || !pb) return null;
    // F5 (Phase 8 review): same-project is a project-IDENTITY
    // comparison (project_id, falling back to the project path),
    // never a display-name comparison — two different projects can
    // share a directory basename.
    return { pa, pb, sameProject: (pa.project_id ?? pa.target) === (pb.project_id ?? pb.target) };
  }, [items, pickA, pickB]);

  const canCompare = picked?.sameProject && pickA !== pickB;

  if (a && b) {
    if (error) return <div className="vn-page"><ErrorState message={error} onRetry={() => window.location.reload()} /></div>;
    if (!result) return <div className="vn-page"><LoadingState label="Comparing assessments…" /></div>;
    return (
      <div className="vn-page">
        <Link to="/assessments" className="vn-link text-sm">← Assessments</Link>
        <PageHeader title="Assessment comparison" description="What changed between two scans of the same project." />
        <dl className="vn-snapshot-pair">
          {([["Baseline", result.baseline], ["Later scan", result.comparison]] as const).map(([label, scan]) => (
            <div key={label}>
              <dt className="text-sm text-ink-muted">{label}</dt>
              <dd className="vn-card-title">{scan.project_name}</dd>
              <dd className="text-sm text-ink-body"><time dateTime={scan.created_at}>{new Date(scan.created_at).toLocaleString()}</time></dd>
              <dd className="vn-meta"><code>{scan.id}</code> · {scan.total} {scan.total === 1 ? "finding" : "findings"}</dd>
            </div>
          ))}
        </dl>
        {result.swapped && (
          <p className="text-ink-muted text-sm mt-3 mb-4">Note: the ids were given in reverse chronological order, so the earlier assessment is shown as the baseline.</p>
        )}
        {result.risk_model_warning && (
          <div className="vn-banner-warn mt-4 text-sm text-warn">
            <p className="font-semibold">Risk scores are not comparable here</p>
            <p className="mt-1">{result.risk_model_warning}</p>
          </div>
        )}
        <section className="vn-section mt-8 text-sm">
          <h2 className="vn-card-title">Scanner coverage</h2>
          <p className="text-ink-muted mt-1">
            Baseline incomplete: {result.scanner_coverage.incomplete_scanners_baseline.join(", ") || "none"} ·{" "}
            Later incomplete: {result.scanner_coverage.incomplete_scanners_comparison.join(", ") || "none"}
          </p>
          {result.scanner_coverage.differences.length === 0 ? (
            <p className="text-ink-muted">No scanner-status differences between the two scans.</p>
          ) : (
            <ul className="mt-1">
              {result.scanner_coverage.differences.map((d) => (
                <li key={d.scanner}>{d.scanner}: {d.baseline ?? "not run"} → {d.comparison ?? "not run"}</li>
              ))}
            </ul>
          )}
        </section>

        {/* Headline deltas: introduced / resolved / not observed —
         * one flat strip, numbers coloured by tone, labels plain. */}
        <div className="vn-comparison-totals">
          <div>
            <p className="vn-stat-value text-danger">{result.introduced.length}</p>
            <p className="text-sm text-ink-muted mt-1">Introduced</p>
          </div>
          <div>
            <p className="vn-stat-value text-ok">{result.resolved.length}</p>
            <p className="text-sm text-ink-muted mt-1">Resolved</p>
          </div>
          <div>
            <p className="vn-stat-value text-warn">{result.not_observed.length}</p>
            <p className="text-sm text-ink-muted mt-1">Not observed</p>
          </div>
        </div>

        <Section title="Findings introduced" count={result.introduced.length} tone="danger">
          <FindingList items={result.introduced} empty="No findings were introduced." />
        </Section>
        <Section title="Findings resolved" count={result.resolved.length} tone="ok">
          <FindingList items={result.resolved} empty="No findings were resolved. (A finding is only “resolved” when the later scan had full coverage of its source.)" />
        </Section>
        <Section title="Not observed — not resolved" count={result.not_observed.length} tone="warn">
          <FindingList items={result.not_observed} empty="No findings are missing under incomplete coverage." />
        </Section>
        <Section title="Severity changed" count={result.severity_changed.length} tone="severity">
          {result.severity_changed.length === 0 ? <p className="text-ink-muted text-sm">No severity changes.</p> : (
            <ul className="text-sm space-y-1">
              {result.severity_changed.map((f) => (
                <li key={f.canonical_id} className="border-t border-line py-2 first:border-t-0 first:pt-0">
                  {f.title ?? f.rule_id} — {f.severity_before} → <span className="font-medium">{f.severity_after}</span>
                </li>
              ))}
            </ul>
          )}
        </Section>
        <Section title="Risk changed" count={result.risk_changed.length} tone="risk">
          {!result.risk_scores_comparable ? (
            <p className="text-ink-muted text-sm">Risk scores are not compared — see the warning above.</p>
          ) : result.risk_changed.length === 0 ? (
            <p className="text-ink-muted text-sm">No risk-score changes.</p>
          ) : (
            <ul className="text-sm space-y-1">
              {result.risk_changed.map((f) => (
                <li key={f.canonical_id} className="border-t border-line py-2 first:border-t-0 first:pt-0">
                  {f.title ?? f.rule_id} — risk {f.risk_before?.score} ({f.risk_before?.band}) → {f.risk_after?.score} ({f.risk_after?.band}){" "}
                  {f.risk_after?.band && <RiskBadge band={f.risk_after.band} />}
                </li>
              ))}
            </ul>
          )}
        </Section>
        <Section title="Applicability changed" count={result.applicability_changed.length} tone="neutral">
          {result.applicability_changed.length === 0 ? <p className="text-ink-muted text-sm">No applicability changes.</p> : (
            <ul className="text-sm space-y-1">
              {result.applicability_changed.map((f) => (
                <li key={f.canonical_id} className="border-t border-line py-2 first:border-t-0 first:pt-0">{f.title ?? f.rule_id} — {f.applicability_before} → {f.applicability_after}</li>
              ))}
            </ul>
          )}
        </Section>
        <Section title="Reachability changed" count={result.reachability_changed.length} tone="neutral">
          {result.reachability_changed.length === 0 ? <p className="text-ink-muted text-sm">No reachability changes.</p> : (
            <ul className="text-sm space-y-1">
              {result.reachability_changed.map((f) => (
                <li key={f.canonical_id} className="border-t border-line py-2 first:border-t-0 first:pt-0">{f.title ?? f.rule_id} — {f.reachability_before} → {f.reachability_after}</li>
              ))}
            </ul>
          )}
        </Section>
        <Section title="Remediation-state changes between the scans" count={result.remediation_changed.length} tone="primary">
          {result.remediation_changed.length === 0 ? <p className="text-ink-muted text-sm">No remediation-state changes between these two scans.</p> : (
            <ul className="text-sm space-y-1">
              {result.remediation_changed.map((c, i) => (
                <li key={`${c.finding_id}-${i}`} className="border-t border-line py-2 first:border-t-0 first:pt-0">
                  {c.title ?? c.finding_id} — {c.from_state} → <span className="font-medium">{c.to_state}</span>
                  <span className="text-ink-muted"> · {new Date(c.at).toLocaleString()}{c.reason ? ` · ${c.reason}` : ""}{c.note ? ` · ${c.note}` : ""}</span>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
    );
  }

  // No a/b params: pick two assessments of the same project.
  return (
    <div className="vn-page">
      <Link to="/assessments" className="vn-link text-sm">← Assessments</Link>
      <PageHeader
        title="Compare assessments"
        description="Pick two scans of the same project. The earlier scan is the baseline."
      />
      {error ? (
        <ErrorState message={error} onRetry={() => window.location.reload()} />
      ) : !items ? (
        <LoadingState label="Loading assessments…" />
      ) : items.length < 2 ? (
        <EmptyState title="Need two assessments to compare">
          <p><Link className="vn-link" to="/scans">Run a scan</Link> to record another assessment of the same project.</p>
        </EmptyState>
      ) : (
        <div className="vn-compare-picker">
          <div className="vn-snapshot-pair">
            {([{ label: "Baseline assessment", value: pickA, change: setPickA },
              { label: "Later assessment", value: pickB, change: setPickB }]).map(({ label, value, change }) => (
              <label key={label}>
                <span className="vn-card-title">{label}</span>
                <select value={value} onChange={(e) => change(e.target.value)} className="vn-field mt-2 w-full">
                  <option value="">Choose an assessment…</option>
                  {items.map((x) => <option key={x.id} value={x.id}>{x.project_name} · {x.id} · {new Date(x.created_at).toLocaleString()}</option>)}
                </select>
              </label>
            ))}
          </div>
          <div className="vn-compare-submit">
            <p className="text-sm text-ink-muted" aria-live="polite">
              {picked && !picked.sameProject ? "These are different projects. Choose two assessments of the same project."
                : picked && pickA === pickB ? "Choose two different assessments."
                : "Only assessments from the same project can be compared."}
            </p>
            {canCompare
              ? <Link to={`/compare?${new URLSearchParams({ a: pickA, b: pickB })}`} className="vn-btn vn-btn-primary">Compare →</Link>
              : <button type="button" disabled className="vn-btn vn-btn-primary">Compare →</button>}
          </div>
        </div>
      )}
    </div>
  );
}
