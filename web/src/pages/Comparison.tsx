import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, AssessmentSummary, ComparisonFinding, ComparisonResult } from "../api";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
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
 * Each outcome category is a distinct composed block with its own
 * accent, so introduced / resolved / not-observed / changed can
 * never be confused at a glance. */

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
const TONE_STYLES: Record<Tone, string> = {
  danger: "border-danger/40",
  ok: "border-ok/40",
  warn: "border-warn/40",
  severity: "border-sev-high/40",
  risk: "border-secondary/50",
  neutral: "border-line",
  primary: "border-primary/40",
};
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
    <section className={`vn-card mt-4 border ${TONE_STYLES[tone]}`}>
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
  const [result, setResult] = useState<ComparisonResult | null>(null);
  const [error, setError] = useState("");
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [pickA, setPickA] = useState("");
  const [pickB, setPickB] = useState("");

  useEffect(() => {
    if (!a || !b) {
      api.assessments().then(setItems).catch((e) => setError(String(e)));
      return;
    }
    setError("");
    api.compare(a, b).then(setResult).catch((e) => setError(String(e)));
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

  if (a && b) {
    if (error) return <div className="vn-page"><ErrorState message={error} onRetry={() => window.location.reload()} /></div>;
    if (!result) return <div className="vn-page"><LoadingState label="Comparing assessments…" /></div>;
    return (
      <div className="vn-page">
        <Link to="/assessments" className="vn-link text-sm">← Assessments</Link>
        <PageHeader
          eyebrow="Comparison"
          title="Assessment comparison"
          description={
            <span>
              Baseline: {result.baseline.project_name} · {result.baseline.id} · {new Date(result.baseline.created_at).toLocaleString()} · {result.baseline.total} findings
              {" "}→ Later: {result.comparison.id} · {new Date(result.comparison.created_at).toLocaleString()} · {result.comparison.total} findings
            </span>
          }
        />
        {result.swapped && (
          <p className="text-ink-muted text-sm -mt-4 mb-4">Note: the ids were given in reverse chronological order, so the earlier assessment is shown as the baseline.</p>
        )}
        {result.risk_model_warning && (
          <div className="vn-banner-warn mt-4 text-sm text-warn">
            <p className="font-semibold">Risk scores are not comparable here</p>
            <p className="mt-1">{result.risk_model_warning}</p>
          </div>
        )}
        <section className="vn-card mt-4 text-sm">
          <p className="font-semibold text-ink">Scanner coverage</p>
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

        {/* Headline deltas: introduced / resolved / not observed */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-6">
          <div className="vn-card border border-danger/40 text-center">
            <p className="vn-stat-value text-danger">{result.introduced.length}</p>
            <p className="vn-stat-label mt-1">Introduced</p>
          </div>
          <div className="vn-card border border-ok/40 text-center">
            <p className="vn-stat-value text-ok">{result.resolved.length}</p>
            <p className="vn-stat-label mt-1">Resolved</p>
          </div>
          <div className="vn-card border border-warn/40 text-center">
            <p className="vn-stat-value text-warn">{result.not_observed.length}</p>
            <p className="vn-stat-label mt-1">Not observed</p>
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
        eyebrow="Comparison"
        title="Compare assessments"
        description="Pick two scans of the same project. The earlier scan is the baseline."
      />
      {error ? (
        <ErrorState message={error} onRetry={() => window.location.reload()} />
      ) : !items ? (
        <LoadingState label="Loading assessments…" />
      ) : items.length < 2 ? (
        <EmptyState title="Need two assessments to compare">
          <p>Run at least two scans of the same project first.</p>
        </EmptyState>
      ) : (
        <div className="flex gap-2 items-center flex-wrap">
          <select value={pickA} onChange={(e) => setPickA(e.target.value)} className="vn-field" aria-label="Baseline assessment">
            <option value="">Baseline…</option>
            {items.map((x) => <option key={x.id} value={x.id}>{x.project_name} · {x.id} · {new Date(x.created_at).toLocaleString()}</option>)}
          </select>
          <select value={pickB} onChange={(e) => setPickB(e.target.value)} className="vn-field" aria-label="Later assessment">
            <option value="">Later…</option>
            {items.map((x) => <option key={x.id} value={x.id}>{x.project_name} · {x.id} · {new Date(x.created_at).toLocaleString()}</option>)}
          </select>
          {picked && !picked.sameProject && (
            <span className="text-warn text-sm">These are different projects — comparison only works within one project.</span>
          )}
          <Link
            to={picked && picked.sameProject ? `/compare?a=${pickA}&b=${pickB}` : "#"}
            aria-disabled={!picked || !picked.sameProject}
            className={`vn-btn ${picked && picked.sameProject ? "vn-btn-ghost vn-link" : "vn-btn-ghost pointer-events-none opacity-50"}`}
          >
            Compare →
          </Link>
        </div>
      )}
    </div>
  );
}
