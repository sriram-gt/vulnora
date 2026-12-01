import type { Finding } from "../api";
import { RiskBadge } from "./ScannerBadge";

/** Risk assessment panel (redesign §6): the sticky secondary-column
 * card on the finding detail page. Displays the backend risk
 * assessment only — the page never recalculates a score. The risk
 * band uses the violet/blue risk scale (RiskBadge), visually
 * distinct from the severity badge, and severity is shown
 * separately and unchanged. */
export default function RiskAssessmentPanel({ f }: { f: Finding }) {
  const r = f.risk;
  if (!r) {
    return (
      <section className="vn-panel-risk" aria-label="Risk assessment">
        <h2 className="vn-card-title">Risk assessment</h2>
        <p className="text-ink-muted text-sm mt-2">
          Risk not assessed — this assessment predates the Phase 7 risk engine. Severity above is the
          vulnerability&rsquo;s severity, not a risk score.
        </p>
      </section>
    );
  }
  return (
    <section className="vn-panel-risk" aria-label="Risk assessment">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="vn-eyebrow">Risk assessment</p>
          <p className="mt-2 text-ink">
            <span className="vn-stat-value text-risk-high">{r.score}</span>{" "}
            <RiskBadge band={r.band} />
          </p>
          <p className="text-ink-body text-sm mt-1">
            Risk: <b>{r.score} ({r.band})</b>
          </p>
        </div>
      </div>
      <p className="text-ink-muted text-xs mt-2">
        Severity {f.severity} is shown separately and is unchanged by risk.
      </p>

      <dl className="vn-dl mt-4 space-y-3 text-sm">
        <div>
          <dt>Applicability</dt>
          <dd>{r.applicability.status}{r.applicability.explanation ? ` — ${r.applicability.explanation}` : ""}</dd>
        </div>
        <div>
          <dt>Reachability</dt>
          <dd>{r.reachability.status}{r.reachability.method ? ` (${r.reachability.method})` : ""}{r.reachability.explanation ? ` — ${r.reachability.explanation}` : ""}</dd>
        </div>
        <div>
          <dt>Confidence</dt>
          <dd>{r.confidence.level}{r.confidence.note ? ` — ${r.confidence.note}` : ""}</dd>
        </div>
        <div>
          <dt>Exposure</dt>
          <dd>{r.exposure.level}{r.exposure.explanation ? ` — ${r.exposure.explanation}` : ""}</dd>
        </div>
      </dl>

      {r.explanation && <p className="text-ink-body text-sm mt-4">{r.explanation}</p>}

      {(r.contributions && Object.keys(r.contributions).length > 0) && (
        <div className="mt-4">
          <p className="text-ink-muted text-xs">Score contributions (points, from the backend engine — never recalculated here)</p>
          <ul className="mt-1 space-y-0.5 text-xs text-ink-body">
            {Object.entries(r.contributions).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => (
              <li key={k}>{k}: {v > 0 ? `+${v}` : v}</li>
            ))}
          </ul>
        </div>
      )}

      {(r.limitations?.length ?? 0) > 0 && (
        <ul className="list-disc list-inside text-ink-muted text-xs space-y-1 mt-4">
          {r.limitations!.map((l, i) => <li key={i}>Limitation: {l}</li>)}
        </ul>
      )}
      {r.coverage_limited && (
        <p className="text-warn text-xs mt-3">
          Partial scan — coverage was limited; corroboration from the failed scanners is unavailable, so risk may be
          up to 5 points lower than on a full-coverage scan. Severity, applicability, reachability and exposure are
          unaffected.
        </p>
      )}
      <p className="text-ink-muted text-xs mt-4">
        Risk model: {r.model_version}{r.computed_at ? ` · assessed ${r.computed_at}` : ""}. A low or unknown risk is
        never a claim that this finding is safe or not exploitable.
      </p>
    </section>
  );
}
