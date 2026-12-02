import type { Finding } from "../api";

/** Risk assessment (Phase 10 quality correction): a flat section
 * in the supporting column — no violet card, no giant score, no
 * band badge duplicating the text. The score and band are one
 * line of data ("Risk: 65 (high)"), severity is stated separately
 * and unchanged, and the four factors, contributions and
 * limitations follow as plain text. Displays the backend risk
 * assessment only — the page never recalculates a score. Colour
 * appears only where it means something (the partial-scan
 * warning). On mobile this panel reads right after the title
 * (order 1 in the FindingDetail flex layout). */
export default function RiskAssessmentPanel({ f }: { f: Finding }) {
  const r = f.risk;
  if (!r) {
    return (
      <section className="order-1 lg:order-none border-t border-line pt-6 lg:border-t-0 lg:pt-0" aria-label="Risk assessment">
        <h2 className="vn-section-title !text-lg">Risk assessment</h2>
        <p className="text-ink-muted text-sm mt-3">
          Risk not assessed — this assessment predates the Phase 7 risk engine. Severity above is the
          vulnerability&rsquo;s severity, not a risk score.
        </p>
      </section>
    );
  }
  return (
    <section className="order-1 lg:order-none border-t border-line pt-6 lg:border-t-0 lg:pt-0" aria-label="Risk assessment">
      <h2 className="vn-section-title !text-lg">Risk assessment</h2>
      <p className="text-ink-body text-sm mt-3">
        Risk: <b className="text-ink">{r.score} ({r.band})</b>
      </p>
      <p className="text-ink-muted text-xs mt-1">
        Severity {f.severity} is shown separately and is unchanged by risk.
      </p>

      <dl className="vn-dl mt-4 divide-y divide-line border-y border-line text-sm">
        <div className="py-2.5">
          <dt>Applicability</dt>
          <dd>{r.applicability.status}{r.applicability.explanation ? ` — ${r.applicability.explanation}` : ""}</dd>
        </div>
        <div className="py-2.5">
          <dt>Reachability</dt>
          <dd>{r.reachability.status}{r.reachability.method ? ` (${r.reachability.method})` : ""}{r.reachability.explanation ? ` — ${r.reachability.explanation}` : ""}</dd>
        </div>
        <div className="py-2.5">
          <dt>Confidence</dt>
          <dd>{r.confidence.level}{r.confidence.note ? ` — ${r.confidence.note}` : ""}</dd>
        </div>
        <div className="py-2.5">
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
