import { Link } from "react-router-dom";
import { Finding, remediationStateLabel } from "../api";
import { ConfidenceBadge, SeverityBadge } from "./SeverityBadge";
import { RiskBadge } from "./ScannerBadge";

/** One canonical finding as a flat row (Phase 10 quality
 * correction) — not a boxed card. Severity badge, title,
 * category · asset, risk badge + score (displayed from f.risk
 * only, never recomputed), source scanner/rule, remediation
 * state, confidence, Detail link, and an Evidence toggle for
 * grouped findings that expands to the same contributing-scanner
 * member evidence as before. Rows are separated by hairlines
 * (see .vn-finding-row in index.css). */
export default function FindingRow({ f, expanded, onToggle }: { f: Finding; expanded: boolean; onToggle: () => void }) {
  const members = f.merged_from ?? [];
  const sevBySource = f.severities_by_source ?? {};
  const memberCount = f.member_count ?? (members.length || 1);
  return (
    <article className="vn-finding-row">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <span className="min-w-0 break-words font-semibold text-ink">{f.title}</span>
          </div>
          <p className="mt-1 text-xs text-ink-muted">
            {f.category} · <span className="break-all">{f.asset}</span>
          </p>
          <p className="mt-0.5 text-xs text-ink-muted">
            <span>{memberCount > 1 ? `${memberCount} contributing findings grouped` : "single finding"}</span>
            {(f.assessments_seen ?? 1) > 1 ? <span>{` · seen in ${f.assessments_seen} assessments`}</span> : null}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {f.risk ? (
            <>
              <RiskBadge band={f.risk.band} />
              <span className="font-semibold text-ink-body">{f.risk.score}</span>
            </>
          ) : (
            <span className="text-xs text-ink-muted">no risk data</span>
          )}
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-line pt-3 text-xs text-ink-muted">
        <span>
          {f.source_scanner} · <code className="vn-code">{f.rule_id}</code>
        </span>
        <span>{remediationStateLabel(f.remediation_state)}</span>
        <ConfidenceBadge confidence={f.confidence} />
        <span className="ml-auto flex items-center gap-3">
          {memberCount > 1 && (
            <button type="button" onClick={onToggle} aria-expanded={expanded} className="vn-link">
              {expanded ? "Hide evidence ▲" : "Evidence ▼"}
            </button>
          )}
          <Link to={`/assessments/${f.assessment_id}/findings/${f.id}`} className="vn-link">Detail →</Link>
        </span>
      </div>

      {expanded && (
        <div className="mt-3 border-t border-line pt-3">
          <p className="mb-2 text-xs font-semibold text-ink-body">Contributing-scanner evidence — one entry per scanner finding grouped into this canonical finding</p>
          <ul className="space-y-1 text-sm">
            {members.map((m) => (
              <li key={m.id} className="text-ink-body">
                <code className="vn-code text-xs">{m.id}</code>
                {m.source_scanner ? ` · ${m.source_scanner}` : ""}
                {m.rule_id ? ` / ${m.rule_id}` : ""}
                {m.severity ? <> · severity <b>{m.severity}</b>{sevBySource[m.source_scanner ?? ""] ? ` (canonical view: ${sevBySource[m.source_scanner ?? ""]})` : ""}</> : ""}
                {m.asset ? ` · ${m.asset}` : ""}
                {m.title ? <div className="text-xs text-ink-muted">{m.title}</div> : null}
              </li>
            ))}
          </ul>
          {Object.keys(sevBySource).length > 0 && (
            <p className="mt-2 text-xs text-ink-muted">
              Severity by source: {Object.entries(sevBySource).map(([s, v]) => `${s}: ${v}`).join(" · ")}
              {f.severity_disagreement ? " — sources disagree on severity; the row shows the canonical severity." : ""}
            </p>
          )}
          <p className="mt-2 text-xs text-ink-muted">
            Canonical id: <code className="vn-code">{f.canonical_id ?? f.id}</code>
            {f.sources?.length ? ` · sources: ${f.sources.join(", ")}` : ""}
          </p>
        </div>
      )}
    </article>
  );
}
