import type { ReactNode } from "react";
import { SeverityBadge } from "./SeverityBadge";

/** Distribution displays (redesign §4–§5): elegant horizontal
 * bar rows driven entirely by backend facet counts. Severity and
 * risk use DIFFERENT palettes — severity is warm (red/orange/
 * amber/blue/grey), risk is the violet/blue scale — so the two
 * can never be confused at a glance. Bar width animates when
 * the data changes (400ms, disabled under reduced motion). */

const SEV_COLORS: Record<string, string> = {
  critical: "var(--color-sev-critical)",
  high: "var(--color-sev-high)",
  medium: "var(--color-sev-medium)",
  low: "var(--color-sev-low)",
  info: "var(--color-sev-info)",
};
const RISK_COLORS: Record<string, string> = {
  critical: "var(--color-risk-critical)",
  high: "var(--color-risk-high)",
  medium: "var(--color-risk-medium)",
  low: "var(--color-risk-low)",
  minimal: "var(--color-risk-minimal)",
  unassessed: "var(--color-risk-unassessed)",
};

function BarRow({
  label,
  count,
  max,
  color,
  badge,
}: {
  label: string;
  count: number;
  max: number;
  color: string;
  badge?: ReactNode;
}) {
  return (
    <div className="flex items-center gap-3 py-1.5">
      <span className="w-24 shrink-0">
        {badge ?? <span className="text-sm text-ink-body">{label}</span>}
      </span>
      <div className="vn-bar-track">
        <div
          className="vn-bar-fill"
          style={{ width: max > 0 ? `${(count / max) * 100}%` : "0%", background: color }}
        />
      </div>
      <span className="w-10 shrink-0 text-right text-sm font-semibold text-ink tabular-nums">{count}</span>
    </div>
  );
}

export function SeverityDistribution({
  title,
  counts,
  note,
}: {
  title: string;
  counts: Record<string, number>;
  note?: ReactNode;
}) {
  const keys = ["critical", "high", "medium", "low", "info"];
  const max = Math.max(0, ...keys.map((k) => counts[k] ?? 0));
  return (
    <div>
      <h3 className="vn-card-title mb-3">{title}</h3>
      {keys.map((k) => (
        <BarRow key={k} label={k} count={counts[k] ?? 0} max={max} color={SEV_COLORS[k]} badge={<SeverityBadge severity={k} />} />
      ))}
      {note}
    </div>
  );
}

export function RiskDistribution({
  title,
  counts,
  unassessed,
  note,
}: {
  title: string;
  counts: Record<string, number>;
  unassessed?: number;
  note?: ReactNode;
}) {
  const keys = ["critical", "high", "medium", "low", "minimal"];
  const max = Math.max(0, ...keys.map((k) => counts[k] ?? 0), unassessed ?? 0);
  return (
    <div>
      <h3 className="vn-card-title mb-3">{title}</h3>
      {keys.map((k) => (
        <BarRow key={k} label={k} count={counts[k] ?? 0} max={max} color={RISK_COLORS[k]} />
      ))}
      {unassessed !== undefined && unassessed > 0 && (
        <BarRow label="unassessed" count={unassessed} max={max} color={RISK_COLORS.unassessed} />
      )}
      {note}
    </div>
  );
}
