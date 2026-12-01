/* Severity / confidence badges (Phase 8 Milestones 8–9).
 * Colours come from the design tokens in index.css; every text
 * colour passes WCAG AA (≥ 4.5:1) on the dark surfaces — verified
 * in web/src/test/Accessibility.test.tsx. The pill keeps its
 * 15%-opacity tinted fill and 40%-opacity tinted border. */
const COLORS: Record<string, string> = {
  critical: "bg-sev-critical/15 text-sev-critical border-sev-critical/40",
  high: "bg-sev-high/15 text-sev-high border-sev-high/40",
  medium: "bg-sev-medium/15 text-sev-medium border-sev-medium/40",
  low: "bg-sev-low/15 text-sev-low border-sev-low/40",
  info: "bg-sev-info/15 text-sev-info border-sev-info/40",
};
export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`vn-badge ${COLORS[severity] ?? COLORS.info}`}>{severity}</span>;
}
export function ConfidenceBadge({ confidence }: { confidence: string }) {
  return <span className="vn-badge border-line-strong text-ink-muted">{confidence}</span>;
}
