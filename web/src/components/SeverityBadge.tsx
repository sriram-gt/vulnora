const COLORS: Record<string, string> = {
  critical: "bg-red-500/15 text-red-400 border-red-500/40",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/40",
  medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
  low: "bg-blue-500/15 text-blue-400 border-blue-500/40",
  info: "bg-slate-500/15 text-slate-400 border-slate-500/40",
};
export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`inline-block rounded-full border px-2 py-0.5 text-xs font-semibold ${COLORS[severity] ?? COLORS.info}`}>{severity}</span>;
}
export function ConfidenceBadge({ confidence }: { confidence: string }) {
  return <span className="inline-block rounded-full border border-slate-600 px-2 py-0.5 text-xs text-slate-300">{confidence}</span>;
}

