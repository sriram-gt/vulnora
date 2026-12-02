import { useMemo } from "react";
import type { ScannerDetail } from "../api";
import { ScannerStatusBadge } from "./ScannerBadge";
import { isIntegrityFailure } from "./SecurityStatus";

/** Scanner coverage (redesign §4/§8): a composed health list,
 * not a default table. Each scanner gets a row with its name,
 * status badge, finding count and duration, plus a detail line.
 * Failed, unavailable and partial statuses are visually obvious
 * through the badge and the warn/danger text. Accepts either the
 * structured scanner_details (preferred) or the legacy
 * scanner_status strings. */
export function ScannerCoverage({
  details,
  status,
}: {
  details?: Record<string, ScannerDetail>;
  status?: Record<string, string>;
}) {
  const rows = useMemo(() => {
    if (details) {
      return Object.entries(details).map(([name, d]) => ({
        name, status: d.status, detail: d.detail, findings: d.findings,
        duration_s: d.duration_s, cached: d.cached, scoped: d.scoped,
      }));
    }
    if (status) {
      return Object.entries(status).map(([name, s]) => {
        const [st, ...rest] = s.split(": ");
        return { name, status: st, detail: rest.join(": ") || null, findings: null, duration_s: null, cached: false, scoped: false };
      });
    }
    return [];
  }, [details, status]);

  if (rows.length === 0) {
    return <p className="text-sm text-ink-muted">No scanner information recorded for this assessment.</p>;
  }
  return (
    <ul className="divide-y divide-line">
      {rows.map((r) => (
        <li key={r.name} className="py-3 first:pt-0 last:pb-0">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="font-mono text-sm font-medium text-ink">{r.name}</span>
            {r.cached && <span className="vn-meta">cached</span>}
            {r.scoped && <span className="vn-meta">scoped</span>}
            <span className="ml-auto flex items-center gap-4">
              <ScannerStatusBadge status={r.status} />
              <span className="text-sm text-ink-body tabular-nums">
                {r.findings ?? "—"} finding{r.findings === 1 ? "" : "s"}
              </span>
              <span className="w-14 text-right text-sm text-ink-muted tabular-nums">
                {r.duration_s != null ? `${r.duration_s.toFixed(1)}s` : "—"}
              </span>
            </span>
          </div>
          {/* An integrity-gate refusal is called out as such: the
           * binary was NOT executed (its checksum/version did not
           * verify), so its findings are absent — never a silent gap. */}
          {r.detail && (
            <p className={`mt-1 text-xs break-words ${isIntegrityFailure(r.detail) ? "font-semibold text-warn" : "text-ink-muted"}`}>
              {isIntegrityFailure(r.detail) ? "Integrity failure — scanner was not executed: " : ""}
              {r.detail}
            </p>
          )}
        </li>
      ))}
    </ul>
  );
}
