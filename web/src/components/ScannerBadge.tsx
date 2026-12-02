import type { ScanJobScannerStatus } from "../api";

/** Per-scanner status badge (Phase 2 model, surfaced in Phase 8).
 * "pending" means planned, no result reported yet — it is not a
 * claim the scanner is running. A failed / unavailable / timed-out
 * scanner is labelled as such, never as successful. Colours are
 * the design tokens from index.css (all AA on dark surfaces). */
const SCANNER_COLORS: Record<ScanJobScannerStatus, string> = {
  ok: "bg-ok/15 text-ok border-ok/40",
  pending: "bg-sev-info/15 text-sev-info border-sev-info/40",
  unavailable: "bg-warn/15 text-warn border-warn/40",
  timeout: "bg-warn/15 text-warn border-warn/40",
  failed: "bg-danger/15 text-danger border-danger/40",
  invalid_output: "bg-danger/15 text-danger border-danger/40",
  not_applicable: "bg-sev-info/15 text-sev-info border-sev-info/40",
};
const SCANNER_LABELS: Record<ScanJobScannerStatus, string> = {
  ok: "ok",
  pending: "pending",
  unavailable: "unavailable",
  timeout: "timed out",
  failed: "failed",
  invalid_output: "invalid output",
  not_applicable: "not applicable",
};
export function ScannerStatusBadge({ status }: { status: string }) {
  const s = (SCANNER_COLORS[status as ScanJobScannerStatus] ? status : "failed") as ScanJobScannerStatus;
  return (
    <span className={`vn-badge ${SCANNER_COLORS[s]}`}>
      {SCANNER_LABELS[s]}
    </span>
  );
}

/** Risk-band badge (Phase 7 risk-model-v1, restyled in the redesign).
 * The band is a risk ranking, not a severity: it uses the SEPARATE
 * violet/blue risk scale, so a risk band can never be mistaken for
 * a severity badge at a glance. */
const RISK_COLORS: Record<string, string> = {
  critical: "bg-risk-critical/15 text-risk-critical border-risk-critical/40",
  high: "bg-risk-high/15 text-risk-high border-risk-high/40",
  medium: "bg-risk-medium/15 text-risk-medium border-risk-medium/40",
  low: "bg-risk-low/15 text-risk-low border-risk-low/40",
  minimal: "bg-risk-minimal/15 text-risk-minimal border-risk-minimal/40",
};
export function RiskBadge({ band }: { band: string }) {
  return (
    <span className={`vn-badge ${RISK_COLORS[band] ?? RISK_COLORS.minimal}`}>
      {band}
    </span>
  );
}

/** PARTIAL banner: shown whenever a scan or assessment has incomplete
 * coverage, naming the scanners that did not complete. Wording is
 * unchanged (Milestone 8 is visual only); the surface is the
 * shared warning-banner token class. When `osvUnavailable` is set,
 * the banner says plainly WHY OSV is missing (no offline DBs cached
 * on this host) instead of letting the scan look like full coverage
 * with zero OSV findings. */
export function PartialBanner({ incompleteScanners, context, osvUnavailable }: { incompleteScanners: string[]; context: string; osvUnavailable?: boolean }) {
  if (incompleteScanners.length === 0) return null;
  return (
    <div className="vn-banner-warn text-sm" role="alert">
      <p className="font-semibold text-warn">PARTIAL — incomplete coverage ({context})</p>
      <p className="mt-1 text-ink-body">
        The following scanner{incompleteScanners.length === 1 ? "" : "s"} did not complete:{" "}
        <strong>{incompleteScanners.join(", ")}</strong>. Findings from {incompleteScanners.length === 1 ? "it is" : "them are"} missing —
        this is not a clean result. Re-run the scan to restore full coverage.
      </p>
      {osvUnavailable && (
        <p className="mt-1 text-ink-body">
          OSV-Scanner specifically did not run because no offline vulnerability DBs are cached on this host
          (sandboxed OSV runs offline only). Its findings are missing from this scan — not zero.
        </p>
      )}
    </div>
  );
}
