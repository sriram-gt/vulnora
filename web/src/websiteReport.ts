// Website checks describe one HTTP response; they are not repository assessments.
export const websiteSeverities = ["critical", "high", "medium", "low", "info"] as const;
export type WebsiteSeverity = typeof websiteSeverities[number];
export interface WebsiteFinding {
  rule_id: string; title: string; severity: WebsiteSeverity; evidence: string;
  remediation: string; confidence: string;
}
type CoverageStatus = "observed" | "partial" | "not_checked" | "failed";
export interface WebsiteReport {
  target: string; mode: "passive-website"; status: "complete" | "partial" | "failed";
  checked_at: string; http_status: number | null; findings: WebsiteFinding[];
  coverage: { check: string; status: CoverageStatus; detail: string }[];
  limitations: string[];
}
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const strings = (o: Record<string, unknown>, fields: string[]) =>
  fields.every((k) => typeof o[k] === "string");

export function parseWebsiteReport(value: unknown): WebsiteReport {
  // Fail closed on unexpected or inconsistent responses, not “zero findings”.
  if (!record(value)) throw new Error("Invalid website audit report");
  const coverage = value.coverage;
  if (value.mode !== "passive-website" ||
      (value.status !== "complete" && value.status !== "partial" && value.status !== "failed") ||
      typeof value.target !== "string" || typeof value.checked_at !== "string" ||
      (value.http_status !== null && !(typeof value.http_status === "number" &&
        Number.isInteger(value.http_status) && value.http_status >= 100 && value.http_status <= 599)) ||
      !Array.isArray(value.findings) ||
      !value.findings.every(f => record(f) && strings(f, ["rule_id", "title", "severity", "evidence", "remediation", "confidence"])) ||
      !Array.isArray(coverage) || !coverage.length ||
      !coverage.every(c => record(c) && strings(c, ["check", "status", "detail"]) &&
        ["observed", "partial", "not_checked", "failed"].includes(String(c.status))) ||
      (value.status === "failed" && (value.findings.length !== 0 || value.http_status !== null ||
        coverage.some(c => c.status === "observed"))) ||
      (value.status === "partial" && value.http_status === null) ||
      !Array.isArray(value.limitations) || !value.limitations.every(s => typeof s === "string") ||
      (value.status === "complete" && (value.http_status === null || value.http_status < 200 || value.http_status >= 300 ||
        coverage.some(c => c.status !== "observed") ||
        !["response", "transport", "response_headers", "page_markup"].every(k => coverage.some(c => c.check === k))))) {
    throw new Error("Invalid website audit report");
  }
  // Only the origin belongs in the report; paths may contain private identifiers.
  const target = new URL(value.target);
  if (!["http:", "https:"].includes(target.protocol) || target.origin !== value.target) {
    throw new Error("Invalid audit target in report");
  }
  if (!value.findings.every(f => websiteSeverities.some(severity => severity === f.severity)) ||
      new Set(coverage.map(c => c.check)).size !== coverage.length) {
    throw new Error("Invalid website audit report");
  }
  // Construct a public view at the trust boundary. Never keep/export unknown
  // fields (even nested ones), which might contain request or response data.
  const report = value as unknown as WebsiteReport;
  return {
    mode: report.mode, target: report.target, status: report.status,
    checked_at: report.checked_at, http_status: report.http_status,
    findings: report.findings.map(({ rule_id, title, severity, confidence, evidence, remediation }) =>
      ({ rule_id, title, severity, confidence, evidence, remediation })),
    coverage: report.coverage.map(({ check, status, detail }) => ({ check, status, detail })),
    limitations: [...report.limitations],
  };
}
