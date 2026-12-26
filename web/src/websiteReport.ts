// Website checks describe one HTTP response; they are not repository assessments.
export interface WebsiteFinding {
  rule_id: string; title: string; severity: string; evidence: string;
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
      !["complete", "partial", "failed"].includes(String(value.status)) ||
      typeof value.target !== "string" || typeof value.checked_at !== "string" ||
      (value.http_status !== null && !(typeof value.http_status === "number" &&
        Number.isInteger(value.http_status) && value.http_status >= 100 && value.http_status <= 599)) ||
      !Array.isArray(value.findings) ||
      !value.findings.every(f => record(f) && strings(f, ["rule_id", "title", "severity", "evidence", "remediation", "confidence"])) ||
      !Array.isArray(coverage) || !coverage.length ||
      !coverage.every(c => record(c) && strings(c, ["check", "status", "detail"]) &&
        ["observed", "partial", "not_checked", "failed"].includes(String(c.status))) ||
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
  return value as unknown as WebsiteReport;
}
