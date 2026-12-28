// Website checks describe one HTTP response; they are not repository assessments.
export const websiteSeverities = ["critical", "high", "medium", "low", "info"] as const;
export type WebsiteSeverity = typeof websiteSeverities[number];
export interface WebsiteFinding {
  rule_id: string; title: string; severity: WebsiteSeverity; evidence: string;
  remediation: string; confidence: "observed" | "limited-sample";
}
type CoverageStatus = "observed" | "partial" | "not_checked" | "failed";
export const websiteCheckNames = new Map([
  ["response", "Initial response"], ["transport", "Connection"],
  ["response_headers", "Response headers"], ["page_markup", "Static HTML"],
]);
export interface WebsiteReport {
  target: string; mode: "passive-website"; status: "complete" | "partial" | "failed";
  checked_at: string; http_status: number | null; findings: WebsiteFinding[];
  coverage: { check: string; status: CoverageStatus; detail: string }[];
  limitations: string[];
}
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
function validText(value: unknown): value is string {
  // Match the server's printable Unicode text contract (letters, marks,
  // numbers, punctuation, symbols and ASCII spaces). Count code points,
  // not UTF-16 units; supplementary characters occupy two JS code units.
  return typeof value === "string" && value.length <= 2048 && value.trim() !== "" &&
    [...value].length <= 1024 && !/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]/u.test(value);
}

function validFinding(value: unknown): value is WebsiteFinding {
  return record(value) && typeof value.rule_id === "string" && value.rule_id.length > 0 &&
    value.rule_id.length <= 96 && !/[^A-Za-z0-9_.-]/.test(value.rule_id) &&
    validText(value.title) && validText(value.evidence) && validText(value.remediation) &&
    websiteSeverities.some(severity => severity === value.severity) &&
    (value.confidence === "observed" || value.confidence === "limited-sample");
}

function validTimestamp(value: unknown): value is string {
  // The server emits UTC seconds. A raw diagnostic must not become export metadata.
  if (typeof value !== "string" || value.startsWith("0000-") || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value.replace("Z", ".000Z");
}

function validCoverage(value: unknown): value is WebsiteReport["coverage"] {
  return Array.isArray(value) && value.length === websiteCheckNames.size &&
    value.every(c => record(c) && typeof c.check === "string" && websiteCheckNames.has(c.check) &&
      validText(c.detail) && typeof c.status === "string" &&
      ["observed", "partial", "not_checked", "failed"].includes(c.status)) &&
    new Set(value.map(c => c.check)).size === value.length;
}

function validOutcome(report: WebsiteReport): boolean {
  const response = report.coverage.find(c => c.check === "response");
  if (report.status === "failed") {
    return report.http_status === null && !report.findings.length && response?.status === "failed" &&
      report.coverage.every(c => c.check === "response" || c.status === "not_checked");
  }
  if (report.http_status === null || response?.status !== "observed") return false;
  const hasGap = report.coverage.some(c => c.status !== "observed");
  if (report.status === "partial") return hasGap;
  return !hasGap && report.http_status >= 200 && report.http_status < 300 &&
    ![204, 205, 206].includes(report.http_status);
}

export function parseWebsiteReport(value: unknown): WebsiteReport {
  // Fail closed on unexpected or inconsistent responses, not “zero findings”.
  if (!record(value) || value.mode !== "passive-website" ||
      (value.status !== "complete" && value.status !== "partial" && value.status !== "failed") ||
      typeof value.target !== "string" || !value.target.length || value.target.length > 261 || !validTimestamp(value.checked_at) ||
      (value.http_status !== null && !(typeof value.http_status === "number" &&
        Number.isInteger(value.http_status) && value.http_status >= 200 && value.http_status <= 599)) ||
      !Array.isArray(value.findings) || value.findings.length > 128 ||
      !value.findings.every(validFinding) ||
      new Set(value.findings.map(f => f.rule_id)).size !== value.findings.length ||
      !validCoverage(value.coverage) || !Array.isArray(value.limitations) ||
      !value.limitations.length || value.limitations.length > 16 ||
      !value.limitations.every(validText)) {
    throw new Error("Invalid website audit report");
  }
  // Only the origin belongs in the report; paths may contain private identifiers.
  const target = new URL(value.target);
  if (!["http:", "https:"].includes(target.protocol) || target.origin !== value.target) {
    throw new Error("Invalid audit target in report");
  }
  // Construct a public view at the trust boundary. Never keep/export unknown
  // fields (even nested ones), which might contain request or response data.
  const report = value as unknown as WebsiteReport;
  if (!validOutcome(report)) throw new Error("Inconsistent website audit outcome");
  return {
    mode: report.mode, target: report.target, status: report.status,
    checked_at: report.checked_at, http_status: report.http_status,
    findings: report.findings.map(({ rule_id, title, severity, confidence, evidence, remediation }) =>
      ({ rule_id, title, severity, confidence, evidence, remediation })),
    coverage: report.coverage.map(({ check, status, detail }) => ({ check, status, detail })),
    limitations: [...report.limitations],
  };
}
