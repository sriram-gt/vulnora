export interface Evidence { file: string; line?: number | null; excerpt: string; scanner_rule_id: string }
export interface Finding {
  id: string; title: string; description: string; category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: string; cwe?: string | null; cve?: string | null; owasp?: string | null;
  package?: string | null; installed_version?: string | null; fixed_version?: string | null;
  asset: string; source_scanner: string; rule_id: string; evidence: Evidence[];
  impact: string; remediation: string; status: string; provenance: string;
  first_seen: string; last_seen: string; assessment_id?: string;
}

/**
 * How to read a finding — derived only from fields already on the finding.
 * No new scanner data is invented here.
 * - Dependency vulnerability: the installed package version is in the affected
 *   range (confirmed by the scanner). That alone does not prove the vulnerable
 *   code is called by this application.
 * - Reachability: this prototype has no call-graph or runtime evidence, so for
 *   dependency findings it is always "unproven". For findings evidenced in
 *   app code, the code path is present in source — exploitability is still
 *   not proven, because there is no dynamic test in this prototype.
 * - Severity is the vulnerability's severity (GHSA/CVSS where available),
 *   not proof it is exploitable in this application.
 */
export function reachabilityFor(f: Finding): { applicability: string; reachability: string; reachabilityShort: string } {
  if (f.category === "dependency") {
    const pkg = f.package && f.installed_version ? `${f.package} ${f.installed_version}` : "the installed package";
    return {
      applicability: `Dependency vulnerability confirmed — ${pkg} is in the affected range.`,
      reachability: "Reachability: unproven — no evidence this application calls the vulnerable code.",
      reachabilityShort: "Unproven",
    };
  }
  const inAppCode = f.evidence.some((e) => e.file && e.file !== "package-lock.json");
  return {
    applicability: inAppCode ? "Application applicability: evidenced in scanned code." : "Application applicability: evidenced by scanner output.",
    reachability: inAppCode
      ? "Reachability: code path present in source; exploitability not proven (no dynamic test in this prototype)."
      : "Reachability: unproven — no call-graph or runtime evidence.",
    reachabilityShort: inAppCode ? "Code evidenced" : "Unproven",
  };
}
export interface AssessmentSummary {
  id: string; project_name: string; target: string; created_at: string;
  total: number; by_severity: Record<string, number>; scanner_status: Record<string, string>;
}
export interface Assessment extends AssessmentSummary {
  discovery: Record<string, unknown>; findings: Finding[];
}
async function get<T>(url: string): Promise<T> {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${r.status} ${r.statusText} — ${url}`);
  return r.json() as Promise<T>;
}
export const api = {
  health: () => get<{ status: string }>("/api/health"),
  assessments: () => get<AssessmentSummary[]>("/api/assessments"),
  assessment: (id: string) => get<Assessment>(`/api/assessments/${id}`),
  findings: (assessment_id?: string) =>
    get<Finding[]>(`/api/findings${assessment_id ? `?assessment_id=${assessment_id}` : ""}`),
  finding: (aid: string, fid: string) => get<Finding>(`/api/assessments/${aid}/findings/${fid}`),
  scan: async (path: string) => {
    const r = await fetch("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path }) });
    if (!r.ok) { const t = await r.text(); throw new Error(t || `Scan failed (${r.status})`); }
    return r.json() as Promise<{ id: string; summary: { total: number } }>;
  },
};

