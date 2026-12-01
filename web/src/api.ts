export interface Evidence { file: string; line?: number | null; excerpt: string; scanner_rule_id: string }

/** Structured remediation (Phase 6) — mirrors cli/vulnora_cli/remediation.py Remediation. */
export type RemediationVerification = "verified" | "partially_verified" | "unverified" | "no_known_fix" | "not_applicable";
export interface RemediationProvenance {
  source: string; advisory_id?: string | null; url?: string | null; reference?: string | null;
  verified_at: string; version_info?: string | null;
  registry_checked?: boolean; registry_exists?: boolean | null; registry_checked_at?: string | null;
}
export interface RemediationDetail {
  id: string; type: string; title: string; explanation: string; applicability: string;
  verification: RemediationVerification;
  affected_package?: string | null; affected_file?: string | null; affected_line?: number | null;
  installed_version?: string | null; recommended_fixed_version?: string | null;
  alternative_fixed_versions?: string[]; version_constraints?: string | null; constraint_status?: string | null;
  suggested_patch?: string | null; suggested_patch_note?: string | null;
  provenance?: RemediationProvenance[]; verified_at: string; limitations?: string[]; sources?: string[];
}
export interface MergedFromEntry {
  id: string; rule_id?: string | null; source_scanner?: string | null; asset?: string | null;
  title?: string | null; severity?: string | null;
}
/** Structured risk (Phase 7) — mirrors cli/vulnora_cli/risk.py
 * RiskAssessment. Severity stays a separate field on the finding;
 * risk never replaces it. Absent on pre-Phase-7 assessments. */
export interface RiskApplicability {
  status: "applicable" | "not_applicable_in_config" | "unknown";
  evidence?: string[]; source?: string; explanation?: string; assessed_at?: string;
}
export interface RiskReachability {
  status: "proven" | "unproven" | "unreachable";
  evidence?: string[]; method?: string; source?: string; explanation?: string; assessed_at?: string;
}
export interface RiskConfidence { level: string; evidence?: string[]; note?: string }
export interface RiskExposure { level: "high" | "medium" | "low" | "unknown"; categories?: string[]; evidence?: string[]; explanation?: string }
export interface RiskAssessment {
  model_version: string; score: number; band: string; severity: string;
  applicability: RiskApplicability; reachability: RiskReachability;
  confidence: RiskConfidence; exposure: RiskExposure;
  contributions?: Record<string, number>; evidence_refs?: string[];
  explanation?: string; coverage_limited?: boolean; limitations?: string[];
  computed_at?: string;
}
/** Per-authority CVSS provenance (Phase 7) — mirrors
 * cli/vulnora_cli/risk.py cvss_detail_entry. */
export interface CvssAuthorityEntry {
  score?: number | null; version?: string | null; vector?: string | null;
  authority?: string; cvss_type?: string | null;
}
export interface Finding {
  id: string; title: string; description: string; category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: string; cwe?: string | null; cve?: string | null; owasp?: string | null;
  package?: string | null; installed_version?: string | null; fixed_version?: string | null;
  asset: string; source_scanner: string; rule_id: string; evidence: Evidence[];
  impact: string; remediation: string; status: string; provenance: string;
  first_seen: string; last_seen: string; assessment_id?: string;
  // Phase 5 canonical identity (present on canonical findings).
  canonical_id?: string | null; merged_from?: MergedFromEntry[]; resolved_from?: string | null;
  // Phase 6 structured remediation (absent on pre-Phase-6 assessments)
  // and the live remediation lifecycle overlay (Phase 6 Stage 7).
  remediation_detail?: RemediationDetail | null;
  remediation_state?: string; remediation_state_updated_at?: string | null;
  disposition?: string; projection_stale?: boolean;
  // Phase 7 CVSS provenance + structured risk (absent on pre-Phase-7
  // assessments). cvss_score/cvss_source/nvd_score arrive in JSON for
  // older assessments too, but were untyped before Phase 7.
  cvss_score?: number | null; cvss_source?: string | null; nvd_score?: number | null;
  cvss_vector?: string | null; cvss_version?: string | null;
  cvss_by_source?: Record<string, number>; cvss_by_authority?: Record<string, CvssAuthorityEntry>;
  cvss_disagreement?: boolean; cvss_disagreement_amount?: number | null;
  severities_by_source?: Record<string, string>; severity_disagreement?: boolean;
  lifecycle?: string; sources?: string[]; cve_aliases?: string[];
  risk?: RiskAssessment | null;
}

/** Human remediation lifecycle states (Phase 6 Stage 7). Must match
 * cli/vulnora_cli/history.py REMEDIATION_TRANSITIONS exactly — the UI
 * only ever offers a transition the server accepts, and still handles
 * a 409 honestly if the server disagrees. */
export const REMEDIATION_STATES = ["not_started", "in_progress", "completed", "dismissed", "reopened"] as const;
export type RemediationState = (typeof REMEDIATION_STATES)[number];
export const REMEDIATION_TRANSITIONS: Record<RemediationState, RemediationState[]> = {
  not_started: ["in_progress", "completed", "dismissed"],
  in_progress: ["not_started", "completed", "dismissed"],
  completed: ["reopened", "dismissed"],
  dismissed: ["not_started", "in_progress", "completed"],
  reopened: ["not_started", "in_progress", "completed", "dismissed"],
};
export const REMEDIATION_STATE_LABELS: Record<RemediationState, string> = {
  not_started: "Not started", in_progress: "In progress", completed: "Completed",
  dismissed: "Dismissed", reopened: "Reopened",
};
export function remediationStateLabel(state: string | null | undefined): string {
  if (state && (REMEDIATION_STATES as readonly string[]).includes(state)) {
    return REMEDIATION_STATE_LABELS[state as RemediationState];
  }
  return state ?? "Not started";
}
export function allowedRemediationTransitions(state: string | null | undefined): RemediationState[] {
  if (state && (REMEDIATION_STATES as readonly string[]).includes(state)) {
    return REMEDIATION_TRANSITIONS[state as RemediationState];
  }
  return REMEDIATION_TRANSITIONS.not_started;
}
export const REMEDIATION_VERIFICATION_LABELS: Record<RemediationVerification, string> = {
  verified: "Verified", partially_verified: "Partially verified", unverified: "Unverified",
  no_known_fix: "No known fix", not_applicable: "Not applicable",
};
export function remediationVerificationLabel(v: string | null | undefined): string {
  return (v && REMEDIATION_VERIFICATION_LABELS[v as RemediationVerification]) || v || "Unknown";
}

/** Only OSV advisory URLs are rendered as links. Any other URL from
 * API data is shown as plain text — a stored URL is untrusted data
 * and must never become a clickable link to an arbitrary host. */
const OSV_URL_RE = /^https:\/\/osv\.dev\/vulnerability\/(?:CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/;
export function isSafeOsvUrl(url: string | null | undefined): boolean {
  return typeof url === "string" && OSV_URL_RE.test(url);
}

/** Error from PATCH .../remediation-state. Carries the server's own
 * message plus the 409's allowed/current fields so the UI can show
 * exactly what the server said — never a faked success. */
export class RemediationStateError extends Error {
  status: number; allowed?: string[]; current?: string;
  constructor(status: number, message: string, allowed?: string[], current?: string) {
    super(message);
    this.name = "RemediationStateError";
    this.status = status;
    this.allowed = allowed;
    this.current = current;
  }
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
  // Phase 7: prefer the structured risk assessment from the backend
  // when one exists — it is real backend data, computed post-merge by
  // the deterministic risk engine. The derivation below is only the
  // fallback for pre-Phase-7 assessments that carry no risk field.
  if (f.risk) {
    const app = f.risk.applicability;
    const reach = f.risk.reachability;
    return {
      applicability: `Applicability: ${app.status}` + (app.explanation ? ` — ${app.explanation}` : ""),
      reachability: `Reachability: ${reach.status}` + (reach.explanation ? ` — ${reach.explanation}` : ""),
      reachabilityShort: reach.status === "proven" ? "Proven" : reach.status === "unreachable" ? "Unreachable" : "Unproven",
    };
  }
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
  by_risk_band?: Record<string, number>;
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
  updateRemediationState: async (aid: string, fid: string, state: string, note?: string) => {
    const body: { state: string; note?: string } = { state };
    if (note !== undefined && note !== "") body.note = note;
    const r = await fetch(`/api/assessments/${aid}/findings/${fid}/remediation-state`, {
      method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    if (!r.ok) {
      let detail: { error?: string; detail?: string; allowed?: string[]; current?: string } | null = null;
      try { detail = await r.json(); } catch { /* non-JSON error body: fall back to status text */ }
      const message = detail?.detail || detail?.error || `${r.status} ${r.statusText}`;
      throw new RemediationStateError(r.status, message, detail?.allowed, detail?.current);
    }
    return r.json() as Promise<{
      assessment_id: string; finding_id: string; remediation_state: string;
      remediation_state_updated_at: string | null; project_id: string; resolved_from?: string;
    }>;
  },
  scan: async (path: string) => {
    const r = await fetch("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path }) });
    if (!r.ok) { const t = await r.text(); throw new Error(t || `Scan failed (${r.status})`); }
    return r.json() as Promise<{ id: string; summary: { total: number } }>;
  },
};

