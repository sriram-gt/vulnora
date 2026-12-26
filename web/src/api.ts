import { parseWebsiteReport } from "./websiteReport";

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
  /** Append-only remediation-state history (Phase 8 Milestone 4):
   * events {from_state, to_state, at, reason, assessment_id?, note?}
   * from the finding_history projection; [] when never changed. */
  remediation_state_history?: RemediationStateEvent[];
  disposition?: string; projection_stale?: boolean;
  /** Phase 8 Milestone 4 (paged query only): how many stored
   * assessments contain this canonical finding, and how many member
   * findings were merged into it (1 when unmerged). */
  assessments_seen?: number; member_count?: number;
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

/** One append-only remediation-state event (Phase 8 Milestone 4) —
 * mirrors cli/vulnora_cli/history.py _append_remediation_event. */
export interface RemediationStateEvent {
  from_state: string; to_state: string; at: string; reason: string;
  assessment_id?: string | null; note?: string | null;
}

/** Server-side findings query (Phase 8 Milestone 4) — every field
 * maps to a SQL filter/sort in server/db.py query_findings. */
export interface FindingsQuery {
  assessment_id?: string; severity?: string; risk_band?: string;
  scanner?: string; category?: string; applicability?: string;
  reachability?: string; remediation_state?: string; q?: string;
  sort_by?: string; sort_dir?: "asc" | "desc";
  page?: number; page_size?: number;
}
export interface PagedFindings {
  items: Finding[]; total: number; page: number; page_size: number;
  total_pages: number;
  by_severity: Record<string, number>; by_risk_band: Record<string, number>;
}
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
      ? "Reachability: code path present in source; exploitability not proven (no dynamic testing is performed)."
      : "Reachability: unproven — no call-graph or runtime evidence.",
    reachabilityShort: inAppCode ? "Code evidenced" : "Unproven",
  };
}
export interface LifecycleSummary {
  new: number; existing: number; resolved: number; reappeared: number; coverage_gap: number;
}
export interface AssessmentSummary {
  id: string; project_name: string; target: string; created_at: string;
  total: number; by_severity: Record<string, number>; scanner_status: Record<string, string>;
  by_risk_band?: Record<string, number>;
  /** Phase 8 Milestone 6: per-assessment history data from
   * GET /api/assessments — lifecycle counts, incomplete scanners,
   * scan mode, and how many remediation-state changes this
   * assessment's id carries in the projection's event histories. */
  project_id?: string | null;
  lifecycle_summary?: LifecycleSummary;
  incomplete_scanners?: string[];
  scan_mode?: string | null;
  previous_assessment_id?: string | null;
  remediation_changes?: number;
}
/** One scanner's structured result inside an assessment (Phase 2) —
 * mirrors cli/vulnora_cli/scanners.py ScannerResult.to_dict. */
export interface ScannerDetail {
  status: string; detail: string; duration_s: number; report_bytes: number;
  retries: number; findings: number; cached: boolean; cache_status: string;
  cache_key: string; scoped: boolean;
}
/** The detail shape. NOTE — API/detail mismatch (known, frontend
 * works around it; see the total-fallback tests in
 * AssessmentDetail.test.tsx and Overview.test.tsx): the
 * AssessmentSummary type declares a top-level `total`, and
 * GET /api/assessments (list) does send one — but
 * GET /api/assessments/{id} returns the stored assessment JSON
 * verbatim, which carries the total only inside `summary.total`.
 * Pages must therefore read `summary?.total ?? total ??
 * findings.length` and never trust `total` alone on a detail
 * response. The clean fix is backend-side (add top-level `total`
 * to the detail response, or relax the type); until then this
 * fallback is the contract. */
export interface Assessment extends AssessmentSummary {
  discovery: Record<string, unknown>; findings: Finding[];
  scanner_details?: Record<string, ScannerDetail>;
  incomplete_scanners?: string[];
  summary?: { total: number; by_severity: Record<string, number>; by_scanner?: Record<string, number>; by_risk_band?: Record<string, number> };
  project_id?: string; scan_mode?: string; previous_assessment_id?: string | null;
}

/** A scan job (Phase 8 Milestone 3) — mirrors server/scan_jobs.py.
 * Status: queued | running | completed | partial | failed. Stage is a
 * human stage label only (queued / starting / scanning / importing /
 * done / failed); there is no percentage anywhere in this model.
 * Per-scanner status starts "pending" (planned, no result yet) and
 * moves to the real Phase 2 status as the CLI reports it. */
export type ScanJobStatus = "queued" | "running" | "completed" | "partial" | "failed";
export type ScanJobScannerStatus = "pending" | "ok" | "unavailable" | "timeout" | "failed" | "invalid_output" | "not_applicable";
export interface ScanJobScanner {
  name: string; status: ScanJobScannerStatus; detail?: string | null;
  duration_s?: number | null; findings?: number | null;
  cached: boolean; cache_status?: string | null; scoped: boolean;
  retries?: number | null; report_bytes?: number | null;
}
export interface ProjectionSync {
  status: string; mode?: string; error?: string | null; detail?: string | null;
}
export interface ScanJob {
  id: string; status: ScanJobStatus; stage: string;
  project_name: string; path: string;
  assessment_id: string | null;
  summary: { total: number; by_severity: Record<string, number> } | null;
  scanner_status: Record<string, string>;
  partial: boolean; incomplete_scanners: string[];
  scanners: ScanJobScanner[];
  error: string | null;
  created_at: string; started_at: string | null; finished_at: string | null;
  duration_s: number | null; log: string;
  projection_sync: ProjectionSync | null;
}
export interface StartScanResponse { job_id: string; status: string; stage: string; path: string }

/** Assessment comparison (Phase 8 Milestone 7) — mirrors
 * server/db.py compare_assessments. A finding absent from the later
 * scan is "resolved" only under full coverage of its source, else
 * "not_observed" with a reason; risk scores are compared only when
 * both assessments share one risk-model version. */
export interface ComparisonFinding {
  id: string; canonical_id: string; title?: string | null;
  severity?: string | null; category?: string | null;
  source_scanner?: string | null; rule_id?: string | null;
  risk_score?: number | null; risk_band?: string | null;
  risk_model_version?: string | null;
}
export interface ComparisonChange extends ComparisonFinding {
  severity_before?: string | null; severity_after?: string | null;
  risk_before?: { score?: number | null; band?: string | null } | null;
  risk_after?: { score?: number | null; band?: string | null } | null;
  applicability_before?: string | null; applicability_after?: string | null;
  reachability_before?: string | null; reachability_after?: string | null;
}
export interface RemediationChange {
  finding_id: string; title?: string | null;
  from_state: string; to_state: string; at: string;
  reason?: string | null; note?: string | null; assessment_id?: string | null;
}
export interface ComparisonResult {
  baseline: AssessmentSummary; comparison: AssessmentSummary;
  swapped: boolean; same_project: boolean;
  risk_models: { baseline: string[]; comparison: string[] };
  risk_scores_comparable: boolean; risk_model_warning: string | null;
  introduced: ComparisonFinding[];
  resolved: (ComparisonFinding & { resolved_by_history?: boolean })[];
  not_observed: (ComparisonFinding & { reason?: string })[];
  severity_changed: ComparisonChange[];
  risk_changed: ComparisonChange[];
  applicability_changed: ComparisonChange[];
  reachability_changed: ComparisonChange[];
  remediation_changed: RemediationChange[];
  scanner_coverage: {
    baseline: Record<string, string>; comparison: Record<string, string>;
    incomplete_scanners_baseline: string[];
    incomplete_scanners_comparison: string[];
    differences: { scanner: string; baseline: string | null; comparison: string | null }[];
  };
}

/** Every API failure surfaces as an ApiError carrying the HTTP
 * status (0 = the backend was unreachable at all) and the server's
 * own detail string when it sent one. No fetch failure is ever
 * swallowed: callers turn ApiError into an error state in the UI. */
export class ApiError extends Error {
  status: number;
  /** The parsed JSON error body when the server sent one (e.g. the
   * 409 scan_already_running body carries the running job's id). */
  data?: Record<string, unknown>;
  constructor(status: number, message: string, data?: Record<string, unknown>) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}
async function errorMessage(r: Response): Promise<{ message: string; data?: Record<string, unknown> }> {
  try {
    const d = await r.json() as { detail?: string; error?: string } & Record<string, unknown>;
    return { message: d.detail || d.error || `${r.status} ${r.statusText}`, data: d };
  } catch {
    return { message: `${r.status} ${r.statusText}` };
  }
}
async function get<T>(url: string, opts?: { skipSessionNotify?: boolean }): Promise<T> {
  let r: Response;
  try {
    // credentials: "include" sends the HttpOnly session cookie the
    // server set at login (same-origin via the Vite proxy, and the
    // CORS allowlist permits it from the dev origin). The cookie is
    // the session; nothing credential-like is stored in JS.
    r = await fetch(url, { credentials: "include" });
  } catch (e) {
    throw new ApiError(0, `Could not reach the backend (${url}): ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!r.ok) {
    const err = await errorMessage(r);
    const apiErr = new ApiError(r.status, err.message, err.data);
    if (!opts?.skipSessionNotify && isSessionExpiredError(apiErr)) notifySessionExpired();
    throw apiErr;
  }
  return r.json() as Promise<T>;
}
async function postJson<T>(url: string, body: unknown, opts?: { skipSessionNotify?: boolean }): Promise<T> {
  let r: Response;
  try {
    r = await fetch(url, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify(body),
    });
  } catch (e) {
    throw new ApiError(0, `Could not reach the backend (${url}): ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!r.ok) {
    const err = await errorMessage(r);
    const apiErr = new ApiError(r.status, err.message, err.data);
    if (!opts?.skipSessionNotify && isSessionExpiredError(apiErr)) notifySessionExpired();
    throw apiErr;
  }
  return r.json() as Promise<T>;
}

/** Phase 9 §5 — dashboard session auth (see docs/API-AUTHENTICATION.md).
 *
 * The bearer token is exchanged ONCE at login (POST /api/auth/login)
 * for an HttpOnly SameSite=Lax session cookie (12 h) plus a CSRF
 * token. The CSRF token lives ONLY in this module-level variable —
 * in memory, never localStorage (a long-lived secret in
 * localStorage is readable by any script on the origin) — and is
 * sent as X-Vulnora-CSRF on every state-changing request. The
 * session cookie itself is HttpOnly, so JS never sees it.
 *
 * The server has no machine-readable error code in the 401 body
 * (detail is a human string: "session invalid or expired; log in
 * again" / "authentication required"); a 401 whose message matches
 * those strings is a session problem, while a 401 from login itself
 * ("invalid or expired token") is a wrong token. Callers use
 * isSessionExpiredError to tell them apart. When a protected call
 * reports a dead session, every subscriber (the App shell's auth
 * gate) is notified once per call so the login screen re-appears
 * instead of a generic error. */
let csrfToken: string | null = null;
export function getCsrfToken(): string | null {
  return csrfToken;
}
/** Test/maintenance hook: drop the in-memory CSRF token (as a
 * session expiry does). The token is never persisted anywhere. */
export function clearCsrfToken(): void {
  csrfToken = null;
}
function csrfHeader(): Record<string, string> {
  return csrfToken ? { "X-Vulnora-CSRF": csrfToken } : {};
}
export function isSessionExpiredError(e: unknown): boolean {
  return (
    e instanceof ApiError &&
    e.status === 401 &&
    /session invalid or expired|authentication required/i.test(e.message)
  );
}
type AuthEventListener = (event: "session-expired") => void;
const authEventListeners = new Set<AuthEventListener>();
/** Subscribe to session-expiry notifications; returns an unsubscribe. */
export function onAuthEvent(cb: AuthEventListener): () => void {
  authEventListeners.add(cb);
  return () => {
    authEventListeners.delete(cb);
  };
}
function notifySessionExpired(): void {
  csrfToken = null;
  for (const cb of [...authEventListeners]) cb("session-expired");
}

/** Security-configuration status (Phase 9 §10) — mirrors
 * GET /api/security-status in server/app.py. Every field is read
 * from the backend at request time; the dashboard never hardcodes
 * sandbox, integrity, or scan-root state. */
export interface SecurityStatus {
  auth_configured: boolean;
  scan_roots: string[];
  scan_roots_env_set: boolean;
  scan_roots_error: string | null;
  sandbox: {
    available: boolean; bwrap: string | null; seccomp_available: boolean;
    reason: string; detail: string; unsafe_mode: boolean;
    checks: Record<string, boolean>;
  };
  integrity: {
    manifest_present: boolean;
    scanners: Record<string, { status: string | null; version: string | null }>;
  };
  osv: { offline_db_present: boolean; cache_root: string };
  trivy: { db_present: boolean; cache_dir: string };
}
/** Shape-check a security-status payload: stubbed/legacy responses
 * (e.g. a bare list in tests) must degrade to "unavailable", never
 * crash a page that only wanted a status line. */
export function isValidSecurityStatus(v: unknown): v is SecurityStatus {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.auth_configured === "boolean" &&
    Array.isArray(o.scan_roots) &&
    !!o.sandbox && typeof o.sandbox === "object" &&
    typeof (o.sandbox as Record<string, unknown>).available === "boolean" &&
    !!o.integrity && typeof o.integrity === "object" &&
    !!o.osv && typeof o.osv === "object" &&
    typeof (o.osv as Record<string, unknown>).offline_db_present === "boolean" &&
    !!o.trivy && typeof o.trivy === "object" &&
    typeof (o.trivy as Record<string, unknown>).db_present === "boolean"
  );
}
export const api = {
  health: () => get<{ status: string; version: string; mode: string }>("/api/health"),
  /** Public: whether any credential is configured at all. Used only
   * to decide whether a login prompt makes sense; it answers nothing
   * about the token itself. */
  authStatus: () => get<{ auth_configured: boolean }>("/api/auth/status"),
  /** Exchange the once-printed server token for a session. On
   * success the CSRF token is kept in memory (see above) and the
   * session cookie is set by the server. On failure the token is
   * never echoed: the caller shows a generic "not accepted" error. */
  login: async (token: string) => {
    const r = await postJson<{ csrf_token: string; expires_at: string }>(
      "/api/auth/login", { token }, { skipSessionNotify: true });
    csrfToken = r.csrf_token;
    return r;
  },
  /** End the session server-side and drop the in-memory CSRF token.
   * Succeeds (locally) even if the session already expired. */
  logout: async () => {
    try {
      await postJson<{ logged_out: boolean }>(
        "/api/auth/logout", {}, { skipSessionNotify: true });
    } catch {
      // The session may already be dead (expired / revoked): logout
      // is still a local success — the CSRF token is dropped below.
    } finally {
      csrfToken = null;
    }
  },
  /** Live security-configuration status (Phase 9 §10). Protected:
   * a 401 here means the session is dead (see isSessionExpiredError). */
  securityStatus: () => get<SecurityStatus>("/api/security-status"),
  assessments: () => get<AssessmentSummary[]>("/api/assessments"),
  assessment: (id: string) => get<Assessment>(`/api/assessments/${id}`),
  findings: (assessment_id?: string) =>
    get<Finding[]>(`/api/findings${assessment_id ? `?assessment_id=${assessment_id}` : ""}`),
  /** Paged, server-side findings query (Phase 8 Milestone 4). The
   * server returns one row per canonical finding plus totals and
   * facet counts; the browser never filters or sorts the full set. */
  findingsPage: (params: FindingsQuery) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    }
    return get<PagedFindings>(`/api/findings?${qs.toString()}`);
  },
  finding: (aid: string, fid: string) => get<Finding>(`/api/assessments/${aid}/findings/${fid}`),
  updateRemediationState: async (aid: string, fid: string, state: string, note?: string) => {
    const body: { state: string; note?: string } = { state };
    if (note !== undefined && note !== "") body.note = note;
    const r = await fetch(`/api/assessments/${aid}/findings/${fid}/remediation-state`, {
      // Phase 9 §5: session cookie + in-memory CSRF token, as for
      // every state-changing request. A dead session re-shows login.
      method: "PATCH", credentials: "include",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify(body),
    });
    if (!r.ok) {
      let detail: { error?: string; detail?: string; allowed?: string[]; current?: string } | null = null;
      try { detail = await r.json(); } catch { /* non-JSON error body: fall back to status text */ }
      const message = detail?.detail || detail?.error || `${r.status} ${r.statusText}`;
      const apiErr = new RemediationStateError(r.status, message, detail?.allowed, detail?.current);
      if (r.status === 401 && /session invalid or expired|authentication required/i.test(message)) notifySessionExpired();
      throw apiErr;
    }
    return r.json() as Promise<{
      assessment_id: string; finding_id: string; remediation_state: string;
      remediation_state_updated_at: string | null; project_id: string; resolved_from?: string;
    }>;
  },
  scan: async (path: string) => {
    // Phase 8 Milestone 3: POST /api/scans is async now — it returns
    // 202 + a job id, not the assessment. Use startScan + scanJob.
    return postJson<StartScanResponse>("/api/scans", { path });
  },
  auditWebsite: async (url: string, authorized: true) =>
    parseWebsiteReport(await postJson<unknown>("/api/website-audits", { url, authorized })),
  startScan: (path: string) => postJson<StartScanResponse>("/api/scans", { path }),
  scanJob: (id: string) => get<ScanJob>(`/api/scan-jobs/${id}`),
  scanJobs: () => get<ScanJob[]>("/api/scan-jobs"),
  /** Exports (Phase 8 Milestone 6) — plain GET URLs, so the page
   * links to them directly: the HTML export opens in a new tab (it
   * carries the print stylesheet for Print → Save as PDF), the JSON
   * export downloads via the server's Content-Disposition header.
   * Both serve the same stored assessment the dashboard shows. */
  exportHtmlUrl: (id: string) => `/api/assessments/${id}/export/html`,
  exportJsonUrl: (id: string) => `/api/assessments/${id}/export/json`,
  /** Compare two assessments of the same project (Phase 8
   * Milestone 7). The server orders them by created_at; `swapped`
   * in the response says when the request had them reversed. */
  compare: (a: string, b: string) =>
    get<ComparisonResult>(`/api/assessments/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`),
};

