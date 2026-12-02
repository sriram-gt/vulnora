import { useEffect, useState } from "react";
import { ApiError, api, isValidSecurityStatus } from "../api";
import type { ScannerDetail, SecurityStatus } from "../api";

/** Live security status (Phase 9 §10) — read from
 * GET /api/security-status, never hardcoded.
 *
 * `useSecurityStatus` fetches once per mount; every consumer shows
 * the same backend truth. A failed fetch degrades to a muted
 * "unavailable" line — a status endpoint that is down must never
 * mask the page's own data or error state. A 401 returns null
 * silently: the App shell's auth gate owns session expiry. */

export function useSecurityStatus() {
  const [status, setStatus] = useState<SecurityStatus | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let cancelled = false;
    api
      .securityStatus()
      .then((v) => {
        if (cancelled) return;
        if (!isValidSecurityStatus(v)) {
          setError("unexpected response from the server");
        } else {
          setStatus(v);
        }
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);
  return { status, error, loading };
}

/** True when a scanner detail/status says OSV did not run because
 * its offline DBs are not cached — the scan is partial for a
 * specific, named reason, not "full coverage with zero OSV findings". */
export function osvUnavailable(
  details?: Record<string, ScannerDetail> | null,
  status?: Record<string, string> | null,
): boolean {
  const d = details?.["osv-scanner"]?.detail ?? "";
  if (/OSV offline|offline vulnerability DBs/i.test(d)) return true;
  const s = status?.["osv-scanner"] ?? "";
  return /unavailable/i.test(s) && /OSV offline|offline vulnerability DBs/i.test(s);
}

/** True when a scanner detail is an integrity-gate refusal: the
 * binary was NOT executed because its checksum/version did not
 * verify (see docs/DEPENDENCY-INTEGRITY.md). */
export function isIntegrityFailure(detail?: string | null): boolean {
  return !!detail && detail.includes("integrity check failed");
}

/** One-line sandbox summary, in the server's own words. */
export function sandboxSummaryLine(s: SecurityStatus["sandbox"]): string {
  if (s.unsafe_mode) {
    return "Unsafe mode: scanners run WITHOUT sandbox isolation (VULNORA_UNSAFE_NO_SANDBOX=1).";
  }
  if (!s.available) {
    return `Scanner isolation unavailable: ${s.reason || "sandbox probe failed"}.`;
  }
  return `Scanner isolation: bubblewrap sandbox active (scanners run as nobody, uid 65534, no network, read-only project, seccomp ${s.seccomp_available ? "on" : "unavailable — namespaces and mounts still enforced"}).`;
}

/** Compact status banner for Overview and Scans — replaces the
 * stale "Scanner isolation is NOT implemented" warning. The text
 * now reflects the live probe: active, degraded, unavailable, or
 * unsafe mode, plus the OSV-partial state when the offline DBs are
 * absent (every scan on this host is partial for that reason). */
export function SecurityStatusBanner() {
  const { status, error, loading } = useSecurityStatus();
  if (loading) {
    return <p className="text-sm text-ink-muted">Checking security status…</p>;
  }
  if (!status) {
    // 401 is the auth gate's job; anything else is reported
    // honestly without hiding the page behind it. The raw error is
    // deliberately not repeated here: the page's own error state
    // already carries the backend's message, and duplicating it
    // would make the two indistinguishable.
    if (error.includes("401") || error.includes("session invalid")) return null;
    return (
      <p className="text-sm text-ink-muted">
        Security status unavailable — scanner results below are still the scanners&rsquo; own reports.
      </p>
    );
  }
  const { sandbox, osv, integrity } = status;
  const failedIntegrity = Object.entries(integrity.scanners)
    .filter(([, v]) => v.status !== "verified")
    .map(([name, v]) => `${name} (${v.status ?? "unknown"})`);
  if (sandbox.unsafe_mode) {
    return (
      <div className="vn-banner-danger text-sm" role="alert">
        <p className="font-semibold text-danger">Unsafe mode — scanners are NOT isolated</p>
        <p className="text-ink-body mt-1">
          VULNORA_UNSAFE_NO_SANDBOX=1 is set: scanners run as this user, with full filesystem access
          and network access. Do not scan arbitrary untrusted repositories.
        </p>
      </div>
    );
  }
  if (!sandbox.available) {
    return (
      <div className="vn-banner-warn text-sm" role="alert">
        <p className="font-semibold text-warn">Scanner isolation unavailable</p>
        <p className="text-ink-body mt-1">
          {sandbox.reason || "The sandbox probe failed."} Scanners are marked unavailable and scans are
          partial — never silently unsandboxed. Do not scan arbitrary untrusted repositories.
        </p>
      </div>
    );
  }
  return (
    <div className="vn-card-inset text-sm">
      <p className="font-semibold text-ok">Scanner isolation active</p>
      <p className="text-ink-body mt-1">
        Bubblewrap sandbox: scanners run as nobody (uid 65534), no network, read-only project
        {sandbox.seccomp_available ? ", seccomp on" : ", seccomp unavailable (namespaces and mounts still enforced)"}.
      </p>
      {!osv.offline_db_present && (
        <p className="text-warn mt-1">
          OSV-Scanner is unavailable on this host: no offline vulnerability DBs are cached, so every scan
          is partial — OSV findings are missing, not zero.
        </p>
      )}
      {!integrity.manifest_present && (
        <p className="text-warn mt-1">
          Integrity manifest (tools/checksums.json) is missing or unreadable — no scanner binary can be verified.
        </p>
      )}
      {failedIntegrity.length > 0 && (
        <p className="text-warn mt-1">
          Integrity check failed for: {failedIntegrity.join(", ")}. Those scanners are not executed.
        </p>
      )}
    </div>
  );
}

/** Full security-configuration view (Settings): auth, scan roots,
 * sandbox probe, integrity manifest, and the OSV/Trivy offline-DB
 * state — all read from the backend. */
export function SecurityConfiguration() {
  const { status, loading } = useSecurityStatus();
  if (loading) return <p className="text-sm text-ink-muted">Checking security configuration…</p>;
  if (!status) {
    return (
      <p className="text-sm text-ink-muted">
        Security configuration unavailable — the status endpoint did not return usable data.
      </p>
    );
  }
  const { sandbox, integrity, osv, trivy } = status;
  return (
    <div className="vn-card">
      <dl className="vn-dl grid gap-4 sm:grid-cols-2">
        <div>
          <dt>Authentication</dt>
          <dd className="font-semibold text-ok">
            {status.auth_configured
              ? "Configured — every data route requires a session (token → HttpOnly cookie + CSRF token)"
              : "Not configured — no token exists; log in is impossible until the server mints one"}
          </dd>
        </div>
        <div>
          <dt>Scan roots (default-deny)</dt>
          <dd className="text-sm text-ink-body break-words">
            {status.scan_roots_error ? (
              <span className="text-warn">
                Misconfigured: {status.scan_roots_error}
              </span>
            ) : status.scan_roots.length > 0 ? (
              <>
                {status.scan_roots.join(", ")}
                {!status.scan_roots_env_set && (
                  <span className="text-ink-muted"> (default: $HOME — VULNORA_SCAN_ROOTS is unset)</span>
                )}
              </>
            ) : (
              "None configured"
            )}
          </dd>
          <dd className="text-xs text-ink-muted mt-1">
            Targets outside these roots are rejected (400); /etc, /proc, /sys, /dev, /root and $HOME/.ssh, .gnupg, .aws are always denied.
          </dd>
        </div>
        <div>
          <dt>Scanner sandbox</dt>
          <dd className="text-sm text-ink-body">
            {sandbox.unsafe_mode ? (
              <span className="font-semibold text-danger">Unsafe mode — no isolation (VULNORA_UNSAFE_NO_SANDBOX=1)</span>
            ) : sandbox.available ? (
              <>
                <span className="font-semibold text-ok">Active</span> — bubblewrap
                {sandbox.bwrap ? ` (${sandbox.bwrap})` : ""}, seccomp {sandbox.seccomp_available ? "on" : "unavailable"}
              </>
            ) : (
              <span className="font-semibold text-warn">Unavailable — {sandbox.reason || "probe failed"}</span>
            )}
          </dd>
          {sandbox.detail && <dd className="text-xs text-ink-muted mt-1 break-words">{sandbox.detail}</dd>}
        </div>
        <div>
          <dt>Scanner integrity</dt>
          <dd className="text-sm text-ink-body">
            {integrity.manifest_present ? (
              <ul className="space-y-1">
                {Object.entries(integrity.scanners).map(([name, v]) => (
                  <li key={name} className="font-mono text-xs">
                    {name} {v.version ?? ""} —{" "}
                    <span className={v.status === "verified" ? "text-ok" : "text-warn"}>
                      {v.status ?? "unknown"}
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-warn">Manifest missing — no scanner binary can be verified</span>
            )}
          </dd>
          <dd className="text-xs text-ink-muted mt-1">
            Binaries are hash-verified against tools/checksums.json before every execution; a failed check
            makes the scanner unavailable with &ldquo;integrity check failed&rdquo; — it is never run.
          </dd>
        </div>
        <div>
          <dt>OSV offline DBs</dt>
          <dd className="text-sm text-ink-body">
            {osv.offline_db_present ? (
              <span className="font-semibold text-ok">Cached — OSV runs offline</span>
            ) : (
              <span className="font-semibold text-warn">
                Not cached — OSV-Scanner is unavailable and every scan is partial
              </span>
            )}
          </dd>
          <dd className="text-xs text-ink-muted mt-1 break-words">Cache root: {osv.cache_root}</dd>
        </div>
        <div>
          <dt>Trivy DB</dt>
          <dd className="text-sm text-ink-body">
            {trivy.db_present ? (
              <span className="font-semibold text-ok">Cached — Trivy runs offline</span>
            ) : (
              <span className="font-semibold text-warn">Not cached — sandboxed Trivy is unavailable</span>
            )}
          </dd>
          <dd className="text-xs text-ink-muted mt-1 break-words">Cache dir: {trivy.cache_dir}</dd>
        </div>
      </dl>
    </div>
  );
}

/** The shared "unavailable" check used by tests and pages: is this
 * ApiError a dead session (401) rather than a data error? */
export function isUnauthorizedError(e: unknown): boolean {
  return e instanceof ApiError && e.status === 401;
}
