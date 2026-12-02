import { useEffect, useState } from "react";
import { api, AssessmentSummary } from "../api";
import PageHeader from "../components/PageHeader";
import { SecurityConfiguration } from "../components/SecurityStatus";
import { EmptyState, ErrorState, LoadingState } from "../components/States";

/** Settings (Phase 8 Milestone 2) — only what is real.
 *
 * Audited 2026-12-01: the server exposes exactly one piece of
 * server state, GET /api/health (status / version / mode), and the
 * assessment list (for counts). There is NO server API for cache
 * controls, user accounts, or scan defaults — those live in the CLI
 * (vulnora scan --clear-cache / --cache-info) and are documented
 * here as commands, not faked as working buttons. No decorative
 * settings page was created: every row below is live backend data
 * or a real CLI command. */
export default function Settings() {
  const [health, setHealth] = useState<{ status: string; version: string; mode: string } | null>(null);
  const [healthError, setHealthError] = useState("");
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [itemsError, setItemsError] = useState("");

  useEffect(() => {
    api.health().then(setHealth).catch((e) => setHealthError(String(e)));
    api.assessments().then(setItems).catch((e) => setItemsError(String(e)));
  }, []);

  // F5 (Phase 8 review): count distinct project IDENTITIES
  // (project_id, falling back to the project path), never distinct
  // display names — two different projects can share a basename.
  const projects = items ? new Set(items.map((a) => a.project_id ?? a.target)).size : 0;

  return (
    <div className="vn-page">
      <PageHeader
        eyebrow="Settings"
        title="Settings"
        description="Server status and the controls that actually exist. There are no user accounts, no cloud settings, and no scan defaults in this prototype — the server is loopback-only by construction."
      />

      <section className="vn-anim-in" aria-label="Server">
        <h2 className="vn-section-title mb-3">Server</h2>
        {healthError ? (
          <ErrorState message={healthError} />
        ) : !health ? (
          <LoadingState label="Checking server…" />
        ) : (
          <div className="vn-card">
            <dl className="vn-dl grid gap-4 sm:grid-cols-3">
              <div>
                <dt>Status</dt>
                <dd className="font-semibold text-ok">{health.status}</dd>
              </div>
              <div>
                <dt>Version</dt>
                <dd className="font-mono text-sm">{health.version}</dd>
              </div>
              <div>
                <dt>Mode</dt>
                <dd className="font-mono text-sm">{health.mode}</dd>
              </div>
            </dl>
            <p className="text-sm text-ink-muted mt-4">The backend binds 127.0.0.1:8000 only and the dashboard proxies /api to it. Authentication is on (Phase 9 §5): every data route requires a session — the server token is exchanged once at login for an HttpOnly session cookie plus an in-memory CSRF token. The session lasts 12 hours; use the Log out button in the header to end it.</p>
          </div>
        )}
      </section>

      <section className="mt-10" aria-label="Stored data">
        <h2 className="vn-section-title mb-3">Stored data</h2>
        {itemsError ? (
          <ErrorState message={itemsError} />
        ) : !items ? (
          <LoadingState label="Loading counts…" />
        ) : items.length === 0 ? (
          <EmptyState title="Nothing stored yet">
            <p>No assessments are in the server database.</p>
          </EmptyState>
        ) : (
          <div className="vn-card">
            <p className="text-sm text-ink-body">{items.length} assessment{items.length === 1 ? "" : "s"} stored across {projects} project{projects === 1 ? "" : "s"}.</p>
            <p className="text-sm text-ink-muted mt-2">Assessment records live in the CLI&rsquo;s per-project <code className="vn-code">.vulnora/assessments/</code> files; the server SQLite database is a projection of them (see docs/STORE-RECONCILIATION.md).</p>
          </div>
        )}
      </section>

      <section className="mt-10" aria-label="Scanner cache">
        <h2 className="vn-section-title mb-3">Scanner cache (CLI)</h2>
        <div className="vn-card">
          <p className="text-sm text-ink-body">The scanner cache lives per project under <code className="vn-code">.vulnora/cache/</code> and is managed by the CLI, not the dashboard — there is no server endpoint for it. Run these on the machine hosting the project:</p>
          <pre className="rounded-xl bg-abyss p-3 mt-3 text-xs overflow-x-auto text-ink-body border border-line">
{`python -m vulnora_cli scan --cache-info /path/to/project
python -m vulnora_cli scan --clear-cache /path/to/project`}
          </pre>
          <p className="text-sm text-ink-muted mt-3">A cache entry is only served when its key matches (missing scanner binary invalidates it); failed, timed-out, unavailable and invalid-output results are never cached.</p>
        </div>
      </section>

      {/* Security configuration (Phase 9 §10): auth, scan roots,
       * sandbox probe, integrity manifest and offline-DB state —
       * all read live from GET /api/security-status. This replaces
       * the stale "isolation is NOT implemented" warning. */}
      <section className="mt-10" aria-label="Security configuration">
        <h2 className="vn-section-title mb-3">Security configuration</h2>
        <SecurityConfiguration />
      </section>
    </div>
  );
}
