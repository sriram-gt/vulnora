import { useEffect, useState } from "react";
import { api, AssessmentSummary } from "../api";
import "../styles/workspace-tools.css";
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
    <div className="vn-page vn-workspace-settings">
      <PageHeader
        title="Settings"
        description="Inspect your local server, its scanner configuration, and the data stored on this machine."
      />

      <div className="vn-settings-pair">
        <section className="vn-settings-panel" aria-label="Server">
          <h2 className="vn-section-title mb-3">Server</h2>
          {healthError ? (
            <ErrorState message={healthError} />
          ) : !health ? (
            <LoadingState label="Checking server…" />
          ) : (
            <div className="mt-4">
              <dl className="vn-dl grid gap-4 sm:grid-cols-3">
                <div>
                  <dt>Status</dt>
                  <dd className={health.status === "ok" ? "font-semibold text-ok" : "font-semibold text-ink"}>{health.status}</dd>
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
              <p className="text-sm text-ink-muted mt-4">The backend listens on <code>127.0.0.1:8000</code>. Dashboard sessions last up to 12 hours; log out to end yours sooner.</p>
            </div>
          )}
        </section>

        <section className="vn-settings-panel" aria-label="Stored data">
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
            <div className="mt-4">
              <p className="text-sm text-ink-body">{items.length} assessment{items.length === 1 ? "" : "s"} stored across {projects} project{projects === 1 ? "" : "s"}.</p>
              <p className="text-sm text-ink-muted mt-2">The project keeps its assessment files in <code>.vulnora/assessments/</code>. The dashboard reads a local database built from those files.</p>
            </div>
          )}
        </section>
      </div>
      <section className="vn-settings-block" aria-labelledby="vn-security-title">
        <h2 id="vn-security-title" className="vn-section-title">Security configuration</h2>
        <p className="vn-lede mb-5">Active scan boundaries and scanner availability, as reported by the server.</p>
        <SecurityConfiguration />
      </section>
      <section className="vn-settings-block" aria-labelledby="vn-cache-title">
        <h2 id="vn-cache-title" className="vn-section-title">Scanner cache (CLI)</h2>
        <p className="vn-lede">Run these commands on the machine hosting the project. Replace the example path with your project directory.</p>
        <dl className="vn-cache-commands">
          <div><dt>Inspect the project cache</dt><dd><code>python -m vulnora_cli scan --cache-info /path/to/project</code></dd></div>
          <div><dt>Clear the project cache</dt><dd><code>python -m vulnora_cli scan --clear-cache /path/to/project</code></dd></div>
        </dl>
        <p className="text-sm text-ink-muted mt-3">The CLI manages <code>.vulnora/cache/</code>. Failed, timed-out, unavailable, and invalid-output results are never cached.</p>
      </section>
    </div>
  );
}
