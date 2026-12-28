import "../styles/repository.css";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, api, ScanJob } from "../api";
import PageHeader from "../components/PageHeader";
import ScanProgress from "../components/ScanProgress";
import { SecurityStatusBanner, useSecurityStatus } from "../components/SecurityStatus";
import { EmptyState, ErrorState, LoadingState } from "../components/States";

function jobStatusClass(status: ScanJob["status"]): string {
  switch (status) {
    case "completed": return "text-ok";
    case "partial": return "text-warn";
    case "failed": return "text-danger";
    default: return "text-primary-bright";
  }
}

export default function Scans() {
  const { jobId } = useParams<{ jobId: string }>();
  const navigate = useNavigate();
  const [path, setPath] = useState("");
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState("");
  const [runningJobId, setRunningJobId] = useState<string | null>(null);
  const [job, setJob] = useState<ScanJob | null>(null);
  const [jobError, setJobError] = useState("");
  const [jobs, setJobs] = useState<ScanJob[] | null>(null);
  const [jobsError, setJobsError] = useState("");
  const { status: securityStatus } = useSecurityStatus();
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const loadJobs = useCallback(() => {
    api.scanJobs().then((rows) => { setJobs(rows); setJobsError(""); }).catch((e) => setJobsError(String(e)));
  }, []);
  useEffect(() => { loadJobs(); }, [loadJobs]);

  // Poll the selected job every 1.5 s while it is not terminal.
  useEffect(() => {
    setJob(null);
    setJobError("");
    if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
    if (!jobId) return;
    let cancelled = false;
    const fetchJob = () => {
      api.scanJob(jobId)
        .then((j) => {
          if (cancelled) return;
          setJob(j);
          setJobError("");
          if ((j.status === "completed" || j.status === "partial" || j.status === "failed") && pollRef.current) {
            clearInterval(pollRef.current);
            pollRef.current = null;
            loadJobs();
          }
        })
        .catch((e) => { if (!cancelled) setJobError(String(e)); });
    };
    fetchJob();
    pollRef.current = setInterval(fetchJob, 1500);
    return () => { cancelled = true; if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; } };
  }, [jobId, loadJobs]);

  async function runScan() {
    if (!path.trim()) { setStartError("Enter a local project path to scan."); return; }
    setStarting(true); setStartError(""); setRunningJobId(null);
    try {
      const r = await api.startScan(path.trim());
      // The new job belongs in the "Recent scan jobs" list now, not
      // only once it finishes (F5, Phase 8 review — the list used
      // to refresh only on terminal status, so a just-started job
      // was invisible until it completed).
      loadJobs();
      navigate(`/scans/${r.job_id}`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && typeof e.data?.job_id === "string") {
        setRunningJobId(e.data.job_id as string);
        setStartError("A scan is already running — only one scan runs at a time.");
      } else if (e instanceof ApiError && e.status === 400) {
        // Scan-root / path-confinement rejection (Phase 9 §6): show
        // the server's own reason verbatim — it names exactly what
        // was wrong with the path — plus the allowed roots, so the
        // user can pick a permitted target instead of guessing.
        const roots = securityStatus?.scan_roots;
        setStartError(
          `Scan target rejected: ${e.message}.` +
            (roots && roots.length > 0 ? ` Allowed scan roots: ${roots.join(", ")}.` : "") +
            " Targets outside the allowed roots, and system/secret directories, are never scanned.",
        );
      } else if (e instanceof ApiError && e.status === 500 && /scan roots misconfigured/i.test(e.message)) {
        setStartError(
          "Scan target rejected: the server's scan-root configuration is misconfigured (VULNORA_SCAN_ROOTS). " +
            "Fix the server configuration and restart it — no scan can start until then.",
        );
      } else {
        setStartError(`Could not start the scan: ${String(e)}`);
      }
    } finally {
      setStarting(false);
    }
  }

  return (
    <div className="vn-page repo-workspace">
      <PageHeader
        title="Scan a project"
        actions={<Link to="/website-audits" className="vn-link">Audit a deployed website →</Link>}
        description="Choose a local folder, then follow each scanner as it reports. For a deployed page, use the separate website audit."
      />

      <section className="repo-launch vn-anim-in" aria-label="Run a scan">
        <div className="repo-launch-entry">
          <h2 className="vn-section-title !text-lg mb-1">Run a scan</h2>
          <p className="repo-hint">One project at a time. The path must be accessible to the machine running Vulnora.</p>
          <form onSubmit={(event) => { event.preventDefault(); if (!starting) void runScan(); }}>
            <label htmlFor="repo-scan-path" className="repo-label">Project path to scan</label>
            <div className="repo-command-line">
              <input id="repo-scan-path" autoComplete="off" spellCheck={false} aria-describedby="repo-scan-help" value={path} onChange={(e) => setPath(e.target.value)} placeholder="/path/to/project"
                className="min-w-0 flex-1 vn-field py-3 text-base" />
              <button type="submit" disabled={starting}
                className="vn-btn vn-btn-primary px-5 py-3 text-base">
                {starting ? "Starting…" : "Scan project"}
              </button>
            </div>
            <p id="repo-scan-help" className="repo-footnote">Use a local repository path, not a website URL.</p>
          </form>
          {startError && (
            <p className="text-sm text-danger mt-3" role="alert">
              {startError}{" "}
              {runningJobId && <Link to={`/scans/${runningJobId}`} className="vn-link">View the running scan →</Link>}
            </p>
          )}
          {securityStatus && securityStatus.scan_roots.length > 0 && !securityStatus.scan_roots_error && (
            <p className="text-xs text-ink-muted mt-3">
              Allowed scan roots: {securityStatus.scan_roots.join(", ")}
              {!securityStatus.scan_roots_env_set ? " (default: $HOME — VULNORA_SCAN_ROOTS is unset)" : ""}
            </p>
          )}
        </div>
        <aside className="repo-launch-conditions" aria-label="Local scan conditions">
          <h3 className="repo-subhead">Before you scan</h3>
          <p className="repo-hint">Vulnora runs the CLI on this machine. Trivy and OSV use pre-cached databases, not the network.</p>
          <SecurityStatusBanner />
        </aside>
      </section>

      {jobId && (
        <section className="repo-running mt-10 vn-anim-in" aria-label="Scan job">
          <h2 className="vn-section-title mb-4">Scan job <span className="font-mono text-base text-ink-muted break-all">{jobId}</span></h2>
          {jobError ? (
            <ErrorState message={jobError} onRetry={() => api.scanJob(jobId).then((j) => { setJob(j); setJobError(""); }).catch((e) => setJobError(String(e)))} />
          ) : !job ? (
            <LoadingState label="Loading scan job…" />
          ) : (
            <ScanProgress job={job} />
          )}
        </section>
      )}

      <section className="mt-10" aria-label="Recent scan jobs">
        <h2 className="vn-section-title mb-4">Recent scan jobs</h2>
        {jobsError ? (
          <ErrorState message={jobsError} onRetry={loadJobs} />
        ) : !jobs ? (
          <LoadingState label="Loading scan jobs…" />
        ) : jobs.length === 0 ? (
          <EmptyState title="No scans yet">
            <p>Start one above. Jobs are kept in memory only — they do not survive a server restart.</p>
          </EmptyState>
        ) : (
          <ul className="repo-job-list">
            {jobs.map((j) => (
              <li key={j.id} className="repo-job-row">
                <div className="min-w-0">
                  <p className="font-semibold text-ink break-words">{j.project_name}</p>
                  <p className="font-mono text-xs text-ink-muted break-all">{j.id}</p>
                  <p className="vn-meta mt-0.5">
                    {j.started_at ? new Date(j.started_at).toLocaleString() : new Date(j.created_at).toLocaleString()}
                    {j.duration_s != null ? ` · took ${j.duration_s.toFixed(1)}s` : ""}
                  </p>
                </div>
                <span className={`repo-state ${jobStatusClass(j.status)}`}>{j.status}</span>
                <span className="text-sm text-ink-body tabular-nums">
                  {j.summary ? `${j.summary.total} finding${j.summary.total === 1 ? "" : "s"}` : "—"}
                </span>
                <Link to={`/scans/${j.id}`} aria-label={`View scan job ${j.id} for ${j.project_name}`} className="vn-link text-sm font-semibold">View →</Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
