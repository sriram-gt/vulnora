import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, api, ScanJob } from "../api";
import PageHeader from "../components/PageHeader";
import ScanProgress from "../components/ScanProgress";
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
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const loadJobs = useCallback(() => {
    api.scanJobs().then(setJobs).catch((e) => setJobsError(String(e)));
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
      } else {
        setStartError(`Could not start the scan: ${String(e)}`);
      }
    } finally {
      setStarting(false);
    }
  }

  return (
    <div className="vn-page">
      <PageHeader
        eyebrow="Scans"
        title="Scan a project"
        description="Start a scan of a local project and watch it live. Only one scan runs at a time; a second start is rejected with the running job named."
      />

      <section className="vn-card vn-anim-in" aria-label="Run a scan">
        <h2 className="vn-card-title mb-1">Run a scan</h2>
        <p className="vn-meta mb-4">Scanning runs the real CLI on this machine and can take a few minutes (Trivy downloads its DB on first run).</p>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="/path/to/project — e.g. fixtures/vulnerable-nextjs-supabase"
            className="min-w-0 flex-1 vn-field py-3 text-base" aria-label="Project path to scan" />
          <button onClick={runScan} disabled={starting}
            className="vn-btn vn-btn-primary px-5 py-3 text-base">
            {starting ? "Starting…" : "Scan project"}
          </button>
        </div>
        {startError && (
          <p className="text-sm text-danger mt-3" role="alert">
            {startError}{" "}
            {runningJobId && <Link to={`/scans/${runningJobId}`} className="vn-link">View the running scan →</Link>}
          </p>
        )}
        <div className="vn-banner-warn mt-4 text-sm" role="alert">
          <p className="font-semibold text-warn">Warning: Scanner isolation is NOT implemented in this prototype. Do not scan arbitrary untrusted repositories.</p>
        </div>
      </section>

      {jobId && (
        <section className="mt-10 vn-anim-in" aria-label="Scan job">
          <h2 className="vn-section-title mb-4">Scan job <span className="font-mono text-base text-ink-muted break-all">{jobId}</span></h2>
          {jobError ? (
            <ErrorState message={jobError} onRetry={() => api.scanJob(jobId).then(setJob).catch((e) => setJobError(String(e)))} />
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
          <ul className="space-y-3">
            {jobs.map((j) => (
              <li key={j.id} className="vn-card flex flex-wrap items-center gap-x-6 gap-y-2">
                <div className="min-w-0">
                  <p className="font-mono text-xs text-ink-muted break-all">{j.id}</p>
                  <p className="font-semibold text-ink break-words">{j.project_name}</p>
                  <p className="vn-meta mt-0.5">
                    {j.started_at ? new Date(j.started_at).toLocaleString() : new Date(j.created_at).toLocaleString()}
                    {j.duration_s != null ? ` · took ${j.duration_s.toFixed(1)}s` : ""}
                  </p>
                </div>
                <span className={`ml-auto text-sm font-semibold ${jobStatusClass(j.status)}`}>{j.status}</span>
                <span className="text-sm text-ink-body tabular-nums">
                  {j.summary ? `${j.summary.total} finding${j.summary.total === 1 ? "" : "s"}` : "—"}
                </span>
                <Link to={`/scans/${j.id}`} className="vn-link text-sm font-semibold">View →</Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
