import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, AssessmentSummary } from "../api";
import { SeverityBadge } from "../components/SeverityBadge";

export default function Dashboard() {
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [error, setError] = useState("");
  const [scanPath, setScanPath] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanMsg, setScanMsg] = useState("");

  const load = () => api.assessments().then(setItems).catch((e) => setError(String(e)));
  useEffect(() => { load(); }, []);

  const totals = (items ?? []).reduce((acc, a) => {
    for (const [k, v] of Object.entries(a.by_severity)) acc[k] = (acc[k] ?? 0) + v;
    return acc;
  }, {} as Record<string, number>);

  async function runScan() {
    if (!scanPath.trim()) { setScanMsg("Enter a local project path to scan."); return; }
    setScanning(true); setScanMsg("");
    try {
      const r = await api.scan(scanPath.trim());
      setScanMsg(`Scan complete: ${r.summary.total} findings (assessment ${r.id}).`);
      await load();
    } catch (e) { setScanMsg(`Scan failed: ${String(e)}`); }
    finally { setScanning(false); }
  }

  if (error) return <div className="p-8 text-red-400">Could not load assessments: {error}. Is the backend running on :8000?</div>;
  if (!items) return <div className="p-8 text-slate-400">Loading assessments…</div>;

  return (
    <div className="p-8 max-w-6xl mx-auto">
      <h1 className="text-3xl font-bold">Vulnora <span className="text-sky-400">— local security auditing</span></h1>
      <p className="text-slate-400 mt-2">Local project scanning only. No source uploads, no DAST, no cloud AI. Findings come from real scanner runs or labelled Vulnora checks.</p>
      <div className="rounded-xl border border-amber-800 bg-amber-950/40 p-4 mt-4 text-sm">
        <p className="font-semibold text-amber-300">Warning: Scanner isolation is NOT implemented in this prototype. Do not scan arbitrary untrusted repositories.</p>
        <p className="text-slate-300 mt-1">Scanners run as this user, with full filesystem access. Only scan projects you trust.</p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mt-6">
        {(["critical", "high", "medium", "low", "info"] as const).map((s) => (
          <div key={s} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-2xl font-bold">{totals[s] ?? 0}</div>
            <SeverityBadge severity={s} />
          </div>
        ))}
      </div>
      <p className="text-xs text-slate-500 mt-2">Severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available), not proof it is exploitable in this application. Dependency findings: the installed version is in the affected range, but reachability in this application is unproven. A critical dependency finding is not a confirmed exploitable vulnerability.</p>

      <div className="mt-8 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <h2 className="font-semibold mb-2">Run a scan</h2>
        <div className="flex gap-2">
          <input value={scanPath} onChange={(e) => setScanPath(e.target.value)} placeholder="/path/to/project — e.g. fixtures/vulnerable-nextjs-supabase"
            className="flex-1 rounded-lg bg-black border border-slate-700 px-3 py-2 text-sm" />
          <button onClick={runScan} disabled={scanning}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 px-4 py-2 text-sm font-semibold text-black">
            {scanning ? "Scanning…" : "Scan project"}
          </button>
        </div>
        {scanMsg && <p className="text-sm text-slate-300 mt-2">{scanMsg}</p>}
        <p className="text-xs text-amber-300 mt-2">Warning: Scanner isolation is NOT implemented in this prototype. Do not scan arbitrary untrusted repositories.</p>
        <p className="text-xs text-slate-500 mt-2">Scanning runs the real CLI on this machine and can take a few minutes (Trivy downloads its DB on first run).</p>
      </div>

      <h2 className="font-semibold mt-8 mb-3">Assessments</h2>
      {items.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-slate-400">
          No assessments yet. Run a scan above, or from the CLI: <code className="text-sky-300">python -m vulnora_cli scan fixtures/vulnerable-nextjs-supabase</code>
        </div>
      ) : (
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-400"><th className="py-2">Project</th><th>Created</th><th>Total</th><th>Critical</th><th>High</th><th></th></tr></thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id} className="border-t border-slate-800">
                <td className="py-2 font-medium">{a.project_name}</td>
                <td className="text-slate-400">{new Date(a.created_at).toLocaleString()}</td>
                <td>{a.total}</td><td>{a.by_severity.critical ?? 0}</td><td>{a.by_severity.high ?? 0}</td>
                <td><Link to={`/assessments/${a.id}`} className="text-sky-400 hover:underline">View →</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

