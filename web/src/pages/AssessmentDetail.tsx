import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, Assessment, reachabilityFor } from "../api";
import { ConfidenceBadge, SeverityBadge } from "../components/SeverityBadge";

export default function AssessmentDetail() {
  const { id } = useParams<{ id: string }>();
  const [a, setA] = useState<Assessment | null>(null);
  const [error, setError] = useState("");
  const [sevFilter, setSevFilter] = useState("all");
  const [scannerFilter, setScannerFilter] = useState("all");
  useEffect(() => { if (id) api.assessment(id).then(setA).catch((e) => setError(String(e))); }, [id]);
  const findings = useMemo(() => {
    if (!a) return [];
    return a.findings.filter((f) => (sevFilter === "all" || f.severity === sevFilter) && (scannerFilter === "all" || f.source_scanner === scannerFilter));
  }, [a, sevFilter, scannerFilter]);
  if (error) return <div className="p-8 text-red-400">Could not load assessment: {error}</div>;
  if (!a) return <div className="p-8 text-slate-400">Loading assessment…</div>;
  const scanners = [...new Set(a.findings.map((f) => f.source_scanner))];
  const disc = a.discovery as Record<string, unknown>;
  return (
    <div className="p-8 max-w-6xl mx-auto">
      <Link to="/" className="text-sky-400 text-sm hover:underline">← Dashboard</Link>
      <h1 className="text-2xl font-bold mt-2">{a.project_name}</h1>
      <p className="text-slate-400 text-sm break-all">{a.target} · {new Date(a.created_at).toLocaleString()} · {a.total} findings</p>
      <p className="text-slate-400 text-sm mt-1">Frameworks: {String((disc.frameworks as string[] | undefined)?.join(", ") || "none")} · Routes: {String(disc.routes ?? "")} · Scanner status: {Object.entries(a.scanner_status).map(([k, v]) => `${k}: ${v}`).join(" · ")}</p>
      <div className="rounded-xl border border-amber-800 bg-amber-950/40 p-4 mt-4 text-sm text-slate-300">
        <p className="font-semibold text-amber-300">How to read severity here</p>
        <p className="mt-1">Severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available) — not proof it is exploitable in this application. Dependency findings show the installed version is in the affected range; their reachability in this application is unproven unless app code is shown calling the vulnerable function. A critical dependency finding is therefore not a confirmed exploitable vulnerability.</p>
      </div>
      <div className="flex gap-2 mt-4">
        <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="rounded-lg bg-black border border-slate-700 px-2 py-1 text-sm">
          <option value="all">All severities</option>{["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={scannerFilter} onChange={(e) => setScannerFilter(e.target.value)} className="rounded-lg bg-black border border-slate-700 px-2 py-1 text-sm">
          <option value="all">All sources</option>{scanners.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="text-sm text-slate-400 self-center">{findings.length} shown</span>
      </div>
      {findings.length === 0 ? (
        <p className="text-slate-400 mt-6">No findings match these filters.</p>
      ) : (
        <table className="w-full text-sm mt-4">
          <thead><tr className="text-left text-slate-400"><th className="py-2">Severity</th><th>Title</th><th>Source</th><th>Confidence</th><th>Reachability</th><th></th></tr></thead>
          <tbody>
            {findings.map((f) => (
              <tr key={f.id} className="border-t border-slate-800 align-top">
                <td className="py-2"><SeverityBadge severity={f.severity} /></td>
                <td className="py-2">{f.title}<div className="text-xs text-slate-500">{f.category} · {f.asset}</div></td>
                <td className="py-2 text-slate-400">{f.source_scanner}<div className="text-xs">{f.rule_id}</div></td>
                <td className="py-2"><ConfidenceBadge confidence={f.confidence} /></td>
                <td className="py-2 text-slate-400">{reachabilityFor(f).reachabilityShort}</td>
                <td className="py-2"><Link to={`/assessments/${a.id}/findings/${f.id}`} className="text-sky-400 hover:underline">Detail →</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

