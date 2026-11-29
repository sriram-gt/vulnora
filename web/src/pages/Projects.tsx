import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, AssessmentSummary } from "../api";

export default function Projects() {
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api.assessments().then(setItems).catch((e) => setError(String(e))); }, []);
  if (error) return <div className="p-8 text-red-400">Could not load projects: {error}</div>;
  if (!items) return <div className="p-8 text-slate-400">Loading…</div>;
  const projects = [...new Map(items.map((a) => [a.project_name, a])).values()];
  return (
    <div className="p-8 max-w-6xl mx-auto">
      <h1 className="text-2xl font-bold mb-4">Projects</h1>
      {projects.length === 0 ? (
        <p className="text-slate-400">No projects yet — run a scan from the Dashboard.</p>
      ) : (
        <div className="grid gap-4">
          {projects.map((p) => (
            <div key={p.project_name} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="font-semibold">{p.project_name}</div>
              <div className="text-sm text-slate-400 break-all">{p.target}</div>
              <div className="text-sm mt-1">Latest assessment: {p.total} findings · <Link to={`/assessments/${p.id}`} className="text-sky-400 hover:underline">View →</Link></div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

