import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, Finding, reachabilityFor } from "../api";
import { ConfidenceBadge, SeverityBadge } from "../components/SeverityBadge";

export default function FindingDetail() {
  const { aid, fid } = useParams<{ aid: string; fid: string }>();
  const [f, setF] = useState<Finding | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { if (aid && fid) api.finding(aid, fid).then(setF).catch((e) => setError(String(e))); }, [aid, fid]);
  if (error) return <div className="p-8 text-red-400">Could not load finding: {error}</div>;
  if (!f) return <div className="p-8 text-slate-400">Loading finding…</div>;
  const how = reachabilityFor(f);
  return (
    <div className="p-8 max-w-4xl mx-auto">
      <Link to={`/assessments/${aid}`} className="text-sky-400 text-sm hover:underline">← Assessment</Link>
      <h1 className="text-2xl font-bold mt-2">{f.title}</h1>
      <div className="flex gap-2 mt-2 flex-wrap"><SeverityBadge severity={f.severity} /><ConfidenceBadge confidence={f.confidence} />
        <span className="text-xs text-slate-400 self-center">provenance: {f.provenance} · status: {f.status}</span></div>
      <div className="rounded-xl border border-amber-800 bg-amber-950/40 p-4 mt-4 text-sm">
        <p className="font-semibold text-amber-300">How to read this finding</p>
        <ul className="text-slate-300 mt-2 space-y-1 list-disc list-inside">
          <li><b>Dependency vulnerability:</b> {f.category === "dependency" ? "yes — the installed version is in the affected range." : "no — this is an application-code finding, not a dependency version."}</li>
          <li><b>Application applicability:</b> {how.applicability}</li>
          <li><b>Reachability:</b> {how.reachability}</li>
          <li><b>Confidence:</b> {f.confidence} — confidence is about the evidence for the finding, not about exploitability.</li>
        </ul>
        <p className="text-slate-300 mt-2">Severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available), not proof it is exploitable in this application.</p>
        {f.category === "dependency" && (
          <p className="font-semibold text-amber-200 mt-2">This is a dependency vulnerability with unproven reachability — not a confirmed exploitable vulnerability in this application.</p>
        )}
      </div>
      <p className="text-slate-300 mt-4">{f.description}</p>
      <dl className="grid grid-cols-2 gap-3 mt-6 text-sm">
        <div><dt className="text-slate-500">Category</dt><dd>{f.category}</dd></div>
        <div><dt className="text-slate-500">Source</dt><dd>{f.source_scanner} / {f.rule_id}</dd></div>
        <div><dt className="text-slate-500">CWE / CVE</dt><dd>{f.cwe ?? f.cve ?? "—"}</dd></div>
        <div><dt className="text-slate-500">OWASP</dt><dd>{f.owasp ?? "—"}</dd></div>
        <div><dt className="text-slate-500">Asset</dt><dd className="break-all">{f.asset}</dd></div>
        <div><dt className="text-slate-500">First / last seen</dt><dd>{f.first_seen} / {f.last_seen}</dd></div>
      </dl>
      <h2 className="font-semibold mt-6 mb-2">Evidence</h2>
      {f.evidence.length === 0 ? <p className="text-slate-400 text-sm">No evidence recorded.</p> : (
        <ul className="space-y-2">{f.evidence.map((e, i) => (
          <li key={i} className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-sm">
            <code className="text-sky-300">{e.file}{e.line ? `:${e.line}` : ""}</code>
            <pre className="whitespace-pre-wrap text-slate-300 mt-1">{e.excerpt}</pre>
          </li>
        ))}</ul>
      )}
      <h2 className="font-semibold mt-6 mb-2">Impact</h2><p className="text-slate-300 text-sm">{f.impact || "—"}</p>
      <h2 className="font-semibold mt-6 mb-2">Remediation guidance</h2>
      <p className="text-slate-300 text-sm">{f.remediation || "—"}</p>
      <p className="text-xs text-slate-500 mt-6">Remediation is guidance only — Vulnora never modifies your code automatically.</p>
    </div>
  );
}

