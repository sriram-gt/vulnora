import { useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { ApiError, api } from "../api";
import PageHeader from "../components/PageHeader";
import { SeverityBadge } from "../components/SeverityBadge";
import { websiteCheckNames, websiteSeverities, type WebsiteReport, type WebsiteSeverity } from "../websiteReport";

const urlHelp = "Use a public HTTP or HTTPS URL on its default port. Leave out credentials, query strings and fragments.";
function isSupportedInput(raw: string): boolean {
  // This is form feedback only. Address and DNS policy is enforced by the server.
  try {
    const url = new URL(raw);
    return /^https?:\/\//i.test(raw) && !/[^\x21-\x7e]|[?#\\]/.test(raw) &&
      !url.username && !url.password && !url.port && !raw.split("/")[2].includes("@");
  } catch { return false; }
}
function failureText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 400 || err.status === 422) return "URL or authorization rejected. Check that the address is public and matches the requirements above.";
    if (err.status === 401 || err.status === 403) return "Permission denied. Log out and sign in again before retrying.";
    if (err.status === 409 || err.status === 429) return "The server is busy. Wait for the current check to finish before retrying.";
    if (err.status === 0) return "Could not reach the Vulnora server. No report is available.";
  }
  return "The server did not return a usable audit report. No security conclusion can be drawn.";
}
const resultTitles = {
  complete: "Passive checks complete", partial: "Partial audit", failed: "Audit failed",
};
const coverageNames = { observed: "Observed", partial: "Partial", not_checked: "Not checked", failed: "Failed" };

function Results({ report }: { report: WebsiteReport }) {
  const [severity, setSeverity] = useState<"all" | WebsiteSeverity>("all");
  const [exportError, setExportError] = useState(false);
  const observed = report.coverage.filter(c => c.status === "observed").length;
  const visible = severity === "all" ? report.findings : report.findings.filter(f => f.severity === severity);
  function downloadReport() {
    setExportError(false);
    // Use the validated, projected response, not form data or the filtered list.
    // Nothing is uploaded or fetched; only a user click writes a local copy.
    try {
      const file = new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json;charset=utf-8" });
      const href = URL.createObjectURL(file);
      const link = document.createElement("a");
      try {
        link.href = href;
        link.download = "vulnora-website-audit.json"; // do not put the origin or URL in a filename
        document.body.appendChild(link);
        link.click();
      } finally {
        link.remove();
        // Let the browser consume its download before releasing the object URL.
        window.setTimeout(() => URL.revokeObjectURL(href), 1000);
      }
    } catch {
      setExportError(true);
    }
  }
  return (
    <section aria-label="Audit result" className="vn-section mt-9 break-words">
      <h2 className="vn-section-title">{resultTitles[report.status]}</h2>
      <p className="vn-meta mt-2">{report.target} · <time dateTime={report.checked_at}>{report.checked_at}</time>
        {report.http_status !== null && <> · HTTP {report.http_status}</>}</p>
      <p className={report.status === "complete" ? "mt-3" : "mt-3 text-warn"}>
        {report.status === "failed" ? "There is no usable result for this page. Its security is unknown." :
          report.status === "partial" ? "Some checks could not be completed. Missing evidence is not a pass." :
            "This result covers only the passive checks on one response, not the security of the whole website."}
      </p>

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <button className="vn-btn" type="button" onClick={downloadReport} aria-describedby="website-download-help">Download JSON report</button>
        <p id="website-download-help" className="vn-meta">Downloads all observations, regardless of the filter, with the site origin, coverage and limits.</p>
      </div>
      {exportError && <p role="alert" className="text-danger mt-2">The report could not be downloaded. Your results are still shown below.</p>}
      <h3 className="vn-card-title mt-6">Coverage</h3>
      <p className="vn-meta mt-1">{observed} of {report.coverage.length} reported check areas fully observed on this response.</p>
      <ul className="divide-y divide-line border-y border-line mt-2">
        {report.coverage.map((c, i) => <li key={i} className="py-3">
          <p className="text-ink">{websiteCheckNames.get(c.check)} · <span className={c.status === "observed" ? "text-ink-body" : "text-warn"}>{coverageNames[c.status]}</span></p>
          <p className="vn-meta mt-1">{c.detail}</p>
        </li>)}
      </ul>
      <h3 className="vn-card-title mt-6">Configuration observations</h3>
      {report.findings.length > 0 ? <>
        <p className="vn-meta mt-1">These observations are not proof of an exploitable vulnerability.</p>
        <div className="my-3 flex flex-wrap items-center gap-3">
          <label htmlFor="website-severity" className="text-sm font-semibold">Filter by severity</label>
          <select id="website-severity" className="vn-field" value={severity}
            onChange={event => setSeverity(event.target.value as typeof severity)}>
            <option value="all">All severities</option>
            {websiteSeverities.map(s => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
          </select>
          <span aria-live="polite" aria-atomic="true" className="vn-meta">
            Showing {visible.length} of {report.findings.length} observations.
          </span>
        </div>
        {visible.length === 0 && <p className="vn-meta">No observations match this filter. Select another severity or all severities.</p>}
        <ul className="divide-y divide-line">{visible.map((f, i) => <li key={i} className="py-4">
          <h4 className="font-semibold text-ink">{f.title}</h4>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-sm">
            Severity <SeverityBadge severity={f.severity} /> · Confidence: {f.confidence} · <code>{f.rule_id}</code>
          </p>
          <p className="mt-2"><strong>Evidence:</strong> {f.evidence}</p>
          <p className="mt-1"><strong>Suggested fix:</strong> {f.remediation}</p>
        </li>)}</ul>
      </> : <p className="mt-2">{report.status === "complete" ?
        "No configuration concerns were observed by these checks. This is not a security clearance." :
        "No observations are available from this incomplete audit."}</p>}
      <h3 className="vn-card-title mt-6">Limits of this report</h3>
      <ul className="list-disc pl-5 mt-2 space-y-1">{report.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
    </section>
  );
}

export default function WebsiteAudit() {
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState<WebsiteReport | null>(null);
  const running = useRef(false);

  const generation = useRef(0);
  function clearAudit() {
    // Clearing is local. An already-sent GET cannot be recalled: keep the form
    // locked until the original call settles, but discard its eventual outcome.
    generation.current++;
    setUrl(""); setAuthorized(false); setReport(null); setError("");
  }

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || !authorized) return;
    setReport(null);
    const target = url.trim();
    if (!isSupportedInput(target)) { setError(urlHelp); return; }
    const current = generation.current;
    running.current = true;
    setAuthorized(false);
    setBusy(true);
    setError("");
    try {
      const result = await api.auditWebsite(target, authorized);
      if (generation.current !== current) return;
      if (result.target !== new URL(target).origin) throw new Error("Unexpected report origin");
      setReport(result);
    }
    catch (e) { if (generation.current === current) setError(failureText(e)); }
    finally { running.current = false; setBusy(false); }
  }

  return <div className="vn-page">
    <PageHeader title="Website audit" description="Check the security settings visible on one page of a deployed website."
      actions={<Link className="vn-link" to="/scans">Scan a local repository →</Link>} />
    <form onSubmit={run} aria-label="Start website audit" className="vn-section">
      <h2 className="vn-section-title">Check a deployed page</h2>
      <p className="mt-2 max-w-3xl">Vulnora makes at most one read-only GET request to the URL you provide. It inspects the connection, response headers and static HTML. It does not follow redirects, crawl links, load other assets, submit forms or test exploits.</p>
      <p className="vn-meta mt-2">Server-side code, account permissions and database policies cannot be verified from this page.</p>
      <label className="block font-semibold text-ink mt-5 mb-1" htmlFor="deployment-url">Website URL</label>
      <input id="deployment-url" type="url" autoCapitalize="none" autoCorrect="off" spellCheck={false}
        autoComplete="off" required maxLength={4096} placeholder="https://your-project.vercel.app/"
        aria-describedby="url-help" className="vn-field w-full max-w-2xl" value={url} disabled={busy}
        onChange={e => { setUrl(e.target.value); setAuthorized(false); setReport(null); setError(""); }} />
      <p id="url-help" className="vn-meta mt-1">{urlHelp}</p>
      <label className="flex items-center gap-2 my-4 w-fit">
        <input type="checkbox" required aria-describedby="website-consent-help" checked={authorized} disabled={busy || !url.trim()}
          onChange={e => setAuthorized(e.target.checked)} />
        I own this website or am authorized to assess it
      </label>
      <p id="website-consent-help" className="vn-meta mb-3">Permission applies to one request. Confirm again to run another audit.</p>
      <div className="flex flex-wrap gap-2">
        <button type="submit" className="vn-btn vn-btn-primary" disabled={busy || !authorized || !url.trim()}>Run website audit</button>
        <button type="button" className="vn-btn" onClick={clearAudit} disabled={!url && !error && !report}>Clear from page</button>
      </div>
      <p role="status" aria-atomic="true" className={busy ? "vn-meta mt-3" : "sr-only"}>
        {busy ? (url ? "Checking the supplied URL…" : "Cleared from this page. Waiting for the previous request to finish.") :
          report ? `${resultTitles[report.status]}. Results and coverage are available below.` : ""}
      </p>
      {error && <p role="alert" className="text-danger mt-3">{error}</p>}
    </form>
    {report && <Results report={report} />}
  </div>;
}
