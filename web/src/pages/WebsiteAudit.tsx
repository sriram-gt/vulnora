import { useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { ApiError, api } from "../api";
import PageHeader from "../components/PageHeader";
import "./WebsiteAudit.css";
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
    <section id="website-audit-result" aria-label="Audit result" tabIndex={-1} className="wa-report">
      <header className="wa-report-header">
        <div>
          <p className="wa-caption">Audit result</p>
          <h2 className="vn-section-title">{resultTitles[report.status]}</h2>
          <p className="wa-origin">{report.target} · <time dateTime={report.checked_at}>{report.checked_at}</time>
            {report.http_status !== null && <> · HTTP {report.http_status}</>}</p>
        </div>
        <button className="vn-btn vn-btn-ghost" type="button" onClick={downloadReport}
          aria-describedby="website-download-help">Download JSON report</button>
      </header>
      <p id="website-download-help" className="wa-help">Downloads all observations, regardless of the filter, with the site origin, coverage and limits.</p>
      {exportError && <p role="alert" className="wa-error">The report could not be downloaded. Your results are still shown below.</p>}
      <p className={report.status === "complete" ? "wa-outcome" : "wa-outcome wa-incomplete"}>
        {report.status === "failed" ? "There is no usable result for this page. Its security is unknown." :
          report.status === "partial" ? "Some checks could not be completed. Missing evidence is not a pass." :
            "This result covers only the passive checks on one response, not the security of the whole website."}
      </p>

      <section aria-labelledby="website-coverage-heading" className="wa-section">
        <h3 id="website-coverage-heading" className="vn-section-title">Coverage</h3>
        <p className="wa-intro">{observed} of {report.coverage.length} reported check areas fully observed on this response.</p>
        <ul className="wa-coverage">
          {report.coverage.map(c => <li key={c.check}>
            <div className="wa-coverage-row">
              <span className="wa-label">{websiteCheckNames.get(c.check)}</span>
              <span className="wa-coverage-state" data-state={c.status}>{coverageNames[c.status]}</span>
            </div>
            <p className="wa-help">{c.detail}</p>
          </li>)}
        </ul>
      </section>

      <section aria-labelledby="website-observations-heading" className="wa-section">
        <h3 id="website-observations-heading" className="vn-section-title">Configuration observations</h3>
        {report.findings.length > 0 ? <>
          <p className="wa-intro">These observations are not proof of an exploitable vulnerability.</p>
          <div className="wa-filter">
            <div>
              <label htmlFor="website-severity" className="wa-label">Filter by severity</label>
              <select id="website-severity" className="vn-field" value={severity}
                onChange={event => setSeverity(event.target.value as typeof severity)}>
                <option value="all">All severities</option>
                {websiteSeverities.map(s => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
              </select>
            </div>
            <p aria-live="polite" aria-atomic="true" className="wa-help">
              Showing {visible.length} of {report.findings.length} observations.
            </p>
          </div>
          {visible.length === 0 && <p className="wa-empty">No observations match this filter. Select another severity or all severities.</p>}
          <ul className="wa-findings">{visible.map(f => <li key={f.rule_id}>
            <div className="wa-finding-header">
              <h4 className="wa-finding-title">{f.title}</h4>
              <span><span className="sr-only">Severity: </span><SeverityBadge severity={f.severity} /></span>
            </div>
            <p className="wa-help">Confidence: {f.confidence} · <code>{f.rule_id}</code></p>
            <dl className="wa-evidence">
              <div><dt>Evidence</dt><dd>{f.evidence}</dd></div>
              <div><dt>Suggested fix</dt><dd>{f.remediation}</dd></div>
            </dl>
          </li>)}</ul>
        </> : <p className="wa-empty">{report.status === "complete" ?
          "No configuration concerns were observed by these checks. This is not a security clearance." :
          "No observations are available from this incomplete audit."}</p>}
      </section>
      <section aria-labelledby="website-limits-heading" className="wa-section">
        <h3 id="website-limits-heading" className="vn-section-title">Limits of this report</h3>
        <ul className="wa-limits">{report.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
      </section>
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

  return <div className="vn-page wa-page">
    <PageHeader title="Website audit" description="Inspect the connection, headers and static HTML of one deployed page."
      actions={<Link className="vn-link" to="/scans">Scan a local repository <span aria-hidden="true">→</span></Link>} />
    <div className="wa-workspace">
      <form onSubmit={run} aria-label="Start website audit" className="wa-form">
        <h2 className="vn-section-title">Check a deployed page</h2>
        <p className="wa-intro">Enter the public page you have permission to check.</p>
        <div className="wa-target">
          <label className="wa-label" htmlFor="deployment-url">Website URL</label>
          <input id="deployment-url" type="url" autoCapitalize="none" autoCorrect="off" spellCheck={false}
            autoComplete="off" required maxLength={4096} placeholder="https://your-project.vercel.app/"
            aria-describedby="url-help" aria-invalid={error === urlHelp || undefined} className="vn-field"
            value={url} disabled={busy}
            onChange={e => { setUrl(e.target.value); setAuthorized(false); setReport(null); setError(""); }} />
          <p id="url-help" className="wa-help">{urlHelp}</p>
        </div>
        <div className="wa-permission">
          <label htmlFor="website-consent">
            <input type="checkbox" id="website-consent" required aria-describedby="website-consent-help"
              checked={authorized} disabled={busy || !url.trim()} onChange={e => setAuthorized(e.target.checked)} />
            <span>I own this website or am authorized to assess it</span>
          </label>
          <p id="website-consent-help" className="wa-help">Permission applies to one request. Confirm again to run another audit.</p>
        </div>
        <div className="wa-actions">
          <button type="submit" className="vn-btn vn-btn-primary" disabled={busy || !authorized || !url.trim()}>Run website audit</button>
          <button type="button" className="vn-btn vn-btn-ghost" onClick={clearAudit} disabled={!url && !error && !report}>Clear from page</button>
          {report && <a className="vn-link wa-jump" href="#website-audit-result">View audit result <span aria-hidden="true">↓</span></a>}
        </div>
        <p role="status" aria-atomic="true" className={busy ? "wa-progress" : "sr-only"}>
          {busy ? (url ? "Checking the supplied URL…" : "Cleared from this page. Waiting for the previous request to finish.") :
            report ? `${resultTitles[report.status]}. Results and coverage are available below.` : ""}
        </p>
        {error && <p role="alert" className="wa-error">{error}</p>}
      </form>
      <aside className="wa-scope" aria-labelledby="website-scope-heading">
        <h2 id="website-scope-heading" className="vn-section-title">Audit scope</h2>
        <dl>
          <div><dt>One request</dt><dd>Vulnora makes at most one read-only GET request to the URL you provide.</dd></div>
          <div><dt>No follow-up traffic</dt><dd>It does not follow redirects, crawl links, load other assets, submit forms or test exploits.</dd></div>
          <div><dt>Outside the report</dt><dd>Server-side code, account permissions and database policies cannot be verified from this page.</dd></div>
        </dl>
      </aside>
    </div>
    {report && <Results report={report} />}
  </div>;
}
