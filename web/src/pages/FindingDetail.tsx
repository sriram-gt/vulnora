import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  api, Finding, RemediationState, RemediationStateError,
  allowedRemediationTransitions, reachabilityFor,
  remediationStateLabel,
} from "../api";
import { ConfidenceBadge, SeverityBadge } from "../components/SeverityBadge";
import EvidenceViewer from "../components/EvidenceViewer";
import RemediationPanel from "../components/RemediationPanel";
import RiskAssessmentPanel from "../components/RiskAssessmentPanel";

/** Honest missing-value label (Phase 8 Milestone 4): a field the
 * backend did not return is shown as not available, never invented. */
function na(value: string | number | null | undefined): string {
  return value === null || value === undefined || value === "" ? "not available" : String(value);
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <h2 className="vn-section-title !text-lg mt-8 mb-3 first:mt-0">{children}</h2>;
}

export default function FindingDetail() {
  const { aid, fid } = useParams<{ aid: string; fid: string }>();
  const [f, setF] = useState<Finding | null>(null);
  const [error, setError] = useState("");
  const [target, setTarget] = useState<RemediationState | "">("");
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<{ kind: "success" | "error"; text: string } | null>(null);

  useEffect(() => { if (aid && fid) api.finding(aid, fid).then(setF).catch((e) => setError(String(e))); }, [aid, fid]);

  // Default the state selector to the first transition allowed from
  // the current state; reset it whenever a re-fetch changes the state.
  const currentState = f?.remediation_state ?? "not_started";
  const allowed = allowedRemediationTransitions(currentState);
  useEffect(() => {
    if (f) setTarget(allowedRemediationTransitions(f.remediation_state ?? "not_started")[0] ?? "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [f?.remediation_state]);

  async function saveRemediationState() {
    if (!aid || !fid || !target || saving) return;
    setSaving(true);
    setSaveMsg(null);
    try {
      await api.updateRemediationState(aid, fid, target, note.trim() || undefined);
      // Re-fetch: the new state comes from the GET overlay, so a
      // successful update is proven by the server, not assumed.
      const fresh = await api.finding(aid, fid);
      setF(fresh);
      setNote("");
      setSaveMsg({ kind: "success", text: `Remediation state updated to ${remediationStateLabel(fresh.remediation_state ?? target)}.` });
    } catch (e) {
      if (e instanceof RemediationStateError) {
        const allowedText = e.allowed?.length
          ? ` Allowed from ${remediationStateLabel(e.current ?? currentState)}: ${e.allowed.map(remediationStateLabel).join(", ")}.`
          : "";
        setSaveMsg({ kind: "error", text: `Could not update remediation state (${e.status}): ${e.message}.${allowedText}` });
      } else {
        setSaveMsg({ kind: "error", text: `Could not update remediation state: ${String(e)}` });
      }
    } finally {
      setSaving(false);
    }
  }

  if (error) return <div className="vn-page text-danger">Could not load finding: {error}</div>;
  if (!f) return <div className="vn-page text-ink-muted">Loading finding…</div>;
  const how = reachabilityFor(f);
  const isCanonical = !!f.canonical_id && f.canonical_id !== f.id;
  return (
    <div className="vn-page">
      <Link to={`/assessments/${aid}`} className="vn-link text-sm">← Assessment</Link>

      <header className="mt-4 vn-anim-in">
        <h1 className="vn-page-title">{f.title}</h1>
        <div className="flex gap-2 mt-3 flex-wrap items-center">
          <SeverityBadge severity={f.severity} />
          <ConfidenceBadge confidence={f.confidence} />
          <span className="text-xs text-ink-muted">provenance: {f.provenance} · status: {f.status}</span>
        </div>
      </header>

      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_360px] gap-6 mt-6 items-start">
        {/* ---- Main column ---- */}
        <div className="min-w-0 vn-anim-in">
          {(isCanonical || f.resolved_from || (f.merged_from?.length ?? 0) > 0) && (
            <section className="vn-card text-sm" aria-label="Canonical finding">
              <p className="font-semibold text-ink">Canonical finding</p>
              {f.canonical_id && <p className="text-ink-body mt-1">Canonical id: <code className="vn-code">{f.canonical_id}</code></p>}
              {f.resolved_from && (
                <p className="text-ink-body mt-1">Opened via superseded id <code className="vn-code">{f.resolved_from}</code> — showing the canonical finding.</p>
              )}
              {(f.merged_from?.length ?? 0) > 0 && (
                <div className="mt-2">
                  <p className="text-ink-body">Grouped from {f.merged_from!.length} scanner finding{f.merged_from!.length === 1 ? "" : "s"}:</p>
                  <ul className="mt-1 space-y-1">
                    {f.merged_from!.map((m) => (
                      <li key={m.id} className="text-ink-muted text-xs">
                        <code className="vn-code">{m.id}</code>
                        {m.source_scanner ? ` · ${m.source_scanner}` : ""}{m.rule_id ? ` / ${m.rule_id}` : ""}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>
          )}

          <div className="vn-banner-warn mt-4 text-sm">
            <p className="font-semibold text-warn">How to read this finding</p>
            <ul className="text-ink-body mt-2 space-y-1 list-disc list-inside">
              <li><b>Dependency vulnerability:</b> {f.category === "dependency" ? "yes — the installed version is in the affected range." : "no — this is an application-code finding, not a dependency version."}</li>
              <li><b>Application applicability:</b> {how.applicability}</li>
              <li><b>Reachability:</b> {how.reachability}</li>
              <li><b>Confidence:</b> {f.confidence} — confidence is about the evidence for the finding, not about exploitability.</li>
            </ul>
            <p className="text-ink-body mt-2">Severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available), not proof it is exploitable in this application.</p>
            {f.category === "dependency" && (
              <p className="font-semibold text-warn mt-2">This is a dependency vulnerability with unproven reachability — not a confirmed exploitable vulnerability in this application.</p>
            )}
          </div>

          <p className="text-ink-body mt-5 text-[0.9375rem] leading-relaxed">{f.description || "not available"}</p>

          <SectionTitle>Lifecycle &amp; disposition</SectionTitle>
          <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm vn-card">
            <div><dt>Lifecycle</dt><dd>{na(f.lifecycle)}</dd></div>
            <div><dt>Disposition</dt><dd>{na(f.disposition ?? f.status)}</dd></div>
            <div><dt>First seen</dt><dd>{na(f.first_seen)}</dd></div>
            <div><dt>Last seen</dt><dd>{na(f.last_seen)}</dd></div>
          </dl>

          <SectionTitle>Affected asset &amp; location</SectionTitle>
          <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm vn-card">
            <div><dt>Asset</dt><dd className="break-all">{na(f.asset)}</dd></div>
            <div><dt>Location</dt><dd className="break-all">{f.evidence.length > 0 ? f.evidence.map((e) => `${e.file}${e.line ? `:${e.line}` : ""}`).join(", ") : "not available"}</dd></div>
            <div><dt>Package</dt><dd>{f.package ? `${f.package}${f.installed_version ? ` ${f.installed_version}` : ""}` : "not available"}</dd></div>
            <div><dt>Fixed version</dt><dd>{na(f.fixed_version)}</dd></div>
          </dl>

          <SectionTitle>Scanner provenance</SectionTitle>
          <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm vn-card">
            <div><dt>Source scanner</dt><dd>{na(f.source_scanner)}</dd></div>
            <div><dt>Rule</dt><dd>{na(f.rule_id)}</dd></div>
            <div><dt>Provenance</dt><dd>{na(f.provenance)}</dd></div>
            <div><dt>Sources</dt><dd>{f.sources?.length ? f.sources.join(", ") : "not available"}</dd></div>
            {f.severity_disagreement && (
              <div className="col-span-2"><dt>Severity by source</dt><dd>{Object.entries(f.severities_by_source ?? {}).map(([s, v]) => `${s}: ${v}`).join(" · ") || "not available"} — sources disagree; the row shows the canonical severity.</dd></div>
            )}
          </dl>

          <SectionTitle>CVSS provenance</SectionTitle>
          {f.cvss_score != null || f.cvss_vector || Object.keys(f.cvss_by_authority ?? {}).length > 0 ? (
            <div className="vn-card text-sm space-y-1">
              {Object.keys(f.cvss_by_authority ?? {}).length > 0 ? (
                Object.entries(f.cvss_by_authority!).sort(([a], [b]) => a.localeCompare(b)).map(([auth, e]) => (
                  <p key={auth} className="text-ink-body">
                    {auth}: {e.score != null ? e.score : "no numeric score"}
                    {e.version ? ` · CVSS ${e.version}` : ""}
                    {e.vector ? <code className="vn-code"> · {e.vector}</code> : ""}
                  </p>
                ))
              ) : (
                <p className="text-ink-body">Score: {f.cvss_score}{f.cvss_source ? ` (${f.cvss_source})` : ""}{f.cvss_version ? ` · CVSS ${f.cvss_version}` : ""}{f.cvss_vector ? <code className="vn-code"> · {f.cvss_vector}</code> : ""}</p>
              )}
              {f.nvd_score != null && <p className="text-ink-muted text-xs">NVD score: {f.nvd_score}</p>}
              {f.cvss_disagreement && (
                <p className="text-warn text-xs">CVSS disagreement: sources differ by {f.cvss_disagreement_amount} points — display severity follows the highest-authority score.</p>
              )}
            </div>
          ) : (
            <p className="text-ink-muted text-sm">No CVSS score recorded for this finding.</p>
          )}

          <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 mt-8 text-sm vn-card">
            <div><dt>Category</dt><dd>{f.category}</dd></div>
            <div><dt>Source</dt><dd>{f.source_scanner} / {f.rule_id}</dd></div>
            <div><dt>CWE / CVE</dt><dd>{f.cwe ?? f.cve ?? "—"}</dd></div>
            <div><dt>OWASP</dt><dd>{f.owasp ?? "—"}</dd></div>
            <div><dt>Asset</dt><dd className="break-all">{f.asset}</dd></div>
            <div><dt>First / last seen</dt><dd>{f.first_seen} / {f.last_seen}</dd></div>
          </dl>

          <SectionTitle>Evidence</SectionTitle>
          <EvidenceViewer evidence={f.evidence} />

          <SectionTitle>Impact</SectionTitle>
          <p className="text-ink-body text-sm">{f.impact || "—"}</p>
        </div>

        {/* ---- Secondary column: sticky on desktop ---- */}
        <aside className="min-w-0 space-y-6 lg:sticky lg:top-24 self-start vn-anim-in">
          <RiskAssessmentPanel f={f} />
          <RemediationPanel
            f={f}
            target={target}
            setTarget={setTarget}
            note={note}
            setNote={setNote}
            saving={saving}
            saveMsg={saveMsg}
            onSave={saveRemediationState}
          />
        </aside>
      </div>
    </div>
  );
}
