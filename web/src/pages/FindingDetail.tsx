import "../styles/repository.css";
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
import { LoadingState, ErrorState } from "../components/States";
import RiskAssessmentPanel from "../components/RiskAssessmentPanel";

/** Honest missing-value label (Phase 8 Milestone 4): a field the
 * backend did not return is shown as not available, never invented. */
function na(value: string | number | null | undefined): string {
  return value === null || value === undefined || value === "" ? "not available" : String(value);
}

/** Section heading: a hairline above it separates the sections —
 * no card, no tinted panel. The rhythm is the same on every
 * section of the page. */
function SectionTitle({ children, id }: { children: React.ReactNode; id?: string }) {
  return <h2 id={id} tabIndex={id ? -1 : undefined} className="vn-section-title !text-lg mt-8 pt-5 border-t border-line mb-3">{children}</h2>;
}

export default function FindingDetail() {
  const { aid, fid } = useParams<{ aid: string; fid: string }>();
  // Draft notes and open requests belong to one finding, even when the route
  // changes without unmounting the findings page.
  return <FindingReview key={`${aid}:${fid}`} aid={aid} fid={fid} />;
}

function FindingReview({ aid, fid }: { aid?: string; fid?: string }) {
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

  if (error) return <div className="vn-page"><Link className="vn-link" to={`/assessments/${aid}`}>← Assessment</Link><ErrorState message={`Could not load finding: ${error}`} /></div>;
  if (!f) return <div className="vn-page"><LoadingState label="Loading finding…" /></div>;
  const how = reachabilityFor(f);
  const isCanonical = !!f.canonical_id && f.canonical_id !== f.id;
  return (
    <div className="vn-page repo-workspace">
      <Link to={`/assessments/${aid}`} className="vn-link text-sm">← Assessment</Link>

      <header className="repo-finding-head vn-anim-in">
        <h1 className="vn-page-title">{f.title}</h1>
        <div className="flex gap-2 mt-3 flex-wrap items-center">
          <SeverityBadge severity={f.severity} />
          <ConfidenceBadge confidence={f.confidence} />
          <span className="text-xs text-ink-muted">provenance: {f.provenance} · status: {f.status}</span>
        </div>
      </header>

      <nav className="repo-jumps" aria-label="Finding sections">
        <a href="#finding-evidence">View evidence</a>
        <a href="#finding-asset">Affected location</a>
        <a href="#finding-source">Scanner details</a>
        <a href="#finding-remediation">Review remediation</a>
      </nav>

      {/* Two columns on desktop (main + supporting column); one
       * column on mobile, ordered title → risk → evidence →
       * remediation: the aside uses display:contents below the lg
       * breakpoint so its two panels become flex items of this
       * container and take their mobile order explicitly. */}
      <div className="flex flex-col gap-8 mt-6 lg:grid lg:grid-cols-[minmax(0,1fr)_360px] lg:gap-6 items-start">
        {/* ---- Main column ---- */}
        <div className="min-w-0 order-2 lg:order-1 vn-anim-in">
          {(isCanonical || f.resolved_from || (f.merged_from?.length ?? 0) > 0) && (
            <section className="border-t border-line pt-5 text-sm" aria-label="Canonical finding">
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

          {/* How to read this finding — plain text, not a coloured
           * box. Applicability / reachability / confidence live in
           * the risk assessment panel; repeating them here (the old
           * box even printed "Application applicability:
           * Applicability: …") added noise, not information. They
           * are shown here only when there is no risk assessment
           * to carry them (pre-Phase-7 records). */}
          <div className="mt-5 text-sm">
            <p className="text-ink-body">Severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available), not proof it is exploitable in this application.</p>
            {f.category === "dependency" && (
              <p className="text-ink-body mt-2">This is a dependency vulnerability with unproven reachability — not a confirmed exploitable vulnerability in this application.</p>
            )}
            {!f.risk && (
              <>
                <p className="text-ink-body mt-2">{how.applicability}</p>
                <p className="text-ink-body mt-1">{how.reachability}</p>
                <p className="text-ink-body mt-1">Confidence: {f.confidence} — confidence is about the evidence for the finding, not about exploitability.</p>
              </>
            )}
          </div>

          <p className="text-ink-body mt-5 text-[0.9375rem] leading-relaxed">{f.description || "not available"}</p>

          <SectionTitle>Lifecycle &amp; disposition</SectionTitle>
          <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
            <div><dt>Lifecycle</dt><dd>{na(f.lifecycle)}</dd></div>
            <div><dt>Disposition</dt><dd>{na(f.disposition ?? f.status)}</dd></div>
            <div><dt>First seen</dt><dd>{na(f.first_seen)}</dd></div>
            <div><dt>Last seen</dt><dd>{na(f.last_seen)}</dd></div>
          </dl>

          <SectionTitle id="finding-asset">Affected asset &amp; location</SectionTitle>
          <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
            <div><dt>Asset</dt><dd className="break-all">{na(f.asset)}</dd></div>
            <div><dt>Location</dt><dd className="break-all">{f.evidence.length > 0 ? f.evidence.map((e) => `${e.file}${e.line ? `:${e.line}` : ""}`).join(", ") : "not available"}</dd></div>
            <div><dt>Package</dt><dd>{f.package ? `${f.package}${f.installed_version ? ` ${f.installed_version}` : ""}` : "not available"}</dd></div>
            <div><dt>Fixed version</dt><dd>{na(f.fixed_version)}</dd></div>
          </dl>

          <SectionTitle id="finding-source">Scanner provenance</SectionTitle>
          <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
            <div><dt>Source scanner</dt><dd>{na(f.source_scanner)}</dd></div>
            <div><dt>Rule</dt><dd>{na(f.rule_id)}</dd></div>
            <div><dt>Provenance</dt><dd>{na(f.provenance)}</dd></div>
            <div><dt>Sources</dt><dd>{f.sources?.length ? f.sources.join(", ") : "not available"}</dd></div>
            <div><dt>Category</dt><dd>{f.category}</dd></div>
            <div><dt>CWE / CVE</dt><dd>{f.cwe ?? f.cve ?? "—"}</dd></div>
            <div><dt>OWASP</dt><dd>{f.owasp ?? "—"}</dd></div>
            {f.severity_disagreement && (
              <div className="col-span-2"><dt>Severity by source</dt><dd>{Object.entries(f.severities_by_source ?? {}).map(([s, v]) => `${s}: ${v}`).join(" · ") || "not available"} — sources disagree; the row shows the canonical severity.</dd></div>
            )}
          </dl>

          <SectionTitle>CVSS provenance</SectionTitle>
          {f.cvss_score != null || f.cvss_vector || Object.keys(f.cvss_by_authority ?? {}).length > 0 ? (
            <div className="text-sm space-y-1">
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

          <SectionTitle id="finding-evidence">Evidence</SectionTitle>
          <EvidenceViewer evidence={f.evidence} />

          <SectionTitle>Impact</SectionTitle>
          <p className="text-ink-body text-sm">{f.impact || "—"}</p>
        </div>

        {/* ---- Supporting column: sticky on desktop. On mobile
         * this wrapper is display:contents, so the risk panel
         * (order 1) reads right after the title and the
         * remediation panel (order 3) after the main column. ---- */}
        <aside className="contents lg:block lg:order-2 min-w-0 lg:sticky lg:top-24 lg:self-start lg:space-y-8 vn-anim-in">
          <RiskAssessmentPanel f={f} />
          <div id="finding-remediation" tabIndex={-1} className="repo-remediation order-3 min-w-0 w-full">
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
          </div>
        </aside>
      </div>
    </div>
  );
}
