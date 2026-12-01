import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  api, Finding, RemediationDetail, RemediationState, RemediationStateError,
  allowedRemediationTransitions, isSafeOsvUrl, reachabilityFor,
  remediationStateLabel, remediationVerificationLabel,
} from "../api";
import { ConfidenceBadge, SeverityBadge } from "../components/SeverityBadge";

/** Fallback label for a suggested patch when the stored note is
 * missing. Same wording as the engine's UNTESTED_SNIPPET_NOTE
 * (cli/vulnora_cli/remediation.py) — a warning, never a promise. */
const UNTESTED_PATCH_NOTE =
  "Untested suggestion — it was not executed or tested against this " +
  "project. Review it carefully and apply it only after human review.";

function RemediationDetailView({ rem }: { rem: RemediationDetail }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 mt-2 text-sm space-y-4">
      <div>
        <p className="font-semibold text-slate-100">{rem.title}</p>
        <p className="text-slate-400 text-xs mt-1">
          Type: {rem.type} · Verification: <b className="text-slate-200">{remediationVerificationLabel(rem.verification)}</b>
        </p>
      </div>
      <p className="text-slate-300">{rem.explanation}</p>
      <div>
        <p className="text-slate-500 text-xs">Why it applies to this project</p>
        <p className="text-slate-300 mt-0.5">{rem.applicability}</p>
      </div>
      {(rem.affected_package || rem.affected_file) && (
        <dl className="grid grid-cols-2 gap-3 text-sm">
          {rem.affected_package && (
            <div><dt className="text-slate-500">Package</dt><dd>{rem.affected_package}</dd></div>
          )}
          {rem.affected_file && (
            <div><dt className="text-slate-500">File</dt><dd className="break-all">{rem.affected_file}{rem.affected_line ? `:${rem.affected_line}` : ""}</dd></div>
          )}
          {rem.installed_version && (
            <div><dt className="text-slate-500">Installed version</dt><dd>{rem.installed_version}</dd></div>
          )}
          {rem.recommended_fixed_version && (
            <div><dt className="text-slate-500">Recommended fixed version</dt><dd className="text-emerald-300">{rem.recommended_fixed_version}</dd></div>
          )}
          {(rem.alternative_fixed_versions?.length ?? 0) > 0 && (
            <div><dt className="text-slate-500">Alternative fixed versions</dt><dd>{rem.alternative_fixed_versions!.join(", ")}</dd></div>
          )}
          {rem.version_constraints && (
            <div><dt className="text-slate-500">Declared constraint</dt><dd className="break-all">{rem.version_constraints}</dd></div>
          )}
          {rem.constraint_status && (
            <div><dt className="text-slate-500">Constraint status</dt><dd>{rem.constraint_status}</dd></div>
          )}
        </dl>
      )}
      {rem.suggested_patch && (
        <div>
          <p className="text-slate-500 text-xs">Suggested patch</p>
          <p className="text-amber-300 text-xs mt-1">{rem.suggested_patch_note || UNTESTED_PATCH_NOTE}</p>
          <pre className="whitespace-pre-wrap break-all rounded-lg border border-slate-800 bg-slate-950 p-3 text-slate-300 mt-2 text-xs overflow-x-auto">{rem.suggested_patch}</pre>
        </div>
      )}
      {(rem.provenance?.length ?? 0) > 0 && (
        <div>
          <p className="text-slate-500 text-xs">Provenance</p>
          <ul className="mt-1 space-y-2">
            {rem.provenance!.map((p, i) => (
              <li key={i} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <p><b>{p.source}</b>{p.advisory_id ? ` — ${p.advisory_id}` : ""}</p>
                {p.reference && <p className="text-slate-400">{p.reference}</p>}
                {p.version_info && <p className="text-slate-400">{p.version_info}</p>}
                {p.url && (
                  <p className="break-all">
                    {isSafeOsvUrl(p.url) ? (
                      <a href={p.url} target="_blank" rel="noreferrer" className="text-sky-400 hover:underline">{p.url}</a>
                    ) : (
                      <span className="text-slate-400">{p.url}</span>
                    )}
                  </p>
                )}
                <p className="text-slate-500 text-xs mt-1">
                  Checked {p.verified_at}
                  {p.registry_checked ? ` · registry: ${p.registry_exists === true ? "version exists" : p.registry_exists === false ? "version does not exist" : "unknown"}` : ""}
                </p>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-slate-500 text-xs">Verified at {rem.verified_at}</p>
      {(rem.limitations?.length ?? 0) > 0 && (
        <div>
          <p className="text-slate-500 text-xs">Limitations</p>
          <ul className="text-slate-300 mt-1 space-y-1 list-disc list-inside">
            {rem.limitations!.map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        </div>
      )}
      {(rem.sources?.length ?? 0) > 0 && (
        <p className="text-slate-500 text-xs">Sources: {rem.sources!.join(", ")}</p>
      )}
    </div>
  );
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

  if (error) return <div className="p-8 text-red-400">Could not load finding: {error}</div>;
  if (!f) return <div className="p-8 text-slate-400">Loading finding…</div>;
  const how = reachabilityFor(f);
  const rem = f.remediation_detail ?? null;
  const isCanonical = !!f.canonical_id && f.canonical_id !== f.id;
  return (
    <div className="p-8 max-w-4xl mx-auto">
      <Link to={`/assessments/${aid}`} className="text-sky-400 text-sm hover:underline">← Assessment</Link>
      <h1 className="text-2xl font-bold mt-2">{f.title}</h1>
      <div className="flex gap-2 mt-2 flex-wrap"><SeverityBadge severity={f.severity} /><ConfidenceBadge confidence={f.confidence} />
        <span className="text-xs text-slate-400 self-center">provenance: {f.provenance} · status: {f.status}</span></div>
      {(isCanonical || f.resolved_from || (f.merged_from?.length ?? 0) > 0) && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 mt-4 text-sm">
          <p className="font-semibold text-slate-100">Canonical finding</p>
          {isCanonical && <p className="text-slate-300 mt-1">Canonical id: <code className="text-sky-300 break-all">{f.canonical_id}</code></p>}
          {f.resolved_from && (
            <p className="text-slate-300 mt-1">Opened via superseded id <code className="text-sky-300 break-all">{f.resolved_from}</code> — showing the canonical finding.</p>
          )}
          {(f.merged_from?.length ?? 0) > 0 && (
            <div className="mt-2">
              <p className="text-slate-300">Grouped from {f.merged_from!.length} scanner finding{f.merged_from!.length === 1 ? "" : "s"}:</p>
              <ul className="mt-1 space-y-1">
                {f.merged_from!.map((m) => (
                  <li key={m.id} className="text-slate-400 text-xs">
                    <code className="text-sky-300 break-all">{m.id}</code>
                    {m.source_scanner ? ` · ${m.source_scanner}` : ""}{m.rule_id ? ` / ${m.rule_id}` : ""}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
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
      <h2 className="font-semibold mt-6 mb-2">Risk assessment</h2>
      {f.risk ? (
        <div className="rounded-xl border border-violet-800 bg-violet-950/30 p-4 text-sm space-y-2">
          <p className="text-slate-100">
            Risk: <b>{f.risk.score} ({f.risk.band})</b>
            <span className="text-slate-400"> — severity {f.severity} is shown separately and is unchanged by risk.</span>
          </p>
          <dl className="grid grid-cols-2 gap-3">
            <div><dt className="text-slate-500">Applicability</dt><dd className="text-slate-200">{f.risk.applicability.status}{f.risk.applicability.explanation ? ` — ${f.risk.applicability.explanation}` : ""}</dd></div>
            <div><dt className="text-slate-500">Reachability</dt><dd className="text-slate-200">{f.risk.reachability.status}{f.risk.reachability.method ? ` (${f.risk.reachability.method})` : ""}{f.risk.reachability.explanation ? ` — ${f.risk.reachability.explanation}` : ""}</dd></div>
            <div><dt className="text-slate-500">Confidence</dt><dd className="text-slate-200">{f.risk.confidence.level}{f.risk.confidence.note ? ` — ${f.risk.confidence.note}` : ""}</dd></div>
            <div><dt className="text-slate-500">Exposure</dt><dd className="text-slate-200">{f.risk.exposure.level}{f.risk.exposure.explanation ? ` — ${f.risk.exposure.explanation}` : ""}</dd></div>
          </dl>
          {f.risk.explanation && <p className="text-slate-300">{f.risk.explanation}</p>}
          {(f.risk.limitations?.length ?? 0) > 0 && (
            <ul className="list-disc list-inside text-slate-400 text-xs space-y-1">
              {f.risk.limitations!.map((l, i) => <li key={i}>Limitation: {l}</li>)}
            </ul>
          )}
          {f.risk.coverage_limited && <p className="text-amber-300 text-xs">Partial scan — coverage was limited; corroboration from the failed scanners is unavailable, so risk may be up to 5 points lower than on a full-coverage scan. Severity, applicability, reachability and exposure are unaffected.</p>}
          <p className="text-slate-500 text-xs">Risk model: {f.risk.model_version}{f.risk.computed_at ? ` · assessed ${f.risk.computed_at}` : ""}. A low or unknown risk is never a claim that this finding is safe or not exploitable.</p>
        </div>
      ) : (
        <p className="text-slate-400 text-sm">Risk not assessed — this assessment predates the Phase 7 risk engine. Severity above is the vulnerability&rsquo;s severity, not a risk score.</p>
      )}
      <h2 className="font-semibold mt-6 mb-2">CVSS provenance</h2>
      {f.cvss_score != null || f.cvss_vector || Object.keys(f.cvss_by_authority ?? {}).length > 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-sm space-y-1">
          {Object.keys(f.cvss_by_authority ?? {}).length > 0 ? (
            Object.entries(f.cvss_by_authority!).sort(([a], [b]) => a.localeCompare(b)).map(([auth, e]) => (
              <p key={auth} className="text-slate-300">
                {auth}: {e.score != null ? e.score : "no numeric score"}
                {e.version ? ` · CVSS ${e.version}` : ""}
                {e.vector ? <code className="text-sky-300 break-all"> · {e.vector}</code> : ""}
              </p>
            ))
          ) : (
            <p className="text-slate-300">Score: {f.cvss_score}{f.cvss_source ? ` (${f.cvss_source})` : ""}{f.cvss_version ? ` · CVSS ${f.cvss_version}` : ""}{f.cvss_vector ? <code className="text-sky-300 break-all"> · {f.cvss_vector}</code> : ""}</p>
          )}
          {f.nvd_score != null && <p className="text-slate-400 text-xs">NVD score: {f.nvd_score}</p>}
          {f.cvss_disagreement && (
            <p className="text-amber-300 text-xs">CVSS disagreement: sources differ by {f.cvss_disagreement_amount} points — display severity follows the highest-authority score.</p>
          )}
        </div>
      ) : (
        <p className="text-slate-400 text-sm">No CVSS score recorded for this finding.</p>
      )}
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

      <h2 className="font-semibold mt-6 mb-2">Recommended remediation</h2>
      {rem ? (
        <RemediationDetailView rem={rem} />
      ) : (
        <div>
          <p className="text-slate-300 text-sm">{f.remediation || "—"}</p>
          <p className="text-slate-500 text-xs mt-2">This assessment predates structured remediation — only the original scanner guidance is shown above.</p>
        </div>
      )}

      <h2 className="font-semibold mt-6 mb-2">Remediation state</h2>
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-sm">
        <p className="text-slate-300">
          Current state: <b>{remediationStateLabel(currentState)}</b>
          {f.remediation_state_updated_at ? ` · updated ${f.remediation_state_updated_at}` : " · never updated"}
        </p>
        {f.projection_stale && (
          <p className="text-amber-300 text-xs mt-1">Warning: the stored projection may be stale — the state shown could lag the authoritative record.</p>
        )}
        <div className="flex flex-wrap gap-2 mt-3 items-center">
          <label htmlFor="remediation-target" className="text-slate-400">Move to</label>
          <select
            id="remediation-target"
            value={target}
            onChange={(e) => setTarget(e.target.value as RemediationState)}
            disabled={saving || allowed.length === 0}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
          >
            {allowed.map((s) => (
              <option key={s} value={s}>{remediationStateLabel(s)}</option>
            ))}
          </select>
          <input
            type="text"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Optional note"
            disabled={saving}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200 flex-1 min-w-40"
          />
          <button
            type="button"
            onClick={saveRemediationState}
            disabled={saving || !target}
            className="rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 px-3 py-1.5 text-white font-semibold"
          >
            {saving ? "Saving…" : "Save state"}
          </button>
        </div>
        {saveMsg && (
          <p className={`mt-3 text-sm ${saveMsg.kind === "success" ? "text-emerald-300" : "text-red-400"}`}>{saveMsg.text}</p>
        )}
      </div>
      <p className="text-xs text-slate-500 mt-6">Remediation is guidance only — Vulnora never modifies your code automatically.</p>
    </div>
  );
}
