import type { Finding, RemediationDetail, RemediationState } from "../api";
import {
  allowedRemediationTransitions, isSafeOsvUrl, remediationStateLabel,
  remediationVerificationLabel,
} from "../api";

/** Fallback label for a suggested patch when the stored note is
 * missing. Same wording as the engine's UNTESTED_SNIPPET_NOTE
 * (cli/vulnora_cli/remediation.py) — a warning, never a promise. */
const UNTESTED_PATCH_NOTE =
  "Untested suggestion — it was not executed or tested against this " +
  "project. Review it carefully and apply it only after human review.";

function RemediationDetailView({ rem }: { rem: RemediationDetail }) {
  return (
    <div className="text-sm space-y-4">
      <div>
        <p className="font-semibold text-ink">{rem.title}</p>
        <p className="text-ink-muted text-xs mt-1">
          Type: {rem.type} · Verification: <b className="text-ink">{remediationVerificationLabel(rem.verification)}</b>
        </p>
      </div>
      <p className="text-ink-body">{rem.explanation}</p>
      <div>
        <p className="text-ink-muted text-xs">Why it applies to this project</p>
        <p className="text-ink-body mt-0.5">{rem.applicability}</p>
      </div>
      {(rem.affected_package || rem.affected_file) && (
        <dl className="vn-dl grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
          {rem.affected_package && (
            <div><dt>Package</dt><dd>{rem.affected_package}</dd></div>
          )}
          {rem.affected_file && (
            <div><dt>File</dt><dd className="break-all">{rem.affected_file}{rem.affected_line ? `:${rem.affected_line}` : ""}</dd></div>
          )}
          {rem.installed_version && (
            <div><dt>Installed version</dt><dd>{rem.installed_version}</dd></div>
          )}
          {rem.recommended_fixed_version && (
            <div><dt>Recommended fixed version</dt><dd className="text-ok-bright">{rem.recommended_fixed_version}</dd></div>
          )}
          {(rem.alternative_fixed_versions?.length ?? 0) > 0 && (
            <div><dt>Alternative fixed versions</dt><dd>{rem.alternative_fixed_versions!.join(", ")}</dd></div>
          )}
          {rem.version_constraints && (
            <div><dt>Declared constraint</dt><dd className="break-all">{rem.version_constraints}</dd></div>
          )}
          {rem.constraint_status && (
            <div><dt>Constraint status</dt><dd>{rem.constraint_status}</dd></div>
          )}
        </dl>
      )}
      {rem.suggested_patch && (
        <div>
          <p className="text-ink-muted text-xs">Suggested patch</p>
          <p className="text-warn text-xs mt-1">{rem.suggested_patch_note || UNTESTED_PATCH_NOTE}</p>
          <pre className="whitespace-pre-wrap break-all rounded-md bg-abyss px-3 py-2 text-ink-body mt-2 text-xs overflow-x-auto">{rem.suggested_patch}</pre>
        </div>
      )}
      {(rem.provenance?.length ?? 0) > 0 && (
        <div>
          <p className="text-ink-muted text-xs">Provenance</p>
          <ul className="mt-1 divide-y divide-line border-b border-line">
            {rem.provenance!.map((p, i) => (
              <li key={i} className="py-3 first:pt-1">
                <p><b>{p.source}</b>{p.advisory_id ? ` — ${p.advisory_id}` : ""}</p>
                {p.reference && <p className="text-ink-muted">{p.reference}</p>}
                {p.version_info && <p className="text-ink-muted">{p.version_info}</p>}
                {p.url && (
                  <p className="break-all">
                    {isSafeOsvUrl(p.url) ? (
                      <a href={p.url} target="_blank" rel="noreferrer" className="vn-link">{p.url}</a>
                    ) : (
                      <span className="text-ink-muted">{p.url}</span>
                    )}
                  </p>
                )}
                <p className="text-ink-muted text-xs mt-1">
                  Checked {p.verified_at}
                  {p.registry_checked ? ` · registry: ${p.registry_exists === true ? "version exists" : p.registry_exists === false ? "version does not exist" : "unknown"}` : ""}
                </p>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-ink-muted text-xs">Verified at {rem.verified_at}</p>
      {(rem.limitations?.length ?? 0) > 0 && (
        <div>
          <p className="text-ink-muted text-xs">Limitations</p>
          <ul className="text-ink-body mt-1 space-y-1 list-disc list-inside">
            {rem.limitations!.map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        </div>
      )}
      {(rem.sources?.length ?? 0) > 0 && (
        <p className="text-ink-muted text-xs">Sources: {rem.sources!.join(", ")}</p>
      )}
    </div>
  );
}

/** Remediation panel (Phase 10 quality correction): a flat
 * section in the supporting column — no card, no nested inset
 * card per provenance entry, no coloured box per property. The
 * hierarchy is the engineering workflow: recommended fix,
 * verification status, version info, constraints, suggested
 * patch, provenance, then the remediation-state controls. The
 * save flow (PATCH + server re-fetch) is owned by the FindingDetail
 * page; this panel only renders the controls it is given. On
 * mobile this panel reads after the main column (order 3 in the
 * FindingDetail flex layout). */
export default function RemediationPanel({
  f,
  target,
  setTarget,
  note,
  setNote,
  saving,
  saveMsg,
  onSave,
}: {
  f: Finding;
  target: RemediationState | "";
  setTarget: (s: RemediationState) => void;
  note: string;
  setNote: (s: string) => void;
  saving: boolean;
  saveMsg: { kind: "success" | "error"; text: string } | null;
  onSave: () => void;
}) {
  const rem = f.remediation_detail ?? null;
  const currentState = f.remediation_state ?? "not_started";
  const allowed = allowedRemediationTransitions(currentState);
  return (
    <section className="order-3 lg:order-none border-t border-line pt-6 lg:border-t-0 lg:pt-0" aria-label="Remediation">
      <h2 className="vn-section-title !text-lg">Recommended remediation</h2>
      <div className="mt-3">
        {rem ? (
          <RemediationDetailView rem={rem} />
        ) : (
          <div>
            <p className="text-ink-body text-sm">{f.remediation || "—"}</p>
            <p className="text-ink-muted text-xs mt-2">This assessment predates structured remediation — only the original scanner guidance is shown above.</p>
          </div>
        )}
      </div>

      <div className="border-t border-line mt-5 pt-4 text-sm">
        <h3 className="font-semibold text-ink">Remediation state</h3>
        <p className="text-ink-body mt-1">
          Current state: <b>{remediationStateLabel(currentState)}</b>
          {f.remediation_state_updated_at ? ` · updated ${f.remediation_state_updated_at}` : " · never updated"}
        </p>
        {f.projection_stale && (
          <p className="text-warn text-xs mt-1">Warning: the stored projection may be stale — the state shown could lag the authoritative record.</p>
        )}
        <div className="flex flex-wrap gap-2 mt-3 items-center">
          <label htmlFor="remediation-target" className="text-ink-muted">Move to</label>
          <select
            id="remediation-target"
            value={target}
            onChange={(e) => setTarget(e.target.value as RemediationState)}
            disabled={saving || allowed.length === 0}
            className="vn-field"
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
            className="vn-field flex-1 min-w-40"
          />
          <button
            type="button"
            onClick={onSave}
            disabled={saving || !target}
            className="vn-btn vn-btn-primary"
          >
            {saving ? "Saving…" : "Save state"}
          </button>
        </div>
        {saveMsg && (
          <p className={`mt-3 text-sm ${saveMsg.kind === "success" ? "text-ok-bright" : "text-danger"}`}>{saveMsg.text}</p>
        )}
        <div className="mt-4">
          <p className="text-ink-muted text-xs">Remediation history</p>
          {(f.remediation_state_history?.length ?? 0) === 0 ? (
            <p className="text-ink-muted text-xs mt-1">No remediation-state changes recorded — the state has never been changed.</p>
          ) : (
            <ul className="mt-1 space-y-1 text-xs text-ink-body">
              {f.remediation_state_history!.map((ev, i) => (
                <li key={i}>
                  {remediationStateLabel(ev.from_state)} → <b>{remediationStateLabel(ev.to_state)}</b>
                  {` · ${ev.at}`}{ev.reason ? ` · ${ev.reason}` : ""}
                  {ev.note ? ` · “${ev.note}”` : ""}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      <p className="text-xs text-ink-muted mt-4">Remediation is guidance only — Vulnora never modifies your code automatically.</p>
    </section>
  );
}
