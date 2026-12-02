"""Local HTML + JSON report — generated from a stored assessment only."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .privacy import _is_safe_provenance_url, redact_finding_dict
from .remediation import UNTESTED_SNIPPET_NOTE
from .risk import RISK_MODEL_VERSION as _RISK_MODEL_LABEL

# Phase 5 Stage 8 (PD-12, §4.4a): presentation-only evidence limit.
# The stored finding / assessment JSON always carries the complete
# evidence union; only this rendering shows the first N excerpts and
# collapses the rest behind a plain <details> expand control.
_EVIDENCE_SHOWN = 10


def _excerpt_line(e: dict) -> str:
    """One evidence excerpt, labelled with its source rule (per-source
    evidence, PD-12) and flagged when carried forward from history
    rather than observed this scan (PD-13)."""
    rule = e.get("scanner_rule_id") or ""
    rule = f" [{html.escape(rule)}]" if rule else ""
    carried = ""
    if e.get("observed_this_scan") is False:
        carried = " <i>(carried forward — not observed this scan)</i>"
    return (f"<code>{html.escape(e.get('file', ''))}:{e.get('line') or ''}</code>"
            f"{rule} {html.escape(e.get('excerpt', ''))}{carried}")


def _evidence_html(evidence: list) -> str:
    """First 10 excerpts inline; the rest inside a plain <details>
    expand control naming the total count. No JavaScript, no
    truncation of the stored data — this is display only."""
    shown = evidence[:_EVIDENCE_SHOWN]
    rest = evidence[_EVIDENCE_SHOWN:]
    out = "<br>".join(_excerpt_line(e) for e in shown)
    if rest:
        out += ("<details><summary>Show all "
                f"{len(evidence)} excerpts</summary>"
                + "<br>".join(_excerpt_line(e) for e in rest)
                + "</details>")
    return out


def _finding_notes(f: dict, groups_by_id: dict) -> str:
    """Phase 5 notes for one finding row: merged-source summary,
    severity disagreement, group membership, unresolved credential
    identity. Display only — nothing here changes stored data."""
    notes = []
    merged_from = f.get("merged_from") or []
    rules = f.get("contributing_rule_ids") or []
    if merged_from or rules:
        rules_text = ", ".join(html.escape(r) for r in rules)
        notes.append(f"Merged from {len(merged_from)} finding(s)"
                     + (f" — contributing rules: {rules_text}" if rules_text else "")
                     + ".")
    if f.get("severity_disagreement"):
        by_source = f.get("severities_by_source") or {}
        parts = ", ".join(f"{html.escape(k)}={html.escape(v)}"
                          for k, v in sorted(by_source.items()))
        notes.append(f"Severity disagreement ({parts}) — display "
                     "severity is the highest reported.")
    group_id = f.get("group_id")
    if group_id and group_id in groups_by_id:
        notes.append(f"Grouped: {html.escape(groups_by_id[group_id]['title'])}"
                     " — grouped, not merged; keeps its own severity "
                     "and disposition.")
    # A secret finding whose credential could not be resolved to an
    # identity token was deliberately NOT merged on key-name alone
    # (PD-11/§4.10): it may be a different credential sharing the key
    # name. Non-secret findings also carry no token — they are not
    # credential findings and get no note.
    if f.get("category") == "secret" and not f.get("credential_token"):
        notes.append("Credential identity unresolved — not merged with "
                     "other findings sharing this key name.")
    return "".join(f"<p><i>{n}</i></p>" for n in notes)


def _groups_html(assessment: dict) -> str:
    """Finding groups (PD-2b, §4.3): members listed, not merged.
    Groups never change summary.total; members keep their own
    severity/disposition/lifecycle."""
    groups = assessment.get("finding_groups") or []
    if not groups:
        return ""
    by_id = {f["id"]: f for f in assessment.get("findings", [])}
    parts = ["<h2>Finding groups</h2>"
             "<p>Groups link related findings without merging them. "
             "Grouped findings keep their own severity and disposition "
             "and still count individually in the total above.</p>"]
    for g in groups:
        members = "".join(
            f"<li>{html.escape(by_id[mid]['severity'])} — "
            f"{html.escape(by_id[mid]['title'])}"
            f" ({html.escape(by_id[mid].get('rule_id', ''))})</li>"
            if mid in by_id else
            f"<li>{html.escape(mid)}</li>"
            for mid in g.get("member_ids", []))
        parts.append(
            f"<h3>{html.escape(g.get('title', ''))}</h3>"
            f"<p>{html.escape(g.get('kind', ''))} · "
            f"{html.escape(g.get('key', ''))} · "
            f"{len(g.get('member_ids', []))} members</p>"
            f"<ul>{members}</ul>")
    return "".join(parts)


# Phase 6 Stage 8: verification is distinguished in WORDS, not just
# styling — the label is plain text ("Verification: verified" vs
# "Verification: unverified — ..."), so a reader who cannot see colour
# still gets the distinction. The second element is the reason shown
# after the label.
_VERIFICATION_TEXT = {
    "verified": (
        "verified",
        "Verified recommendation — the fixed version is recorded in "
        "advisory data, cross-checked across sources, and confirmed "
        "against this project's lockfile."),
    "partially_verified": (
        "partially verified",
        "Partially verified recommendation — some verification "
        "conditions could not be confirmed; see the limitations below."),
    "unverified": (
        "unverified",
        "Unverified suggestion — applicability to this project is "
        "unconfirmed; treat it as a starting point, not a confirmed fix."),
    "no_known_fix": (
        "no known fix",
        "No known fix — no fixed version is recorded in any "
        "authoritative source present in this scan."),
    "not_applicable": (
        "not applicable",
        "Not applicable — this finding needs no fix."),
}


def _provenance_html(provenance: list) -> str:
    """External source provenance: source name, advisory id, URL as a
    real link ONLY when it passes the osv.dev advisory allowlist
    (privacy._is_safe_provenance_url — the same grammar the engine
    builds URLs from). Any other URL is rendered as plain escaped
    text, never as a link, so a crafted provenance entry cannot smuggle
    a javascript: or phishing href into the report. Verification
    timestamp and version info are shown escaped."""
    if not provenance:
        return ""
    items = []
    for p in provenance:
        bits = [f"Source: {html.escape(p.get('source') or '')}"]
        if p.get("advisory_id"):
            bits.append(f"advisory {html.escape(p['advisory_id'])}")
        url = p.get("url")
        if url:
            if _is_safe_provenance_url(url):
                # The allowlist grammar admits only
                # https://osv.dev/vulnerability/<CVE|GHSA id>, so the URL
                # cannot break out of the href attribute.
                bits.append(f'<a href="{url}">{html.escape(url)}</a>')
            else:
                bits.append(html.escape(url))
        if p.get("reference"):
            bits.append(html.escape(p["reference"]))
        if p.get("version_info"):
            bits.append(html.escape(p["version_info"]))
        if p.get("registry_checked"):
            exists = p.get("registry_exists")
            bits.append("registry: version exists" if exists is True else
                        "registry: version does not exist" if exists is False else
                        "registry: existence unknown")
        if p.get("verified_at"):
            bits.append(f"verified at {html.escape(p['verified_at'])}")
        items.append("<li>" + " — ".join(bits) + "</li>")
    return ("<p><b>Sources consulted:</b></p><ul>"
            + "".join(items) + "</ul>")


def _remediation_html(f: dict) -> str:
    """Structured remediation (Phase 6 Stage 8), when the finding
    carries one: recommended fix, verification state in words,
    versions / constraint, provenance links, suggested patch, and
    limitations. Display only — nothing here changes stored data.

    Security: EVERYTHING from the remediation is passed through
    html.escape before rendering — titles, explanations, snippets,
    provenance references, limitations. The only unescaped HTML is
    this function's own fixed markup and <a href> links built from
    allowlisted advisory URLs (see _provenance_html)."""
    rem = f.get("remediation_detail") or {}
    if not rem:
        return ""
    verification = str(rem.get("verification") or "")
    if "." in verification:  # tolerate an enum repr, not just a string
        verification = verification.rsplit(".", 1)[-1]
    label, reason = _VERIFICATION_TEXT.get(
        verification,
        (verification or "unknown", "Verification state not recorded."))
    parts = ['<div class="remediation">']
    parts.append(f"<p><b>Structured remediation:</b> "
                 f"{html.escape(rem.get('title') or '')}</p>")
    parts.append(f"<p><b>Verification: {html.escape(label)}</b> — "
                 f"{html.escape(reason)}</p>")
    if rem.get("explanation"):
        parts.append(f"<p>{html.escape(rem['explanation'])}</p>")
    if rem.get("applicability"):
        parts.append(f"<p><b>Why this applies to this project:</b> "
                     f"{html.escape(rem['applicability'])}</p>")
    if rem.get("affected_package"):
        parts.append(f"<p>Affected package: "
                     f"<code>{html.escape(rem['affected_package'])}</code></p>")
    if rem.get("affected_file"):
        loc = rem["affected_file"]
        if rem.get("affected_line") is not None:
            loc = f"{loc}:{rem['affected_line']}"
        parts.append(f"<p>Affected: <code>{html.escape(loc)}</code></p>")
    if rem.get("installed_version"):
        parts.append(f"<p>Installed version: "
                     f"<code>{html.escape(str(rem['installed_version']))}</code></p>")
    if rem.get("recommended_fixed_version"):
        parts.append(f"<p>Recommended fixed version: "
                     f"<code>{html.escape(str(rem['recommended_fixed_version']))}</code></p>")
    elif verification == "no_known_fix":
        parts.append("<p><b>No known fixed version.</b> No fixed version "
                     "for this finding is recorded in any authoritative "
                     "source present in this scan; monitor the advisory "
                     "and consider mitigating the exposure until a fix is "
                     "published.</p>")
    alternatives = rem.get("alternative_fixed_versions") or []
    if alternatives:
        parts.append("<p>Alternative fixed versions: "
                     + ", ".join(f"<code>{html.escape(str(v))}</code>"
                                 for v in alternatives) + "</p>")
    if rem.get("version_constraints"):
        constraint = (f"<p>Declared constraint: "
                      f"<code>{html.escape(rem['version_constraints'])}</code>")
        if rem.get("constraint_status"):
            constraint += (f" — constraint status: "
                           f"{html.escape(rem['constraint_status'])}")
        parts.append(constraint + "</p>")
    if rem.get("suggested_patch"):
        note = rem.get("suggested_patch_note") or UNTESTED_SNIPPET_NOTE
        parts.append(f"<p><b>Suggested patch:</b> {html.escape(note)}</p>"
                     f"<pre>{html.escape(rem['suggested_patch'])}</pre>")
    parts.append(_provenance_html(rem.get("provenance") or []))
    for lim in rem.get("limitations") or []:
        parts.append(f"<p><i>Limitation: {html.escape(lim)}</i></p>")
    # Remediation state is owned by another Stage 8 workstream; read
    # defensively — absent means the finding has not been worked on.
    state = f.get("remediation_state") or "not started"
    parts.append(f"<p>Remediation state: {html.escape(str(state))}</p>")
    if rem.get("verified_at"):
        parts.append(f"<p>Remediation verified at: "
                     f"{html.escape(rem['verified_at'])}</p>")
    parts.append("</div>")
    return "".join(parts)


def _risk_html(f: dict) -> str:
    """Structured risk (Phase 7), when the finding carries one: score
    + band (kept separate from severity — a critical severity with a
    lower risk is shown as both, never collapsed), applicability,
    reachability, confidence, exposure, the explanation, and any
    limitations. Display only — nothing here changes stored data.
    Findings from pre-Phase-7 assessments carry no risk and show the
    honest fallback instead of a fabricated score."""
    risk = f.get("risk") or {}
    if not risk:
        return ("<p><i>Risk not assessed — this assessment predates the "
                "Phase 7 risk engine. Severity above is the "
                "vulnerability's severity, not a risk score.</i></p>")
    app = risk.get("applicability") or {}
    reach = risk.get("reachability") or {}
    conf = risk.get("confidence") or {}
    expo = risk.get("exposure") or {}
    parts = ['<div class="risk">']
    parts.append(f"<p><b>Risk: {html.escape(str(risk.get('score', '')))} "
                 f"({html.escape(str(risk.get('band', '')))})</b> — "
                 f"severity {html.escape(f.get('severity', ''))} is shown "
                 f"separately and is unchanged by risk.</p>")
    parts.append(f"<p>Applicability: <b>{html.escape(str(app.get('status', '')))}</b>"
                 + (f" — {html.escape(app['explanation'])}" if app.get("explanation") else "")
                 + "</p>")
    parts.append(f"<p>Reachability: <b>{html.escape(str(reach.get('status', '')))}</b>"
                 + (f" ({html.escape(reach['method'])})" if reach.get("method") else "")
                 + (f" — {html.escape(reach['explanation'])}" if reach.get("explanation") else "")
                 + "</p>")
    parts.append(f"<p>Confidence: <b>{html.escape(str(conf.get('level', '')))}</b>"
                 + (f" — {html.escape(conf['note'])}" if conf.get("note") else "")
                 + "</p>")
    parts.append(f"<p>Exposure: <b>{html.escape(str(expo.get('level', '')))}</b>"
                 + (f" — {html.escape(expo['explanation'])}" if expo.get("explanation") else "")
                 + "</p>")
    if risk.get("explanation"):
        parts.append(f"<p>{html.escape(risk['explanation'])}</p>")
    for lim in risk.get("limitations") or []:
        parts.append(f"<p><i>Limitation: {html.escape(lim)}</i></p>")
    if risk.get("coverage_limited"):
        parts.append("<p><i>Partial scan — coverage was limited; "
                     "corroboration from the failed scanners is "
                     "unavailable, so risk may be up to 5 points lower "
                     "than on a full-coverage scan. Severity, "
                     "applicability, reachability and exposure are "
                     "unaffected.</i></p>")
    parts.append(f"<p>Risk model: {html.escape(str(risk.get('model_version', '')))}"
                 + (f" · assessed {html.escape(risk['computed_at'])}" if risk.get("computed_at") else "")
                 + "</p>")
    parts.append("</div>")
    return "".join(parts)


def _cvss_html(f: dict) -> str:
    """CVSS provenance (Phase 7): per-authority scores with versions
    and vectors, plus the structured disagreement flag. A finding with
    no numeric CVSS says so — a missing score is unavailable, never
    invented."""
    by_auth = f.get("cvss_by_authority") or {}
    if not by_auth and f.get("cvss_score") is None and not f.get("cvss_vector"):
        return "<p><i>No CVSS score recorded for this finding.</i></p>"
    items = []
    for auth in sorted(by_auth):
        entry = by_auth[auth] or {}
        score = entry.get("score")
        bits = [f"{html.escape(auth)}: "
                + (f"{score}" if score is not None else "no numeric score")]
        if entry.get("version"):
            bits.append(f"CVSS {html.escape(str(entry['version']))}")
        if entry.get("vector"):
            bits.append(f"<code>{html.escape(entry['vector'])}</code>")
        items.append("<li>" + " · ".join(bits) + "</li>")
    out = "<p><b>CVSS provenance:</b></p><ul>" + "".join(items) + "</ul>"
    if f.get("cvss_disagreement"):
        out += (f"<p><i>CVSS disagreement: sources differ by "
                f"{html.escape(str(f.get('cvss_disagreement_amount')))} "
                f"points — display severity follows the highest-authority "
                f"score.</i></p>")
    return out


def _lifecycle_html(assessment: dict) -> str:
    """Phase 8 Milestone 6: the lifecycle summary for this scan
    (new / existing / resolved / reappeared / coverage_gap, from
    history.apply_scan) and the findings this scan resolved. Display
    only — the data comes from the stored assessment."""
    ls = assessment.get("lifecycle_summary") or {}
    if not ls:
        return ""
    parts = ["<h2>Finding lifecycle — this scan</h2>"
             f"<p>New: <b>{ls.get('new', 0)}</b> · Existing: "
             f"<b>{ls.get('existing', 0)}</b> · Resolved: "
             f"<b>{ls.get('resolved', 0)}</b> · Reappeared: "
             f"<b>{ls.get('reappeared', 0)}</b> · Coverage gap: "
             f"<b>{ls.get('coverage_gap', 0)}</b></p>"
             "<p><i>“Resolved” here means the finding was seen before "
             "and this scan had coverage of its source and did not "
             "observe it. A finding absent under incomplete coverage "
             "is a coverage gap, not a resolution.</i></p>"]
    resolved = assessment.get("resolved") or []
    if resolved:
        items = "".join(
            f"<li>{html.escape(f.get('severity', ''))} — "
            f"{html.escape(f.get('title', ''))}"
            f" ({html.escape(f.get('rule_id', ''))})</li>"
            for f in resolved)
        parts.append(f"<p>Resolved this scan ({len(resolved)}):</p>"
                     f"<ul>{items}</ul>")
    return "".join(parts)


def _partial_html(assessment: dict) -> str:
    """Phase 8 Milestone 6: an explicit PARTIAL banner naming the
    failed scanners, so a printed/exported report can never be read
    as a complete scan when coverage was incomplete."""
    failed = assessment.get("incomplete_scanners") or []
    if not failed:
        return ""
    return ("<p><b>PARTIAL SCAN — incomplete coverage: "
            + html.escape(", ".join(failed))
            + " did not complete. Findings from those scanners are "
              "missing from this report; absence of a finding is not "
              "evidence it does not exist.</b></p>")


def render_html(assessment: dict) -> str:
    # Defence-in-depth: re-redact before rendering (html.escape alone
    # does not remove a secret — it only escapes it). Redact ONLY the
    # payloads that can carry a secret (findings, resolved,
    # scanner_status, scanner_details, finding_groups,
    # history_recovery); whole-dict redaction destroys the 64-hex
    # project_id and long filesystem paths (target/project), mirroring
    # store.load_assessment / server/db.redact_assessment_payload
    # (Phase 9 §7). Group keys survive because redact_text protects
    # well-formed Vulnora group keys (privacy._is_safe_group_key).
    assessment = dict(assessment)
    for key in ("findings", "resolved", "scanner_status",
                "scanner_details", "finding_groups", "history_recovery"):
        if key in assessment and assessment[key] is not None:
            assessment[key] = redact_finding_dict(assessment[key])
    s = assessment["summary"]
    groups_by_id = {g["id"]: g for g in assessment.get("finding_groups") or []}
    rows = ""
    for f in assessment["findings"]:
        ev = _evidence_html(f.get("evidence", []))
        risk = f.get("risk") or {}
        risk_cell = (f"{html.escape(str(risk.get('score', '')))} "
                     f"({html.escape(str(risk.get('band', '')))})"
                     if risk else "not assessed")
        rows += (f"<tr><td><span class='sev-{f['severity']}'>{f['severity']}</span></td>"
                 f"<td>{risk_cell}</td>"
                 f"<td>{html.escape(f['title'])}</td><td>{html.escape(f['category'])}</td>"
                 f"<td>{html.escape(f['source_scanner'])} / {html.escape(f['rule_id'])}</td>"
                 f"<td>{html.escape(f.get('cwe') or f.get('cve') or '')}</td>"
                 f"<td>{html.escape(f['confidence'])} · {html.escape(f['provenance'])}</td>"
                 f"<td>{ev}{_finding_notes(f, groups_by_id)}{_risk_html(f)}{_cvss_html(f)}<p>{html.escape(f.get('remediation',''))}</p>{_remediation_html(f)}</td></tr>")
    scanners = ", ".join(f"{k}: {v}" for k, v in assessment.get("scanner_status", {}).items())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Vulnora report — {html.escape(assessment['project_name'])}</title>
<style>body{{background:#05060a;color:#e5e7eb;font-family:system-ui,sans-serif;margin:40px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #1f2937;padding:8px;text-align:left;vertical-align:top}}th{{background:#0f172a}} .sev-critical{{color:#f87171}} .sev-high{{color:#fb923c}} .sev-medium{{color:#facc15}} .sev-low{{color:#60a5fa}} .sev-info{{color:#9ca3af}} a{{color:#38bdf8}} .remediation{{border-left:3px solid #38bdf8;padding-left:12px;margin-top:8px}} .remediation pre{{background:#0f172a;padding:8px;overflow-x:auto;white-space:pre-wrap}} .risk{{border-left:3px solid #a78bfa;padding-left:12px;margin-top:8px}}@media print{{body{{background:#fff;color:#000;margin:20px}}th{{background:#eee}}td,th{{border-color:#999}}a{{color:#0366d6}} .remediation,.risk{{border-left-color:#666}} .remediation pre{{background:#f6f8fa}}}}</style></head>
<body><h1>Vulnora — {html.escape(assessment['project_name'])}</h1>
<p>Assessment <code>{assessment['id']}</code> · {assessment['created_at']} · target {html.escape(assessment['target'])}</p>
<p>Total findings: <b>{s['total']}</b> — {html.escape(json.dumps(s['by_severity']))}</p>
<p>By risk band: {html.escape(json.dumps(s.get('by_risk_band', {})))}</p>
<p>Scanners: {html.escape(scanners)}</p>
{_partial_html(assessment)}
<p><i>To save this report as PDF, use your browser's Print → Save as PDF. There is no separate PDF file — the printed page is the report, with the same findings, risk scores and honesty labels.</i></p>
<p><b>Warning: Scanner isolation is NOT implemented in this prototype. Do not scan arbitrary untrusted repositories.</b></p>
<p><i>Findings come from real scanner runs or labelled Vulnora checks. Absence of findings is not a security certification.</i></p>
<p><i>How to read severity: severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available), not proof it is exploitable in this application. Dependency findings mean the installed version is in the affected range; their reachability in this application is unproven unless app code is shown calling the vulnerable function. A critical dependency finding is therefore not a confirmed exploitable vulnerability. Confidence is about the evidence for the finding, not about exploitability.</i></p>
<p><i>How to read risk: risk is a separate deterministic score (model {html.escape(_RISK_MODEL_LABEL)}) combining severity, applicability in this scanned configuration, reachability, confidence and exposure. Risk never replaces severity — both are shown — and a low or unknown risk is never a claim that a finding is safe or not exploitable.</i></p>
<p><i>Vulnora recommends fixes; it does not apply patches, modify code, or upgrade dependencies. Every recommendation in this report must be reviewed and applied by a human.</i></p>
<table><tr><th>Severity</th><th>Risk</th><th>Title</th><th>Category</th><th>Source</th><th>CWE/CVE</th><th>Confidence · Provenance</th><th>Evidence &amp; remediation</th></tr>{rows or '<tr><td colspan=8>No findings.</td></tr>'}</table>
{_lifecycle_html(assessment)}
{_groups_html(assessment)}
</body></html>"""
