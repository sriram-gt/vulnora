"""Local HTML + JSON report — generated from a stored assessment only."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .privacy import redact_finding_dict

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


def render_html(assessment: dict) -> str:
    # Defence-in-depth: re-redact before rendering (html.escape alone
    # does not remove a secret — it only escapes it).
    assessment = redact_finding_dict(assessment)
    s = assessment["summary"]
    groups_by_id = {g["id"]: g for g in assessment.get("finding_groups") or []}
    rows = ""
    for f in assessment["findings"]:
        ev = _evidence_html(f.get("evidence", []))
        rows += (f"<tr><td><span class='sev-{f['severity']}'>{f['severity']}</span></td>"
                 f"<td>{html.escape(f['title'])}</td><td>{html.escape(f['category'])}</td>"
                 f"<td>{html.escape(f['source_scanner'])} / {html.escape(f['rule_id'])}</td>"
                 f"<td>{html.escape(f.get('cwe') or f.get('cve') or '')}</td>"
                 f"<td>{html.escape(f['confidence'])} · {html.escape(f['provenance'])}</td>"
                 f"<td>{ev}{_finding_notes(f, groups_by_id)}<p>{html.escape(f.get('remediation',''))}</p></td></tr>")
    scanners = ", ".join(f"{k}: {v}" for k, v in assessment.get("scanner_status", {}).items())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Vulnora report — {html.escape(assessment['project_name'])}</title>
<style>body{{background:#05060a;color:#e5e7eb;font-family:system-ui,sans-serif;margin:40px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #1f2937;padding:8px;text-align:left;vertical-align:top}}th{{background:#0f172a}} .sev-critical{{color:#f87171}} .sev-high{{color:#fb923c}} .sev-medium{{color:#facc15}} .sev-low{{color:#60a5fa}} .sev-info{{color:#9ca3af}} a{{color:#38bdf8}}</style></head>
<body><h1>Vulnora — {html.escape(assessment['project_name'])}</h1>
<p>Assessment <code>{assessment['id']}</code> · {assessment['created_at']} · target {html.escape(assessment['target'])}</p>
<p>Total findings: <b>{s['total']}</b> — {html.escape(json.dumps(s['by_severity']))}</p>
<p>Scanners: {html.escape(scanners)}</p>
<p><b>Warning: Scanner isolation is NOT implemented in this prototype. Do not scan arbitrary untrusted repositories.</b></p>
<p><i>Findings come from real scanner runs or labelled Vulnora checks. Absence of findings is not a security certification.</i></p>
<p><i>How to read severity: severity is the vulnerability&rsquo;s severity (GHSA/CVSS where available), not proof it is exploitable in this application. Dependency findings mean the installed version is in the affected range; their reachability in this application is unproven unless app code is shown calling the vulnerable function. A critical dependency finding is therefore not a confirmed exploitable vulnerability. Confidence is about the evidence for the finding, not about exploitability.</i></p>
<table><tr><th>Severity</th><th>Title</th><th>Category</th><th>Source</th><th>CWE/CVE</th><th>Confidence · Provenance</th><th>Evidence &amp; remediation</th></tr>{rows or '<tr><td colspan=7>No findings.</td></tr>'}</table>
{_groups_html(assessment)}
</body></html>"""
