"""Local HTML + JSON report — generated from a stored assessment only."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .privacy import redact_finding_dict


def render_html(assessment: dict) -> str:
    # Defence-in-depth: re-redact before rendering (html.escape alone
    # does not remove a secret — it only escapes it).
    assessment = redact_finding_dict(assessment)
    s = assessment["summary"]
    rows = ""
    for f in assessment["findings"]:
        ev = "<br>".join(
            f"<code>{html.escape(e.get('file',''))}:{e.get('line') or ''}</code> "
            f"{html.escape(e.get('excerpt',''))}" for e in f.get("evidence", []))
        rows += (f"<tr><td><span class='sev-{f['severity']}'>{f['severity']}</span></td>"
                 f"<td>{html.escape(f['title'])}</td><td>{html.escape(f['category'])}</td>"
                 f"<td>{html.escape(f['source_scanner'])} / {html.escape(f['rule_id'])}</td>"
                 f"<td>{html.escape(f.get('cwe') or f.get('cve') or '')}</td>"
                 f"<td>{html.escape(f['confidence'])} · {html.escape(f['provenance'])}</td>"
                 f"<td>{ev}<p>{html.escape(f.get('remediation',''))}</p></td></tr>")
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
</body></html>"""

