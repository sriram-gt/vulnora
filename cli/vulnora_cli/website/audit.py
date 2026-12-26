"""Coordinate one bounded website observation. Only safe summaries leave this module."""
from __future__ import annotations

import ipaddress
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import headers, html, transport
from .model import PageObservation, WebsiteFinding

LIMITATIONS = (
    "At most one GET is sent, to the supplied URL only. Redirects, linked pages and assets are not followed.",
    "Only the initial response is inspected. JavaScript is not run, forms are not submitted, and authenticated pages are not tested.",
    "Server-side code, authorization, business logic, database policies and dependency vulnerabilities cannot be verified from this response.",
    "No exploit tests are run. A completed check or an empty findings list does not prove the absence of vulnerabilities.",
)

_FETCH_ERRORS = {
    "timeout": "The request exceeded its time limit.",
    "dns_failure": "The public host could not be resolved.",
    "tls_verification_failed": "The HTTPS connection did not pass certificate verification.",
    "tls_failure": "The TLS connection could not be established.",
    "invalid_response": "A complete, usable HTTP response could not be read.",
    "connection_failed": "A connection to the public host could not be completed.",
}


def _origin(url: str) -> str:
    """Use the validated transport URL. Paths can contain tokens and personal data."""
    parts = urlsplit(url)
    host = parts.hostname
    if host is None or parts.scheme not in ("http", "https"):
        raise ValueError("An absolute public HTTP or HTTPS URL is required.")
    # Match the canonical browser origin for both expanded and compressed IP
    # literals. Transport has already validated the target and default port.
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        authority = host.lower()
    else:
        authority = f"[{literal.compressed}]" if literal.version == 6 else literal.compressed
    return f"{parts.scheme}://{authority}"


def _coverage(check: str, status: str, detail: str) -> dict:
    return {"check": check, "status": status, "detail": detail}


def _finding(item: WebsiteFinding, *, ranged_markup: bool = False) -> dict:
    # Allow-list the public fields. Do not serialize observations, exceptions or
    # additional detector diagnostics that might carry response values.
    projected = {key: getattr(item, key) for key in
                 ("rule_id", "title", "severity", "evidence", "remediation", "confidence")}
    if ranged_markup:
        # A 206 sample need not start at the beginning of the document. Text
        # appearing to be a declaration may be inert in the missing context.
        projected["confidence"] = "limited-sample"
        projected["evidence"] += " This is a partial representation; confirm the declaration in the full document."
    return projected


def _transport_coverage(origin: str, page: PageObservation) -> dict:
    if origin.startswith("http://"):
        return _coverage("transport", "observed", "The requested URL used plaintext HTTP. No HTTPS alternative was requested.")
    # Only display canonical protocol labels and a parsed UTC expiry, never
    # unstructured connection diagnostics or raw certificate data.
    protocols = {"TLSv1.3": "TLS 1.3", "TLSv1.2": "TLS 1.2", "TLSv1.1": "TLS 1.1",
                 "TLSv1": "TLS 1.0", "TLSv1.0": "TLS 1.0", "SSLv3": "SSL 3.0", "SSLv2": "SSL 2.0"}
    protocol = protocols.get(page.tls_protocol)
    try:
        end = datetime.fromtimestamp(ssl.cert_time_to_seconds(page.tls_expires or ""), timezone.utc).date()
    except (ValueError, TypeError, OSError, OverflowError):
        end = None
    if protocol is None or end is None:
        parts = ["An HTTPS response was received."]
        parts.append(f"The connection used {protocol}." if protocol else "The negotiated protocol is unavailable.")
        parts.append(f"The presented certificate expires on {end} (UTC)." if end
                     else "The certificate expiry is unavailable.")
        return _coverage("transport", "partial", " ".join(parts))
    return _coverage("transport", "observed", f"The verified connection used {protocol}; the presented certificate expires on {end} (UTC). Other protocols were not tested.")


def _markup_gap(page: PageObservation) -> str:
    """Explain why markup was skipped, without interpolating any response value."""
    if page.status is None or not 200 <= page.status < 300:
        return "The response was not a successful page; its markup was not inspected."
    if page.status in {204, 205}:
        return "This status does not carry page content."
    fields: dict[str, list[str]] = {}
    for name, value in page.headers:
        key = name.lower()
        if key in {"content-type", "content-encoding", "content-disposition"}:
            fields.setdefault(key, []).append(value.strip().lower())
    if [v.partition(";")[0].strip() for v in fields.get("content-type", [])] != ["text/html"]:
        return "No unambiguous text/html content type was declared."
    if fields.get("content-encoding", []) not in ([], ["identity"]):
        return "The representation was encoded or its encoding was ambiguous; no decoding was attempted."
    if [v.partition(";")[0].strip() for v in fields.get("content-disposition", [])] not in ([], ["inline"]):
        return "The response was a download or did not have an unambiguous inline disposition."
    if not page.body:
        return "No static HTML body was available."
    return "The returned representation was not eligible for static markup inspection."


def audit_website(url: str, *, authorized: bool = False) -> dict:
    """Return evidence from a single authorized public URL, without saving it.

    Only boolean True attests ownership/permission. Invalid targets (including
    private destinations) are refused; a failed connection is a report with
    status 'failed', not a clean audit. Never fall back to a different target.
    """
    if authorized is not True:
        raise ValueError("Confirm you own this deployment or have permission to audit it.")
    try:
        page = transport.observe(url)
    except ValueError:
        # A malformed input can contain credentials; do not echo it or raw errors.
        raise ValueError("Use an allowed public HTTP or HTTPS URL on its default port, without credentials, query or fragment.") from None

    origin = _origin(page.url)
    coverage: list[dict] = []
    findings: list[dict] = []
    report = {
        "target": origin, "mode": "passive-website", "status": "failed",
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "http_status": page.status, "findings": findings, "coverage": coverage,
        "limitations": list(LIMITATIONS),
    }

    if page.error is not None or page.status is None:
        reason = _FETCH_ERRORS.get(page.error, "No usable response was available.")
        coverage.append(_coverage("response", "failed", reason))
        for check in ("transport", "response_headers", "page_markup"):
            coverage.append(_coverage(check, "not_checked", "No usable response was available."))
        return report

    # Complete describes the passive checks below, never site-wide coverage.
    report["status"] = "complete"
    if 300 <= page.status < 400:
        detail = "A redirect or other 3xx response was observed. No destination was followed."
    elif not 200 <= page.status < 300:
        detail = "A non-success response was observed. Its headers do not establish the state of the intended page."
    else:
        detail = "Only the response to the supplied URL was observed."
    coverage.append(_coverage("response", "observed", detail))

    connection = _transport_coverage(origin, page)
    coverage.append(connection)
    if connection["status"] != "observed":
        report["status"] = "partial"

    try:
        findings.extend([_finding(item) for item in headers.check_headers(page)])
    except Exception:
        # A first-party rule error must never turn into a passing check or dump
        # untrusted response data into an API error, CLI traceback or report.
        report["status"] = "partial"
        coverage.append(_coverage("response_headers", "failed", "Response-header checks could not be completed."))
    else:
        coverage.append(_coverage("response_headers", "observed", "Applicable hardening and cookie checks examined only headers on this response."))

    try:
        scope = html.html_scope(page)
        if scope in ("observed", "partial"):
            findings.extend([_finding(item, ranged_markup=page.status == 206) for item in html.check_html(page)])
        if scope == "observed":
            coverage.append(_coverage("page_markup", "observed", "The returned static HTML was inspected."))
        elif scope == "partial":
            report["status"] = "partial"
            detail = ("HTTP 206 supplied only part of the representation." if page.status == 206
                      else "The static HTML sample was limited by the size cap.")
            coverage.append(_coverage("page_markup", "partial", detail + " Only complete declarations in the sample were checked."))
        else:
            report["status"] = "partial"
            coverage.append(_coverage("page_markup", "not_checked", _markup_gap(page)))
    except html.HTMLInspectionIncomplete as exc:
        findings.extend(_finding(item, ranged_markup=page.status == 206) for item in exc.findings)
        report["status"] = "partial"
        coverage.append(_coverage("page_markup", "partial", "The static HTML parser stopped early; only earlier observations are reported."))
    except Exception:
        report["status"] = "partial"
        coverage.append(_coverage("page_markup", "failed", "Static HTML checks could not be completed."))

    # Sort deterministically independently of detector traversal order.
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (severity_order.get(f["severity"], 5), f["rule_id"]))
    return report
