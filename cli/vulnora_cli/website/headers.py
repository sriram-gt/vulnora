"""Review only headers and connection metadata already seen on one public response.

Absence on one response is not proof of a site-wide weakness. Never return
remote-controlled text (URL, redirect destination, header or cookie data).
"""
from __future__ import annotations

import re
import ssl
import time
from ipaddress import ip_address
from urllib.parse import urlsplit

from .model import PageObservation, WebsiteFinding

_COOKIE_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HTML = {"text/html", "application/xhtml+xml"}
_REFERRER_POLICIES = frozenset({
    "no-referrer", "no-referrer-when-downgrade", "strict-origin",
    "strict-origin-when-cross-origin", "same-origin", "origin",
    "origin-when-cross-origin", "unsafe-url",
})
# An operational reminder, not a judgment about certificate trust or automation.
_RENEWAL_WINDOW_SECONDS = 14 * 24 * 60 * 60


def _referrer_policy(fields: list[str]) -> str | None:
    # W3C Referrer Policy §8.1: the last recognized token wins across all fields.
    # Decline to interpret malformed quoted lists rather than splitting a quoted
    # comma into a spurious recognized token. Never infer a browser default.
    last = None
    for field in fields:
        if '"' in field:
            return None
        for item in field.split(","):
            token = item.strip(" \t").lower()
            if token in _REFERRER_POLICIES:
                last = token
    return last


def _expires_soon(value: str | None) -> bool:
    if not value:
        return False
    try:
        remaining = ssl.cert_time_to_seconds(value) - time.time()
    except (ValueError, TypeError, OSError, OverflowError):
        return False  # The report's transport coverage records unavailable metadata.
    return 0 < remaining <= _RENEWAL_WINDOW_SECONDS



def _directives(policy: str) -> set[str]:
    # Commas separate simultaneously enforced policies; semicolons directives.
    return {parts[0].lower()
            for field in policy.split(",") for directive in field.split(";")
            if (parts := directive.split())}


def _hsts_status(values: list[str]) -> str:
    if not values:
        return "missing"
    # User agents process the first HSTS field, not a union of repeated fields.
    ages = []
    names = set()
    for directive in values[0].split(";"):
        if not directive.strip():
            continue
        name, separator, val = directive.partition("=")
        name = name.strip().lower()
        if name in names:
            return "invalid"
        names.add(name)
        if name == "max-age":
            val = val.strip()
            if separator and re.fullmatch(r'(?:"[0-9]+"|[0-9]+)', val):
                ages.append(val.strip('"'))
    if len(ages) != 1:
        return "invalid"
    # No integer conversion: any length is safe, including leading zeros.
    return "active" if ages[0].strip("0") else "disabled"


def _hostname_can_use_hsts(url: str) -> bool:
    host = urlsplit(url).hostname
    if not host:
        return False
    try:
        ip_address(host)
    except ValueError:
        return True
    return False  # Browsers do not record HSTS hosts for IP literals.


def _cookie_counts(fields: list[str]) -> dict[str, int]:
    # Transport already projects cookie metadata into fixed tokens. In particular,
    # max-age=0 represents an observed explicit or reliably expired deletion.
    counts = dict(insecure=0, no_http_only=0, no_same_site=0, none_insecure=0, partitioned_insecure=0,
                  secure_prefix=0, host_prefix=0)
    for field in fields:
        pair, *attributes = field.split(";")
        name, separator, value = pair.partition("=")
        name = name.strip(" \t")
        if not separator or not _COOKIE_TOKEN.fullmatch(name) or value.strip() in {"", '""'}:
            continue
        attrs = {}
        for attribute in attributes:
            key, _, val = attribute.partition("=")
            attrs[key.strip().lower()] = val.strip().lower()
        if re.fullmatch(r"(?:-[0-9]+|0+)", attrs.get("max-age", "")):
            continue
        secure = "secure" in attrs
        same_site = attrs.get("samesite")
        # Check canonical server-side prefix declarations, not browser storage.
        host_mismatch = name.startswith("__Host-") and (
            not secure or "domain" in attrs or attrs.get("path") != "/"
        )
        secure_mismatch = name.startswith("__Secure-") and not secure
        if host_mismatch:
            counts["host_prefix"] += 1
        if secure_mismatch:
            counts["secure_prefix"] += 1
        if not secure:
            if same_site == "none":
                counts["none_insecure"] += 1
            if "partitioned" in attrs:
                counts["partitioned_insecure"] += 1
            if same_site != "none" and "partitioned" not in attrs and not (host_mismatch or secure_mismatch):
                counts["insecure"] += 1
        if "httponly" not in attrs:
            counts["no_http_only"] += 1
        if same_site not in {"strict", "lax", "none"}:
            counts["no_same_site"] += 1
    return counts


def check_headers(observation: PageObservation) -> list[WebsiteFinding]:
    """Return scoped hardening guidance; no fetching, probing or persistence."""
    if observation.error or observation.status is None:
        return []
    headers: dict[str, list[str]] = {}
    for key, value in observation.headers:
        headers.setdefault(key.lower(), []).append(value.strip())
    findings: list[WebsiteFinding] = []

    def add(rule: str, title: str, severity: str, evidence: str, remediation: str) -> None:
        findings.append(WebsiteFinding(rule_id="website." + rule, title=title, severity=severity,
                                       evidence=evidence, remediation=remediation))

    scheme = urlsplit(observation.url).scheme.lower()
    if scheme == "http":
        add("http.cleartext", "The requested URL used HTTP", "medium",
            "The first response used an unencrypted connection. No redirect destination was checked.",
            "Use the HTTPS URL directly and redirect HTTP visitors to HTTPS.")
    if scheme == "https" and observation.tls_protocol in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        add("tls.legacy", "This connection negotiated a legacy TLS version", "medium",
            "A legacy protocol was negotiated on this connection; other versions were not tested.",
            "Require TLS 1.2 or newer on the deployment and its edge service.")

    if scheme == "https" and _expires_soon(observation.tls_expires):
        add("tls.expiring_soon", "Presented certificate expires within 14 days", "info",
            "The certificate presented on this connection is within 14 days of expiry; renewal was not checked.",
            "Confirm that renewal is scheduled and that the renewed certificate reaches this deployment.")

    page_status = 200 <= observation.status < 300 and observation.status not in {204, 205, 206}
    if scheme == "https" and page_status and _hostname_can_use_hsts(observation.url):
        state = _hsts_status(headers.get("strict-transport-security", []))
        if state != "active":
            evidence = {
                "missing": "This HTTPS response had no Strict-Transport-Security field.",
                "invalid": "The first HSTS field did not contain a usable, unambiguous max-age.",
                "disabled": "The first HSTS field set max-age to zero.",
            }[state]
            add("hsts." + state, "Review the HSTS policy for this host", "low",
                evidence + " Cached, inherited, or preloaded policies were not checked.",
                "If this host is HTTPS-only, deploy a valid positive max-age after verifying HTTPS coverage.")

    types = headers.get("content-type", [])
    media = types[0].partition(";")[0].strip().lower() if len(types) == 1 else ""
    disposition = headers.get("content-disposition", [])
    inline = not disposition or (len(disposition) == 1 and
                                 disposition[0].partition(";")[0].strip().lower() == "inline")
    if page_status and media in _HTML and inline:
        referrer = _referrer_policy(headers.get("referrer-policy", []))
        if referrer in {"unsafe-url", "no-referrer-when-downgrade"}:
            add("referrer.cross_origin_url", "Referrer policy permits cross-origin URL details", "low",
                "The last recognized response policy allows path and query details in some cross-origin referrers. "
                "No outgoing request or disclosure was observed.",
                "If other origins do not need URL details, use strict-origin-when-cross-origin or no-referrer.")

        enforcing = [v for v in headers.get("content-security-policy", []) if v]
        if not enforcing:
            report_only = any(headers.get("content-security-policy-report-only", []))
            add("csp.report_only" if report_only else "csp.missing", "No enforcing CSP response header observed", "low",
                ("A report-only CSP header was present." if report_only else "No nonempty CSP response header was present.")
                + " An HTML meta policy is not assessed by this header check.",
                "Test a policy suitable for this page, then send it as an enforcing Content-Security-Policy header.")
        frame_directive = any("frame-ancestors" in _directives(policy) for policy in enforcing)
        xfo = {v.lower() for v in headers.get("x-frame-options", [])}
        if not frame_directive and not (xfo & {"deny", "sameorigin"}):
            add("framing.missing", "No standard framing restriction observed in headers", "info",
                "This HTML response had neither an enforcing frame-ancestors directive nor a recognized X-Frame-Options value.",
                "If this page should not be embedded by other sites, restrict frame-ancestors to the intended origins.")
        # Fetch §3.6: only the first item of the combined field list counts.
        xcto = headers.get("x-content-type-options", [])
        if not xcto or xcto[0].partition(",")[0].strip(" \t").lower() != "nosniff":
            add("mime.nosniff", "Review MIME sniffing protection", "info",
                "This HTML response did not present nosniff as the first X-Content-Type-Options value.",
                "Set correct Content-Type values and send X-Content-Type-Options: nosniff.")

    counts = _cookie_counts(headers.get("set-cookie", []))
    cookie_rules = (
        ("secure_prefix", "secure_prefix", "Secure-prefixed cookie lacks Secure", "low",
         "with a canonical __Secure- name but no Secure attribute; browser storage was not checked.",
         "Send this cookie over HTTPS with the Secure attribute."),
        ("host_prefix", "host_prefix", "Host-prefixed cookie attributes do not match the prefix", "low",
         "with a canonical __Host- name but without the required attribute combination; browser storage was not checked.",
         "Send this cookie over HTTPS with Secure, an explicit Path=/, and no Domain attribute."),
        ("insecure", "secure", "Review cookies without Secure", "low",
         "without the Secure attribute.", "Use HTTPS and set Secure on cookies intended only for HTTPS."),
        ("none_insecure", "none_without_secure", "SameSite=None cookie lacks Secure", "low",
         "with SameSite=None but no Secure attribute.", "For an intentional cross-site cookie, use HTTPS and Secure; modern browsers may reject it otherwise."),
        ("partitioned_insecure", "partitioned_without_secure", "Partitioned cookie lacks Secure", "low",
         "with Partitioned but without Secure; browser acceptance was not tested.",
         "If this cookie is intended for partitioned storage, serve it over HTTPS and include Secure."),
        ("no_http_only", "httponly", "Review whether cookies need JavaScript access", "info",
         "without HttpOnly; the purpose of these cookies was not determined.", "Set HttpOnly on session and other sensitive cookies that client-side code does not need."),
        ("no_same_site", "samesite", "Review the intended SameSite policy", "info",
         "without an explicit recognized SameSite policy.", "Choose the intended SameSite behavior rather than relying on browser defaults."),
    )
    for key, rule, title, severity, suffix, remediation in cookie_rules:
        if counts[key]:
            add("cookie." + rule, title, severity,
                f"Observed {counts[key]} Set-Cookie field(s) {suffix}", remediation)
    return findings
