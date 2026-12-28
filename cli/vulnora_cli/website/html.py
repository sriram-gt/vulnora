"""Static observations from one response. This module does not perform any I/O."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit

from .model import PageObservation, WebsiteFinding

MAX_HTML_CHARS = 262_144
_MIXED = "WEB-HTML-MIXED-ACTIVE"
_PASSWORD = "WEB-HTML-PASSWORD-ACTION"
_SRI = "WEB-HTML-SCRIPT-INTEGRITY"
_CSS_SRI = "WEB-HTML-STYLESHEET-INTEGRITY"
_PASSWORD_GET = "WEB-HTML-PASSWORD-GET"
_OPENER = "WEB-HTML-EXPLICIT-OPENER"
_HTML_SPACE = " \t\n\f\r"
_REL_SPACE = re.compile(r"[ \t\n\f\r]+")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_JS_TYPES = frozenset({"", "module", "text/javascript", "application/javascript",
                       "text/ecmascript", "application/ecmascript"})


def html_scope(observation: PageObservation) -> str:
    """Whether any static markup can be inspected; never implies browser coverage."""
    if (observation.error or observation.status is None
            or not 200 <= observation.status < 300 or observation.status in (204, 205)
            or not observation.body):
        return "not_applicable"
    media = [v.partition(";")[0].strip().lower() for k, v in observation.headers
             if k.lower() == "content-type"]
    enc = [v.strip().lower() for k, v in observation.headers if k.lower() == "content-encoding"]
    disp = [v.partition(";")[0].strip().lower() for k, v in observation.headers
            if k.lower() == "content-disposition"]
    if media != ["text/html"] or enc not in ([], ["identity"]) or disp not in ([], ["inline"]):
        return "not_applicable"
    if (observation.body_truncated or len(observation.body) > MAX_HTML_CHARS
            or observation.status == 206):
        return "partial"
    return "observed"


def _origin(value: str) -> tuple[str, str, int] | None:
    """Only unambiguous literal absolute HTTP(S) URLs; never resolve or open them."""
    value = value.strip(" \r\n\t\f")
    if (not value or len(value) > 8192 or "\\" in value
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)):
        return None
    try:
        scheme, sep, rest = value.partition("://")
        if not sep or scheme.lower() not in {"http", "https"}:
            return None
        # Do not hand paths, queries, fragments or credentials to urlsplit's LRU cache.
        authority = rest.partition("/")[0].partition("?")[0].partition("#")[0]
        if not authority or "@" in authority or "%" in authority or not authority.isascii():
            return None
        parsed = urlsplit(f"{scheme}://{authority}")
        if not parsed.hostname:
            return None
        port = parsed.port
        host = parsed.hostname
        if ":" in host:
            host = str(IPv6Address(host))  # Compare equivalent IPv6 literals as one origin.
        elif not re.fullmatch(r"[a-zA-Z0-9._-]+", host):
            return None
        elif re.fullmatch(r"(?:[0-9]+|0[xX][a-fA-F0-9]*)", host.rstrip(".").split(".")[-1]):
            # Legacy numeric IPv4 spellings are browser-dependent; only compare
            # canonical dotted decimal literals.
            host = str(IPv4Address(host))
        return parsed.scheme, host, port if port is not None else (
            443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None


def _web_form_action(action: str) -> bool:
    """Ignore explicit non-HTTP schemes and ambiguous authorities; never resolve a URL."""
    action = action.strip(_HTML_SPACE)
    if "\\" in action or any(ord(c) < 32 or ord(c) == 127 for c in action):
        return False
    if action.startswith("//"):
        return _origin("https:" + action) is not None
    return not _SCHEME.match(action) or _origin(action) is not None


class _Markup(HTMLParser):
    # Treat fallback, raw text and escapable text as inert on all supported Python
    # versions. No JavaScript, template contents, or embedded documents are rendered.
    CDATA_CONTENT_ELEMENTS = ("script", "style", "title", "textarea", "noscript", "xmp",
                              "iframe", "noembed", "noframes", "plaintext")

    def __init__(self, document: tuple[str, str, int]) -> None:
        super().__init__(convert_charrefs=True)
        self.document = document
        self.rules: set[str] = set()
        self.inert_stack: list[str] = []
        self.plaintext = False
        self.form_http: bool | None = None
        self.form_get = False
        self.fieldsets: list[bool] = []
        self.datalist_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"template", "svg", "math"}:
            self.inert_stack.append(tag)
        if self.inert_stack or self.plaintext:
            return
        if tag == "plaintext":
            self.plaintext = True
            return
        if tag == "fieldset":
            # Conservative: omit all controls in a disabled fieldset, including
            # the first-legend exception, rather than infer full browser form ownership.
            self.fieldsets.append(bool(self.fieldsets and self.fieldsets[-1])
                                  or any(k == "disabled" for k, _ in attrs))
            return
        if tag == "datalist":
            self.datalist_depth += 1
            return
        if tag not in {"script", "link", "iframe", "form", "input", "a", "area"}:
            return
        # First duplicate wins in HTML; retain only the attributes used by the checks.
        fields: dict[str, str] = {}
        for name, value in attrs:
            if name == "name" and tag == "input":
                fields.setdefault("has_name", "yes" if value else "")
            elif name in {"src", "href", "rel", "integrity", "type", "action", "form",
                          "method", "disabled", "srcdoc", "target", "download", "media", "title"}:
                fields.setdefault(name, value or "")
        if tag == "form":
            if self.form_http is None:
                action = _origin(fields.get("action", ""))
                method = fields.get("method", "").lower()
                self.form_http = bool(action and action[0] == "http" and method != "dialog")
                # Missing, empty and invalid method keywords default to GET.
                self.form_get = (method not in {"post", "dialog"}
                                 and _web_form_action(fields.get("action", "")))
            return
        if tag == "input":
            if (self.form_http is not None and fields.get("type", "").lower() == "password"
                    and "form" not in fields and "disabled" not in fields
                    and not (self.fieldsets and self.fieldsets[-1]) and not self.datalist_depth):
                if self.form_http:
                    self.rules.add(_PASSWORD)
                if self.form_get and fields.get("has_name"):
                    self.rules.add(_PASSWORD_GET)
            return
        if tag == "script" and fields.get("type", "").strip().lower() not in _JS_TYPES:
            return
        rel = _REL_SPACE.split(fields.get("rel", "").lower())
        if tag in {"a", "area"}:
            if (fields.get("target", "").lower() == "_blank" and "opener" in rel
                    and "noreferrer" not in rel and "noopener" not in rel and "download" not in fields):
                destination = _origin(fields.get("href", ""))
                if destination is not None and destination != self.document:
                    self.rules.add(_OPENER)
            return
        if tag == "link" and "stylesheet" not in rel:
            return
        if tag == "iframe" and "srcdoc" in fields:
            return
        asset = _origin(fields.get("href" if tag == "link" else "src", ""))
        if not asset:
            return
        if self.document[0] == "https" and asset[0] == "http":
            self.rules.add(_MIXED)
        if (tag == "script" and asset[0] == "https" and asset != self.document
                and not fields.get("integrity", "").strip()):
            self.rules.add(_SRI)
        if (tag == "link" and self.document[0] == asset[0] == "https" and asset != self.document
                and set(rel) - {""} == {"stylesheet"} and "disabled" not in fields
                and not fields.get("title") and not fields.get("integrity", "").strip(_HTML_SPACE)
                and fields.get("type", "").strip(_HTML_SPACE).lower() in {"", "text/css"}
                and fields.get("media", "").strip(_HTML_SPACE).lower() in {"", "all"}):
            # Only an unconditional declaration; never fetch CSS or validate metadata.
            self.rules.add(_CSS_SRI)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"svg", "math"} or (self.inert_stack and self.inert_stack[-1] in {"svg", "math"}):
            super().handle_startendtag(tag, attrs)
            return
        # The slash does not close non-void HTML elements, even inside a template.
        # Otherwise a nested <template/> could make inert sample markup appear active.
        self.handle_starttag(tag, attrs)
        if tag in self.CDATA_CONTENT_ELEMENTS:
            self.set_cdata_mode(tag)

    def handle_endtag(self, tag: str) -> None:
        if self.inert_stack:
            if tag == self.inert_stack[-1]:
                self.inert_stack.pop()
            return
        if tag == "form":
            self.form_http = None
            self.form_get = False
        elif tag == "fieldset" and self.fieldsets:
            self.fieldsets.pop()
        elif tag == "datalist" and self.datalist_depth:
            self.datalist_depth -= 1


class HTMLInspectionIncomplete(ValueError):
    """Parsing stopped early. Only previously verified, sanitized findings are retained."""

    def __init__(self, findings: list[WebsiteFinding]) -> None:
        super().__init__("Static HTML inspection was incomplete.")
        self.findings = tuple(findings)


def check_html(observation: PageObservation) -> list[WebsiteFinding]:
    """Report declarations from complete start tags; emit no page-supplied values."""
    document = _origin(observation.url)
    if document is None or html_scope(observation) == "not_applicable":
        return []
    parser = _Markup(document)
    incomplete = False
    try:
        parser.feed(observation.body[:MAX_HTML_CHARS])
        # Do not close() a partial sample: its final tag may be incomplete.
    except (AssertionError, ValueError):
        # Some stdlib versions reject malformed declarations. Mark the check
        # incomplete without including parser diagnostics or untrusted markup.
        incomplete = True
    out = []
    if _MIXED in parser.rules:
        out.append(WebsiteFinding(
            rule_id=_MIXED, title="HTTPS page declares an HTTP subresource", severity="medium",
            evidence="The HTML declares a script, stylesheet, or frame with an absolute HTTP URL. "
                     "No subresource was fetched; browsers may block or upgrade the request.",
            remediation="Use HTTPS for the referenced resource and check the rendered page.",
        ))
    if _PASSWORD in parser.rules:
        out.append(WebsiteFinding(
            rule_id=_PASSWORD, title="Password form declares an HTTP action", severity="medium",
            evidence="A form with an explicit HTTP action contains a password field. "
                     "No form was submitted and no transmission was observed.",
            remediation="Serve the form and its submission endpoint over HTTPS.",
        ))
    if _SRI in parser.rules:
        out.append(WebsiteFinding(
            rule_id=_SRI, title="Cross-origin script has no integrity declaration", severity="info",
            evidence="The HTML declares a cross-origin HTTPS script without integrity metadata. "
                     "This is a hardening observation, not evidence of a compromised script.",
            remediation="For stable versioned scripts, consider Subresource Integrity or self-hosting.",
        ))
    if _PASSWORD_GET in parser.rules:
        out.append(WebsiteFinding(
            rule_id=_PASSWORD_GET, title="Password form defaults to GET", severity="medium",
            evidence="A form with a named password field declares or defaults to GET. "
                     "A normal HTTP(S) GET submission can place the field in a URL. "
                     "No form was submitted; submit controls or scripts may alter its behavior.",
            remediation="Use POST over HTTPS for password forms and check submission overrides.",
        ))
    if _OPENER in parser.rules:
        out.append(WebsiteFinding(
            rule_id=_OPENER, title="Cross-origin new-tab link explicitly requests an opener", severity="info",
            evidence="A link to another origin explicitly requests an opener for a new tab. "
                     "The link was not opened; browser policy may still isolate the tabs.",
            remediation="Remove rel=opener or use rel=noopener unless the opener relationship is required.",
        ))
    if _CSS_SRI in parser.rules:
        out.append(WebsiteFinding(
            rule_id=_CSS_SRI, title="Cross-origin stylesheet has no integrity declaration", severity="info",
            evidence="The HTML declares a cross-origin HTTPS stylesheet without integrity metadata. "
                     "The stylesheet was not fetched or verified.",
            remediation="For stable third-party stylesheets, consider Subresource Integrity with CORS, "
                        "or self-host the stylesheet.",
        ))
    if incomplete:
        raise HTMLInspectionIncomplete(out) from None
    return out
