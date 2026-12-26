"""Static observations from one response. This module does not perform any I/O."""

from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urlsplit

from .model import PageObservation, WebsiteFinding

MAX_HTML_CHARS = 262_144
_MIXED = "WEB-HTML-MIXED-ACTIVE"
_PASSWORD = "WEB-HTML-PASSWORD-ACTION"
_SRI = "WEB-HTML-SCRIPT-INTEGRITY"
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
        return parsed.scheme, parsed.hostname, port if port is not None else (
            443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None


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

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"template", "svg", "math"}:
            self.inert_stack.append(tag)
        if self.inert_stack or self.plaintext:
            return
        if tag == "plaintext":
            self.plaintext = True
            return
        if tag not in {"script", "link", "iframe", "form", "input"}:
            return
        # First duplicate wins in HTML; retain only the attributes used by the checks.
        fields: dict[str, str] = {}
        for name, value in attrs:
            if name in {"src", "href", "rel", "integrity", "type", "action", "form",
                        "method", "disabled", "srcdoc"}:
                fields.setdefault(name, value or "")
        if tag == "form":
            if self.form_http is None:
                action = _origin(fields.get("action", ""))
                self.form_http = bool(action and action[0] == "http"
                                      and fields.get("method", "").lower() != "dialog")
            return
        if tag == "input":
            if (self.form_http and fields.get("type", "").lower() == "password"
                    and "form" not in fields and "disabled" not in fields):
                self.rules.add(_PASSWORD)
            return
        if tag == "script" and fields.get("type", "").strip().lower() not in _JS_TYPES:
            return
        if tag == "link" and "stylesheet" not in fields.get("rel", "").lower().split():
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

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.inert_stack or tag in {"svg", "math"}:
            super().handle_startendtag(tag, attrs)
            return
        # In HTML the slash does not close non-void elements such as script.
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


def check_html(observation: PageObservation) -> list[WebsiteFinding]:
    """Report declarations from complete start tags; emit no page-supplied values."""
    document = _origin(observation.url)
    if document is None or html_scope(observation) == "not_applicable":
        return []
    parser = _Markup(document)
    try:
        parser.feed(observation.body[:MAX_HTML_CHARS])
        # Do not close() a partial sample: its final tag may be incomplete.
    except (AssertionError, ValueError):
        # Older stdlib parsers may reject malformed declarations. Only return
        # positively observed rules before that point, never an all-clear.
        pass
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
    return out
