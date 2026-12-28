"""Hermetic checks of literal markup; all origins are synthetic."""

from dataclasses import replace

import pytest

from vulnora_cli.website import html
from vulnora_cli.website.html import MAX_HTML_CHARS, check_html, html_scope
from vulnora_cli.website.model import PageObservation


def page(body, *, media="text/html; charset=UTF-8"):
    return PageObservation(url="https://site.example/page", status=200,
                           headers=(("Content-Type", media),), body=body)


def ids(observation):
    return [f.rule_id for f in check_html(observation)]


MIXED = "WEB-HTML-MIXED-ACTIVE"
PASSWORD = "WEB-HTML-PASSWORD-ACTION"
INTEGRITY = "WEB-HTML-SCRIPT-INTEGRITY"


def test_observations_are_deduplicated_redacted_and_do_not_claim_exploitation():
    canary = "private-marker-123"
    markup = f"""<script src="http://example.test/{canary}"></script>
        <link rel="STYLESHEET alternate" href="http://example.test/{canary}">
        <iframe src="http://example.test/{canary}"></iframe>
        <script src="https://cdn.example/{canary}"></script>
        <form action="http://example.test/{canary}">
        <input type="Password" value="{canary}"></form>"""
    findings = check_html(page(markup))
    assert [f.rule_id for f in findings] == [MIXED, PASSWORD, INTEGRITY]
    assert findings[-1].severity == "info"
    assert "not evidence" in findings[-1].evidence
    assert canary not in repr(findings)
    assert "example." not in repr(findings)


@pytest.mark.parametrize("markup", [
    '<!-- <script src="http://asset.example/s.js"></script> -->',
    '<pre>&lt;script src="http://asset.example/s.js"&gt;</pre>',
    '<script>const s = \'<iframe src="http://a.example">\';</script>',
    '<textarea><script src="http://a.example"></script></textarea>',
    '<template><template><script src="http://a.example"></script></template></template>',
    '<noscript><link href="http://a.example" rel="stylesheet"></noscript>',
    '<svg><script src="http://a.example"></script></svg>',
    '<link href="http://a.example" rel="canonical"><a href="http://a.example">link</a>',
    '<script type="application/ld+json" src="http://a.example"></script>',
    '<iframe srcdoc="body" src="http://a.example"></iframe>',
    '<img src="http://a.example"><script src="//a.example/s"></script>',
    '<template></svg><script src="http://a.example"></script></template>',
    '<script/><iframe src="http://a.example"></iframe></script>',
    '<script src="/same-origin.js"></script><script src="https://site.example:443/s"></script>',
    '<script src="https://cdn.example/s" integrity="synthetic"></script>',
    '<script src="https://site.example/s" src="http://a.example/s"></script>',
    '<form action="http://a.example"></form><input type="password">',
    '<form action="http://a.example"><input type="password" form="other"></form>',
    '<form action="http://a.example"><input type="password" disabled></form>',
    '<form action="http://a.example" method="dialog"><input type="password"></form>',
    '<form action="http://a.example"><input name="password" type="text"></form>',
    '<form action="https://site.example"><input type="password"></form>',
    '<script src="http://[broken.invalid"></script>',
    '<script src="http://cdn.example:80000/s"></script>',
])
def test_no_false_findings_for_inert_markup_and_out_of_scope_urls(markup):
    assert ids(page(markup)) == []


@pytest.mark.parametrize("tag", [
    '<link rel="alternate stylesheet" href="HTTP://asset.example/s.css">',
    '<script src="http&#58;//asset.example/s.js"></script>',
    '<iframe src="http://asset.example/p"></iframe>',
])
def test_observes_https_page_declaring_http_resources(tag):
    assert ids(page(tag)) == [MIXED]
    assert ids(replace(page(tag), url="http://site.example/page")) == []


@pytest.mark.parametrize("changes", [
    {"headers": ()},
    {"headers": (("Content-Type", "application/json"),)},
    {"headers": (("Content-Type", "application/xhtml+xml"),)},
    {"headers": (("Content-Type", "text/html"), ("content-type", "text/html"))},
    {"headers": (("Content-Type", "text/html"), ("Content-Encoding", "gzip"))},
    {"headers": (("Content-Type", "text/html"), ("Content-Encoding", "identity"),
                 ("Content-Encoding", "identity"))},
    {"headers": (("Content-Type", "text/html"), ("Content-Disposition", "attachment"))},
    {"status": 204},
    {"status": 205},
    {"body": ""},
    {"status": 301},
    {"status": 400},
    {"status": None, "error": "fetch_failed"},
])
def test_unavailable_or_non_html_is_not_inspected(changes):
    obs = replace(page('<script src="http://asset.example"></script>'), **changes)
    assert html_scope(obs) == "not_applicable"
    assert ids(obs) == []


def test_truncation_observes_only_complete_tags_in_sample():
    valid = '<script src="http://asset.example/s"></script>'
    obs = replace(page(valid + '<form action="http://asset.example"><input type="password"'),
                  body_truncated=True)
    assert html_scope(obs) == "partial"
    assert ids(obs) == [MIXED]
    assert html_scope(replace(obs, status=206, body_truncated=False)) == "partial"
    oversized = page(" " * MAX_HTML_CHARS + valid)
    assert html_scope(oversized) == "partial"
    assert ids(oversized) == []


def test_same_origin_and_default_port_vs_other_port():
    assert ids(page('<script src="https://SITE.example:443/s"></script>')) == []
    assert ids(page('<script src="https://site.example:444/s"></script>')) == [INTEGRITY]


def test_identity_encoding_and_content_type_case():
    obs = replace(page("plain text"), headers=(("cOntent-Type", "Text/HTML ;charset=utf-8"),
                                               ("Content-Encoding", "Identity")))
    assert html_scope(obs) == "observed"
    assert ids(obs) == []


PASSWORD_GET = "WEB-HTML-PASSWORD-GET"
OPENER = "WEB-HTML-EXPLICIT-OPENER"


@pytest.mark.parametrize("declaration", [
    "", 'method="get"', 'method="GET" action="/session"', 'method="invalid"',
    'method="GET" method="post"', 'action="https://login.example/sign-in"',
    'action="//site.example/session"', 'action="session"',
])
def test_password_form_get_observes_the_declaration_only(declaration):
    doc = page(f'<form {declaration}><input type="password" name="example-control"></form>')
    finding, = check_html(doc)
    assert finding.rule_id == PASSWORD_GET
    assert finding.severity == "medium"
    assert "No form was submitted" in finding.evidence
    assert "example-control" not in repr(finding)


@pytest.mark.parametrize("body", [
    '<input type="password" name="sample">',
    '<form><input name="" name="sample" type="password"></form>',
    '<form><input type="password" form="other" name="sample"></form>',
    '<form><input name="sample" type="password" disabled></form>',
    '<form><input type="hidden" name="sample" value="password"></form>',
    '<form method="POST"><input type="password" name="sample"></form>',
    '<form method="dialog"><input type="password" name="sample"></form>',
    '<form action="mailto:sample@example.test"><input type="password" name="sample"></form>',
    '<form action="//[invalid"><input type="password" name="sample"></form>',
    '<form><fieldset disabled><fieldset><input type="password" name="sample"></fieldset></fieldset></form>',
    '<form><fieldset disabled><input type="password" name="sample"></fieldset><input name="ok"></form>',
    '<form><datalist><input type="password" name="sample"></datalist></form>',
    '<form><template><input type="password" name="sample"></template></form>',
    '<form></form><input type="password" name="sample">',
    '<textarea><form><input type="password" name="sample"></form></textarea>',
])
def test_password_form_get_ignores_inactive_or_out_of_scope_controls(body):
    assert ids(page(body)) == []


def test_password_form_can_have_disabled_then_enabled_controls():
    doc = page('<form><fieldset disabled><input type="password" name="a"></fieldset>'
               '<datalist><input type="password" name="b"></datalist>'
               '<fieldset><input name="c" type="password"></fieldset></form>')
    assert ids(doc) == [PASSWORD_GET]


@pytest.mark.parametrize("tag", ["a", "area"])
def test_cross_origin_explicit_opener_is_hardening_observation(tag):
    doc = page(f'<{tag} target="_BLANK" rel="external&#9;OPENER" '
               'href="https://other.example:444/private-path?private-value">')
    finding, = check_html(doc)
    assert finding.rule_id == OPENER
    assert finding.severity == "info"
    assert "was not opened" in finding.evidence
    assert "private" not in repr(finding)
    assert "other.example" not in repr(finding)


@pytest.mark.parametrize("attrs", [
    'target="_blank" href="https://other.example/"',
    'target="_blank" rel="noreferrer opener" href="https://other.example/"',
    'target="_blank" rel="opener NOOPENER" href="https://other.example/"',
    'target="_blank" rel="opener" href="https://site.example:443/page"',
    'target="_blank" rel="opener" href="https://other.example/" download',
    'target="_blank" rel="external&nbsp;opener" href="https://other.example/"',
    'target="_blank" rel="opener" href="https://user@other.example/"',
    'target="_blank" rel="opener" href="relative-path"',
    'target="_blank" rel="opener" href="https://127.01/"',
    'target="popup" rel="opener" href="https://other.example/"',
    'target=" _blank" rel="opener" href="https://other.example/"',
    'target="_blank" rel="noopener" rel="opener" href="https://other.example/"',
])
def test_no_implicit_opener_finding(attrs):
    assert ids(page(f'<a {attrs}>')) == []


def test_ipv6_equivalence_ignored_by_both_cross_origin_rules():
    body = ('<a target="_blank" rel="opener" href="https://[2001:0db8:0:0:0:0:0:1]/">'
            '<script src="https://[2001:0db8:0:0:0:0:0:1]:443/a.js"></script>')
    assert ids(replace(page(body), url="https://[2001:db8::1]/page")) == []


def test_new_declarations_aggregate_without_leaking_control_values():
    marker = "sample-private-marker"
    block = (f'<a target="_blank" rel="opener" href="https://other.example/{marker}">link</a>'
             f'<form action="https://site.example/{marker}">'
             f'<input type="password" name="{marker}" value="{marker}"></form>')
    result = check_html(page(block * 2))
    assert [f.rule_id for f in result] == [PASSWORD_GET, OPENER]
    assert marker not in repr(result)
    assert not check_html(page(f"<template>{block}</template>"))
    assert not check_html(replace(page(block), status=302))
    assert ids(page(" " * MAX_HTML_CHARS + block)) == []



def test_parser_failure_preserves_only_verified_findings_and_no_diagnostic(monkeypatch):
    # The stdlib's handling of malformed declarations differs by Python version.
    # Deterministically simulate a parser rejection after a complete start tag.
    original = html._Markup.handle_starttag

    def parse(self, tag, attrs):
        if tag == "aside":
            raise AssertionError("sample-private-diagnostic")
        original(self, tag, attrs)

    monkeypatch.setattr(html._Markup, "handle_starttag", parse)
    doc = page('<form><input name="sample-private-name" type="password"><aside>test')
    with pytest.raises(html.HTMLInspectionIncomplete) as caught:
        check_html(doc)
    assert [f.rule_id for f in caught.value.findings] == [PASSWORD_GET]
    assert str(caught.value) == "Static HTML inspection was incomplete."
    assert "sample-private" not in repr(caught.value.findings)


CSS_INTEGRITY = "WEB-HTML-STYLESHEET-INTEGRITY"


def test_cross_origin_stylesheet_integrity_is_one_redacted_advisory():
    markup = ('<link rel=" STYLESHEET " type="text/css" media="ALL" '
              'href="https://cdn.example:444/private.css?signature=canary" integrity="   ">')
    finding, = check_html(page(markup * 2))
    assert finding.rule_id == CSS_INTEGRITY
    assert finding.severity == "info"
    assert "was not fetched or verified" in finding.evidence
    assert all(value not in repr(finding) for value in ("cdn.example", "private.css", "canary"))
    assert ids(replace(page(markup), url="http://site.example/")) == []


@pytest.mark.parametrize("attrs", [
    'href="/asset.css"',
    'href="//cdn.example/asset.css"',
    'href="https://SITE.example:443/asset.css"',
    'href="https://user@cdn.example/asset.css"',
    'href="https://cdn.example/asset.css" disabled',
    'href="https://cdn.example/asset.css" type="application/json"',
    'href="https://cdn.example/asset.css" media="print"',
    'href="https://cdn.example/asset.css" title="Optional style"',
    'href="https://cdn.example/asset.css" integrity="unverified-metadata"',
    'href="https://site.example/asset.css" href="https://cdn.example/asset.css"',
])
def test_stylesheet_advisory_skips_ambiguous_conditional_or_already_declared(attrs):
    assert ids(page(f'<link rel="stylesheet" {attrs}>')) == []


@pytest.mark.parametrize("rel", ["alternate stylesheet", "preload", "preload stylesheet", "icon"])
def test_stylesheet_advisory_skips_other_relations(rel):
    assert ids(page(f'<link rel="{rel}" href="https://cdn.example/asset.css">')) == []


def test_nested_html_template_slash_does_not_end_its_inert_context():
    css = '<link rel="stylesheet" href="https://cdn.example/static.css">'
    # The HTML slash is ignored on a template, unlike on a foreign SVG element.
    assert ids(page(f'<template><template/></template>{css}</template>')) == []
    assert ids(page(f'<template><template/></template></template><svg/>{css}')) == [CSS_INTEGRITY]


def test_self_closing_textarea_in_template_does_not_end_outer_template_early():
    css = '<link rel="stylesheet" href="https://cdn.example/static.css">'
    assert ids(page(f'<template><textarea/></template></textarea>{css}</template>')) == []


def test_stylesheet_advisory_respects_html_scope_and_complete_start_tag():
    css = '<link rel="stylesheet" href="https://cdn.example/static.css">'
    assert ids(replace(page(css[:-1]), body_truncated=True)) == []
    assert ids(page(css, media="text/plain")) == []
