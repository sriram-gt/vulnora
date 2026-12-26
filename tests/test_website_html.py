"""Hermetic checks of literal markup; all origins are synthetic."""

from dataclasses import replace

import pytest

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
