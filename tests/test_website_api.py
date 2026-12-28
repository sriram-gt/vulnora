"""The dashboard's website path, exercised as HTTP, without any outbound request."""
from __future__ import annotations

import json
from copy import deepcopy
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "server"))

import app as server_app
import auth
import scan_jobs

ROUTE = "/api/website-audits"
TOKEN = "vulnora_test_website_api_0123456789abcdef"
BEARER = {"Authorization": f"Bearer {TOKEN}"}
BODY = {"url": "https://deployment.example/only-this-page", "authorized": True}
REPORT = {
    "target": "https://deployment.example", "mode": "passive-website",
    "status": "partial", "checked_at": "2026-01-01T00:00:00Z", "http_status": 200,
    "findings": [{"rule_id": "test-rule", "title": "Fixture", "severity": "low",
                  "evidence": "Observed in fixture.", "remediation": "Review.",
                  "confidence": "observed"}],
    "coverage": [{"check": check, "status": "partial" if check == "page_markup" else "observed",
                  "detail": "Test only."}
                 for check in ("response", "transport", "response_headers", "page_markup")],
    "limitations": ["Only the submitted page."],
}


@pytest.fixture
def audit(monkeypatch):
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    auth.reset_rate_limiters()
    fn = Mock(return_value=REPORT)
    monkeypatch.setattr(server_app, "_audit_authorized_website", fn)
    yield fn
    auth.reset_rate_limiters()
    auth.revoke_all_sessions()


@pytest.fixture
def client():
    with TestClient(server_app.app) as client:
        yield client


def test_bearer_receives_only_the_sanitized_report(audit, client):
    # Unknown fields are never serialized, including inside findings.
    audit.return_value = {
        **REPORT, "headers": {"Set-Cookie": "private"},
        "findings": [{**REPORT["findings"][0], "raw_excerpt": "private"}],
        "coverage": [{**row, "raw_values": ["private"]} for row in REPORT["coverage"]],
    }
    r = client.post(ROUTE, json=BODY, headers=BEARER)
    assert r.status_code == 200 and r.json() == REPORT
    assert r.headers["cache-control"] == "no-store"
    assert BODY["url"] not in r.text
    audit.assert_called_once_with(BODY["url"])


@pytest.mark.parametrize("payload", [
    None, [], {}, {"url": BODY["url"]}, {"authorized": True},
    *[dict(BODY, authorized=v) for v in (False, 1, "true", None, [])],
    *[dict(BODY, url=v) for v in ("", 12, None, "PRIVATE" * 683)],
    dict(BODY, unexpected="PRIVATE"),
])
def test_requires_explicit_permission_and_shape_before_work(payload, audit, client):
    r = client.post(ROUTE, content=json.dumps(payload),
                    headers={**BEARER, "Content-Type": "application/json"})
    assert r.status_code == 400
    assert "PRIVATE" not in r.text and BODY["url"] not in r.text
    audit.assert_not_called()


def test_auth_before_body_validation_and_cookie_csrf(audit, client):
    assert client.post(ROUTE, content=b"not JSON").status_code == 401
    assert client.post(ROUTE, json=BODY, headers={"Host": "foreign.example", **BEARER}).status_code == 400
    login = client.post("/api/auth/login", json={"token": TOKEN})
    csrf = {"X-Vulnora-CSRF": login.json()["csrf_token"]}
    assert client.post(ROUTE, json=BODY).status_code == 403
    assert client.post(ROUTE, json=BODY, headers={**csrf, "Origin": "https://foreign.example"}).status_code == 403
    audit.assert_not_called()
    r = client.post(ROUTE, json=BODY, headers={**csrf, "Origin": "http://localhost:5173"})
    assert r.status_code == 200 and r.json() == REPORT
    audit.assert_called_once()


def test_malformed_body_not_reflected(audit, client):
    r = client.post(ROUTE, content=b'{"PRIVATE":',
                    headers={**BEARER, "Content-Type": "application/json"})
    assert r.status_code == 400 and "PRIVATE" not in r.text
    r = client.post(ROUTE, content=json.dumps(BODY),
                    headers={**BEARER, "Content-Type": "text/plain"})
    assert r.status_code == 400
    audit.assert_not_called()


@pytest.mark.parametrize(("error", "expected"), [(ValueError, 400), (RuntimeError, 500)])
def test_failure_never_echoes_url_secrets_and_releases_slot(error, expected, audit, client, caplog):
    audit.side_effect = error("private-cookie=secret")
    r = client.post(ROUTE, json=BODY, headers=BEARER)
    assert r.status_code == expected
    assert "private-cookie" not in r.text + caplog.text and BODY["url"] not in r.text
    audit.side_effect = None
    assert client.post(ROUTE, json=BODY, headers=BEARER).status_code == 200


def test_failed_observation_is_a_failed_report_not_a_clean_result(audit, client):
    failed = {**REPORT, "status": "failed", "http_status": None, "findings": []}
    failed["coverage"] = [{**row, "status": "failed" if row["check"] == "response" else "not_checked"}
                          for row in REPORT["coverage"]]
    audit.return_value = failed
    r = client.post(ROUTE, json=BODY, headers=BEARER)
    assert r.status_code == 200 and r.json() == failed


def test_malformed_report_fails_without_leaking_observation(audit, client):
    audit.return_value = {"body": "private-cookie=secret"}
    r = client.post(ROUTE, json=BODY, headers=BEARER)
    assert r.status_code == 500 and "private-cookie" not in r.text


def test_overlapping_website_audit_is_not_queued(audit, client):
    started, release = threading.Event(), threading.Event()

    def hold(_url):
        started.set()
        assert release.wait(10)
        return REPORT

    audit.side_effect = hold
    with ThreadPoolExecutor(max_workers=1) as worker:
        first = worker.submit(client.post, ROUTE, json=BODY, headers=BEARER)
        try:
            assert started.wait(10)
            assert client.get("/api/health").status_code == 200  # ASGI loop stays free
            assert client.post(ROUTE, json=BODY, headers=BEARER).status_code == 409
            audit.assert_called_once()
        finally:
            release.set()
        assert first.result(10).status_code == 200


def test_shares_existing_repository_scan_slot(audit, client):
    with scan_jobs.SCAN_LOCK:
        assert client.post(ROUTE, json=BODY, headers=BEARER).status_code == 409
    audit.assert_not_called()


@pytest.fixture
def real_engine(monkeypatch):
    # Exercise the default API→audit_website→rule engine, not the handler mock.
    # Deny resolution at the transport seam even when an invalid target escapes
    # URL validation: these tests must never connect to anything.
    from vulnora_cli.website import transport

    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    auth.reset_rate_limiters()
    resolve = Mock(side_effect=AssertionError("outbound traffic forbidden in API tests"))
    monkeypatch.setattr(transport, "_resolve", resolve)
    yield transport, resolve
    resolve.assert_not_called()
    auth.reset_rate_limiters()
    auth.revoke_all_sessions()


def test_website_real_engine_returns_only_passive_findings(monkeypatch, real_engine, client):
    from vulnora_cli.website.model import PageObservation

    transport, _ = real_engine
    marker = "SYNTHETIC_PRIVATE_MARKER"
    url = f"https://deployment.example/{marker}"
    payload = {"url": url, "authorized": True}
    page = PageObservation(
        url=url, status=200,
        headers=(("content-type", "text/html"), ("set-cookie", f"test={marker}")),
        body=f'<script src="http://asset.example/{marker}"></script><p>{marker}</p>',
        tls_protocol="TLSv1.3", tls_expires="Jan  1 00:00:00 2038 GMT",
    )
    observe = Mock(return_value=page)
    monkeypatch.setattr(transport, "observe", observe)

    assert client.post(ROUTE, json=payload).status_code == 401
    assert client.post(ROUTE, json={**payload, "authorized": False}, headers=BEARER).status_code == 400
    observe.assert_not_called()

    response = client.post(ROUTE, json=payload, headers=BEARER)
    assert response.status_code == 200
    observe.assert_called_once_with(url)
    report = response.json()
    assert report["target"] == "https://deployment.example"
    assert report["status"] == "complete"
    assert report["http_status"] == 200
    assert report["mode"] == "passive-website"
    rule_ids = {finding["rule_id"] for finding in report["findings"]}
    assert {"website.hsts.missing", "website.csp.missing", "WEB-HTML-MIXED-ACTIVE"} <= rule_ids
    assert marker not in response.text
    assert "http://asset.example" not in response.text
    assert {"body", "headers", "url"}.isdisjoint(report)
    assert {item["check"] for item in report["coverage"]} >= {"response_headers", "page_markup", "transport"}
    assert report["limitations"]


@pytest.mark.parametrize("url", [
    "not-a-url/SYNTHETIC_PRIVATE_MARKER",
    "https://deployment.example/path?key=SYNTHETIC_PRIVATE_MARKER",
    "https://127.0.0.1/SYNTHETIC_PRIVATE_MARKER",
    "http://10.0.0.1/SYNTHETIC_PRIVATE_MARKER",
])
def test_website_real_engine_rejects_invalid_or_nonpublic_url(real_engine, client, url):
    # Let the actual target validator run. The independently guarded
    # resolver must not be reached for any of these input-only refusals.
    response = client.post(ROUTE, json={"url": url, "authorized": True}, headers=BEARER)
    assert response.status_code == 400
    assert "SYNTHETIC_PRIVATE_MARKER" not in response.text


@pytest.mark.parametrize("body", [
    b'{"url":"https://example.test","authorized":false,"authorized":true}',
    b'{"url":"https://example.test","authorized":true,"authorized":false}',
    b'{"url":"https://one.test","url":"https://two.test/PRIVATE","authorized":true}',
    b'{"url":"https://one.test","url":"https://one.test","authorized":true}',
    br'{"url":"https://one.test","authoriz\u0065d":false,"authorized":true}',
])
def test_ambiguous_request_never_starts_audit(body, audit, client):
    r = client.post(ROUTE, content=body, headers={**BEARER, "Content-Type": "application/json"})
    assert r.status_code == 400 and "PRIVATE" not in r.text
    audit.assert_not_called()


def test_website_request_limit_includes_chunked_input(audit, client):
    too_large = (part for part in [b" " * 16384, b" " * 16384, json.dumps(BODY).encode()])
    r = client.post(ROUTE, content=too_large, headers={**BEARER, "Content-Type": "application/json"})
    assert r.status_code == 413
    audit.assert_not_called()


@pytest.mark.parametrize("change", [
    {"target": "https://deployment.example/PRIVATE"},
    {"target": "https://other.example"},
    {"target": "http://deployment.example"},
    {"target": "https://user:PRIVATE@deployment.example"},
    {"http_status": "200"}, {"http_status": True}, {"http_status": 999},
    {"http_status": 100}, {"http_status": 199},
    {"status": "failed"}, {"status": "complete"}, {"http_status": None},
    {"checked_at": "2026-02-30T00:00:00Z"}, {"limitations": []},
    {"coverage": [REPORT["coverage"][0]] * 4},
    {"coverage": [{**row, "status": "observed"} for row in REPORT["coverage"]]},
    {"findings": [REPORT["findings"][0]] * 2},
    {"findings": [{**REPORT["findings"][0], "severity": "not_a_severity"}]},
    {"findings": [{**REPORT["findings"][0], "evidence": "PRIVATE\nnew row"}]},
    {"findings": [{**REPORT["findings"][0], "title": "T" * 1025}]},
])
def test_inconsistent_report_fails_without_leaking_or_blocking_next_request(change, audit, client, caplog):
    audit.return_value = {**REPORT, **change}
    r = client.post(ROUTE, json=BODY, headers=BEARER)
    assert r.status_code == 500
    assert "PRIVATE" not in r.text + caplog.text
    audit.return_value = REPORT
    assert client.post(ROUTE, json=BODY, headers=BEARER).status_code == 200


@pytest.mark.parametrize("code", [199, 204, 205, 206, 304, 404])
def test_not_complete_without_full_document(code, audit, client):
    report = deepcopy(REPORT)
    report.update(status="complete", http_status=code)
    for row in report["coverage"]:
        row["status"] = "observed"
    audit.return_value = report
    assert client.post(ROUTE, json=BODY, headers=BEARER).status_code == 500


@pytest.mark.parametrize("url", [
    "https://user:PRIVATE@deployment.example/",
    "https://deployment.example?PRIVATE",
    "https://deployment.example#PRIVATE",
    "https://deployment.example:8443/",
])
def test_report_origin_projection_defends_against_engine_contract_error(url, audit, client, caplog):
    # The actual transport independently refuses these URL inputs. A mistaken
    # engine acceptance must not produce a report for a different authority.
    r = client.post(ROUTE, json={**BODY, "url": url}, headers=BEARER)
    assert r.status_code == 500 and "PRIVATE" not in r.text + caplog.text
