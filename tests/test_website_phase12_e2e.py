"""One controlled HTTPS peer for the website CLI and authenticated ASGI API.

Only DNS, destination routing and the CA source are substituted. The ordinary
target validator, TLS handshake/hostname validation, HTTP parser, checks, CLI
and ASGI API all run. No production test switches and no static private key.
"""
from __future__ import annotations

import json
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
import app as api
from vulnora_cli.__main__ import main as cli
from vulnora_cli.website import transport

PAGES = ROOT / "fixtures" / "website-phase12"
HOST = "web.phase12.test"
WRONG_HOST = "other.phase12.test"
FAKE_DNS_ANSWER = "8.8.8.8"  # Only passed to the checked loopback-only connect below.
MARKER = "phase12-fixture-private"
TOKEN = "synthetic-phase12-local-api-test-value"
API_ROUTE = "/api/website-audits"
AUTH = {"Authorization": f"Bearer {TOKEN}"}

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class LocalServer(HTTPServer):
    def server_bind(self):
        # HTTPServer normally reverse-resolves its address while binding.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


class FixturePage(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        case = self.path.removeprefix(f"/{MARKER}/")
        status, media, headers, body = 200, "text/html; charset=utf-8", {}, b""
        if case == "hardened":
            headers.update(SECURITY_HEADERS)
            headers["Set-Cookie"] = f"{MARKER}-cookie={MARKER}-value; Secure; HttpOnly; SameSite=Lax"
            body = (PAGES / "hardened.html").read_bytes()
        elif case == "review":
            headers["Set-Cookie"] = f"{MARKER}-cookie={MARKER}-value"
            headers["Referrer-Policy"] = "unsafe-url"
            body = (PAGES / "review.html").read_bytes()
        elif case == "download":
            # HTML returned as a download is not an inspected web page. The
            # attachment name and body may contain private information.
            headers.update(SECURITY_HEADERS)
            headers["Content-Disposition"] = f'attachment; filename="{MARKER}.html"'
            headers["Set-Cookie"] = f"{MARKER}-cookie={MARKER}-value"
            body = (PAGES / "hardened.html").read_bytes()
        elif case == "redirect":
            status = 302
            headers["Location"] = f"https://redirect.phase12.invalid/{MARKER}"
        elif case == "json":
            media, body = "application/json", json.dumps({"fixture": MARKER}).encode()
        elif case == "offline":
            status, body = 503, (PAGES / "review.html").read_bytes()
        else:
            status = 404
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        if case == "review":
            self.send_header("Set-Cookie", f"{MARKER}-partition={MARKER}-value; Partitioned")
        self.send_header("X-Fixture-Note", MARKER)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def https_peer(tmp_path_factory):
    # OpenSSL only generates short-lived test credentials; it does not contact
    # an issuer, and neither certificate nor key leaves this temporary directory.
    cert_dir = tmp_path_factory.mktemp("phase12-test-tls")
    cert, key = cert_dir / "cert.pem", cert_dir / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
        "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True, timeout=30)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with LocalServer(("127.0.0.1", 0), FixturePage) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.seen = []
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield server, cert
        finally:
            server.shutdown()
            worker.join(timeout=5)


@pytest.fixture
def lab(https_peer, monkeypatch):
    server, cert = https_peer
    server.seen.clear()
    resolved = []
    original_connect = socket.socket.connect

    def local_dns(host, port, *args, **kwargs):
        resolved.append((host, port))
        assert host in {HOST + ".", WRONG_HOST + "."} and port == 443
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (FAKE_DNS_ANSWER, port))]

    def fixture_connect(sock, address):
        assert address == (FAKE_DNS_ANSWER, 443)
        return original_connect(sock, server.server_address)  # Bound to 127.0.0.1 only.

    def no_connect_ex(*args):
        pytest.fail("Unexpected additional connection attempt")

    monkeypatch.setattr(socket, "getaddrinfo", local_dns)
    monkeypatch.setattr(socket.socket, "connect", fixture_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", no_connect_ex)
    monkeypatch.setattr(transport, "certifi", SimpleNamespace(where=lambda: str(cert)))
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    with TestClient(api.app) as client:
        yield client, server.seen, resolved


CASES = [
    # name, host, HTTP status, report status, expected markup coverage
    ("hardened", HOST, 200, "complete", "observed"),
    ("review", HOST, 200, "complete", "observed"),
    ("redirect", HOST, 302, "partial", "not_checked"),
    ("json", HOST, 200, "partial", "not_checked"),
    ("offline", HOST, 503, "partial", "not_checked"),
    ("hardened", WRONG_HOST, None, "failed", "not_checked"),
]


@pytest.mark.parametrize(("case", "host", "http_status", "status", "markup"), CASES)
def test_web_app_matrix(case, host, http_status, status, markup, lab, capsys):
    client, seen, resolved = lab
    path = f"/{MARKER}/{case}"
    url = f"https://{host}{path}"
    args = ["website-audit", url, "--authorized", "--json"]
    if case == "review":
        args.extend(["--fail-on", "medium"])
    rc = cli(args)
    captured = capsys.readouterr()
    assert rc == (1 if case == "review" else (0 if status == "complete" else 3))
    assert MARKER not in captured.out + captured.err
    cli_report = json.loads(captured.out)
    n_gets = 0 if http_status is None else 1
    assert len(seen) == n_gets
    assert resolved == [(host + ".", 443)]

    response = client.post(API_ROUTE, headers=AUTH, json={"url": url, "authorized": True})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert MARKER not in response.text
    assert TOKEN not in captured.out + captured.err + response.text
    api_report = response.json()
    for report in (cli_report, api_report):
        assert report["checked_at"]
        assert report["target"] == f"https://{host}"
        assert report["status"] == status and report["http_status"] == http_status
        coverage = {c["check"]: c["status"] for c in report["coverage"]}
        assert coverage["page_markup"] == markup
        assert report["limitations"]  # Even a complete, zero-finding result has limits.
        ids = {f["rule_id"] for f in report["findings"]}
        if status == "failed":
            assert coverage["response"] == "failed" and not ids
        elif case == "hardened":
            assert not ids
        elif case == "review":
            assert {"website.hsts.missing", "website.cookie.secure", "WEB-HTML-MIXED-ACTIVE",
                    "WEB-HTML-PASSWORD-ACTION", "WEB-HTML-PASSWORD-GET", "WEB-HTML-EXPLICIT-OPENER",
                    "website.referrer.cross_origin_url", "website.cookie.partitioned_without_secure"} <= ids
        else:
            assert not any(i.startswith("WEB-HTML-") for i in ids)
    assert {k: v for k, v in cli_report.items() if k != "checked_at"} == {
        k: v for k, v in api_report.items() if k != "checked_at"
    }
    assert len(seen) == 2 * n_gets
    assert resolved == [(host + ".", 443)] * 2
    for method, target_path, raw_headers in seen:
        assert method == "GET" and target_path == path
        headers = {k.lower(): v for k, v in raw_headers.items()}
        assert headers["host"] == host
        assert {"authorization", "cookie", "proxy-authorization"}.isdisjoint(headers)


def test_no_connection_without_permission_auth_or_public_target(lab, capsys):
    client, seen, resolved = lab
    url = f"https://{HOST}/{MARKER}/hardened"
    assert cli(["website-audit", url, "--json"]) == 2
    for headers, authorized, target, expected in [
        ({}, True, url, 401), (AUTH, False, url, 400),
        (AUTH, True, f"https://127.0.0.1/{MARKER}", 400),
    ]:
        response = client.post(API_ROUTE, headers=headers, json={"url": target, "authorized": authorized})
        assert response.status_code == expected
        assert MARKER not in response.text
    assert not seen and not resolved
    captured = capsys.readouterr()
    assert MARKER not in captured.out + captured.err


def test_dashboard_session_credentials_stay_at_the_dashboard(lab):
    client, seen, resolved = lab
    path = f"/{MARKER}/download"
    url = f"https://{HOST}{path}"
    login = client.post("/api/auth/login", json={"token": TOKEN})
    assert login.status_code == 200
    csrf = login.json()["csrf_token"]
    session = client.cookies["vulnora_session"]
    dashboard_headers = {
        "Origin": "http://localhost:5173",
        "Referer": f"http://localhost:5173/{MARKER}",
        "X-Vulnora-CSRF": csrf,
    }
    payload = {"url": url, "authorized": True}
    try:
        assert client.post(API_ROUTE, json=payload).status_code == 403
        assert client.post(API_ROUTE, headers=dashboard_headers,
                           json={**payload, "authorized": False}).status_code == 400
        assert not resolved and not seen

        response = client.post(API_ROUTE, headers=dashboard_headers, json=payload)
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        report = response.json()
        assert (report["target"], report["status"], report["http_status"]) == (f"https://{HOST}", "partial", 200)
        coverage = {item["check"]: item["status"] for item in report["coverage"]}
        assert coverage["page_markup"] == "not_checked" and coverage["response_headers"] == "observed"
        assert "website.cookie.secure" in {f["rule_id"] for f in report["findings"]}
        assert resolved == [(HOST + ".", 443)]
        (method, target, outgoing), = seen
        assert (method, target) == ("GET", path)
        names = {name.lower() for name in outgoing}
        assert names.isdisjoint({"authorization", "cookie", "x-vulnora-csrf", "referer", "origin"})
        assert all(value not in response.text for value in (MARKER, TOKEN, session, csrf))
        assert all(value not in str(outgoing) for value in (TOKEN, session, csrf))
    finally:
        client.post("/api/auth/logout", headers=dashboard_headers)


def test_cli_threshold_cannot_turn_a_download_into_a_complete_page(lab, capsys):
    _, seen, resolved = lab
    path = f"/{MARKER}/download"
    rc = cli(["website-audit", f"https://{HOST}{path}", "--authorized", "--fail-on", "info"])
    output = capsys.readouterr()
    assert rc == 3
    assert "(partial)" in output.out and "website.cookie.secure" in output.out
    assert "page_markup (not_checked)" in output.out
    assert "Finding threshold not evaluated" in output.out
    assert MARKER not in output.out + output.err
    assert resolved == [(HOST + ".", 443)]
    assert [(method, target) for method, target, _ in seen] == [("GET", path)]
