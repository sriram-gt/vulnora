"""Exercise observe through its normal entry point without contacting Internet sites."""
import io
import os
import socket
import ssl
import threading
import time
import unittest
from unittest.mock import Mock, patch

from vulnora_cli.website import transport as t
from vulnora_cli.website.headers import check_headers


class MemorySocket:
    def __init__(self, wire):
        self.wire = wire
        self.peers = []
        self.requests = []

    def connect(self, peer):
        self.peers.append(peer)

    def sendall(self, request):
        self.requests.append(request)

    def makefile(self, mode):
        assert mode == "rb"
        return io.BytesIO(self.wire)

    def close(self):
        pass

    def settimeout(self, seconds):
        assert 0 < seconds <= t.TIMEOUT_SECONDS

    def shutdown(self, how):
        pass

    def do_handshake(self):
        pass

    def version(self):
        return "TLSv1.3"

    def getpeercert(self):
        return {"notAfter": "Jun 30 23:59:59 2030 GMT"}


def dns(ip="8.8.8.8"):
    family = socket.AF_INET if ":" not in ip else socket.AF_INET6
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 443)


def response(headers="", body=b"", code=200):
    return (f"HTTP/1.1 {code} test\r\n" + headers + "\r\n").encode() + body


def observe_wire(wire, url="http://app.example.com/demo", **opts):
    sock = MemorySocket(wire)
    context = Mock()
    context.wrap_socket.return_value = sock
    with (patch.object(t.socket, "getaddrinfo", return_value=[dns()]) as resolver,
          patch.object(t.socket, "socket", return_value=sock) as factory,
          patch.object(t, "_tls_context", return_value=context),
          patch.dict(os.environ, {"http_proxy": "http://fake-proxy.invalid", **opts})):
        obs = t.observe(url)
    return obs, sock, resolver, factory, context


class TestTransport(unittest.TestCase):
    def test_exactly_one_request_pinned_peer_host_and_sni(self):
        obs, sock, resolver, factory, tls = observe_wire(response("Content-Type: text/html\r\n", b"<html>"),
                                                       "https://app.example.com:443/page%20one")
        self.assertIsNone(obs.error)
        self.assertEqual(obs.body, "<html>")
        resolver.assert_called_once_with("app.example.com.", 443, type=socket.SOCK_STREAM,
                                         proto=socket.IPPROTO_TCP)
        factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        self.assertEqual(sock.peers, [("8.8.8.8", 443)])
        self.assertEqual(len(sock.requests), 1)
        self.assertTrue(sock.requests[0].startswith(b"GET /page%20one HTTP/1.1\r\nHost: app.example.com:443\r\n"))
        for banned in (b"Cookie:", b"Authorization:", b"Proxy-", b"fake-proxy"):
            self.assertNotIn(banned, sock.requests[0])
        tls.wrap_socket.assert_called_once_with(sock, server_hostname="app.example.com", do_handshake_on_connect=False)
        self.assertEqual(obs.tls_protocol, "TLSv1.3")
        self.assertEqual(obs.tls_expires, "Jun 30 23:59:59 2030 GMT")

    def test_http_literal_does_not_use_dns(self):
        obs, sock, resolver, _, tls = observe_wire(response(), "http://8.8.8.8/")
        self.assertEqual(obs.status, 200)
        self.assertEqual(sock.peers, [("8.8.8.8", 80)])
        resolver.assert_not_called()
        tls.wrap_socket.assert_not_called()

    def test_observation_and_cached_url_parsing_do_not_retain_private_path(self):
        url = "HTTPS://App.Example.Com:443/page%20one/private-marker"
        with patch.object(t, "urlsplit", wraps=t.urlsplit) as parser:
            obs, sock, *_ = observe_wire(response("Content-Type: text/html\r\n", b"page"), url)
            self.assertEqual(obs.url, "https://App.Example.Com:443")
            self.assertEqual(obs.status, 200)
            self.assertEqual(sock.requests[0].split(b"\r\n")[:2],
                             [b"GET /page%20one/private-marker HTTP/1.1", b"Host: App.Example.Com:443"])
            parser.assert_called_once_with("HTTPS://App.Example.Com:443")

            # Failed observations also retain only the origin.
            failed, *_ = observe_wire(b"", url)
            self.assertEqual((failed.url, failed.error), (obs.url, "invalid_response"))
            self.assertEqual(parser.call_count, 2)

            # A rejected authority with user information must not reach even the
            # origin parser or a resolver.
            with patch.object(t.socket, "getaddrinfo") as resolver, self.assertRaises(ValueError):
                t.observe("https://user:private-marker@app.example.com/")
            resolver.assert_not_called()
            self.assertEqual(parser.call_count, 2)

    def test_reject_before_dns_or_socket(self):
        invalid = [
            "file:///etc/passwd", "http://localhost", "http://abc.localhost/",
            "http://somehost.local/", "http://127.1.2.3/", "http://0.0.0.0/",
            "http://169.254.169.254/", "http://168.63.129.16/", "http://100.100.100.200/",
            "http://224.0.0.1", "https://[::1]/", "https://[::ffff:127.0.0.1]/",
            "https://[2002:7f00:1::]/", "https://[ff02::1]/", "https://[fc00::1]/",
            "http://[fe80::1%25eth0]/", "ftp://public.example.com/", "http://a:b@public.example.com/",
            "https://app.example.com:80/", "http://app.example.com:8080/", "https://app.example.com:/",
            "http://[2001:4860:4860::8888]bad/", "https://app.example.com/path?",
            "https://app.example.com/path#fragment", " https://app.example.com/",
            "http://app.example.com/\n", "http://app.example.com/\\foo", "http://app.example.com//else",
            "http://8.8.8.010/", "http://0x08080808.0x1/", "http://app.123/",
            "http://app.example.com/" + "a" * 4096,
        ]
        with patch.object(t.socket, "getaddrinfo") as resolver, patch.object(t.socket, "socket") as factory:
            for url in invalid:
                with self.subTest(url=url[:100]), self.assertRaises(ValueError):
                    t.observe(url)
            resolver.assert_not_called()
            factory.assert_not_called()

    def test_entire_dns_answer_set_must_be_public(self):
        for blocked in ("127.0.0.1", "169.254.169.254", "10.1.1.1", "192.0.2.1", "2001:db8::1", "::1"):
            with (self.subTest(address=blocked), patch.object(t.socket, "getaddrinfo", return_value=[dns(), dns(blocked)]),
                  patch.object(t.socket, "socket") as factory, self.assertRaises(ValueError)):
                try:
                    t.observe("https://app.example.com/")
                finally:
                    factory.assert_not_called()

    def test_no_redirect_or_subresource_fetch_no_secret_headers(self):
        wire = response("Location: http://169.254.169.254/token?secret=raw\r\n"
                        "Set-Cookie: sensitiveName=SECRET; Domain=example.com; Path=/PRIVATE; HttpOnly; SameSite=Lax\r\n"
                        "Set-Cookie: abc=SECRET; Max-Age=-10; Secure\r\nSet-Cookie: bad\r\n"
                        'Set-Cookie: empty=""; HttpOnly\r\nX-Custom-Token: SECRET\r\nContent-Type: text/html\r\n',
                        b'<img src="https://public.example.com/unused">', code=302)
        obs, sock, resolver, _, _ = observe_wire(wire)
        self.assertEqual(obs.status, 302)
        self.assertEqual(len(sock.requests), 1)
        resolver.assert_called_once()
        self.assertIn(("location", "present"), obs.headers)
        self.assertEqual([v for k, v in obs.headers if k == "set-cookie"],
                         ["cookie=x; httponly; samesite=lax", "cookie=x; max-age=0; secure"])
        self.assertNotIn("SECRET", repr(obs.headers))
        self.assertNotIn("SECRET", repr(obs))
        self.assertNotIn("src=", repr(obs))
        self.assertNotIn("/demo", repr(obs))

    def test_cookie_projection_preserves_only_prefix_and_attribute_observations(self):
        # The normal transport entry point processes these synthetic wire fields.
        # Neither this test nor the rules use a browser or fetch another resource.
        wire = response(
            "Date: Fri, 03 Jan 2025 00:00:00 GMT\r\n"
            "Strict-Transport-Security: max-age=86400\r\n"
            "Set-Cookie: __Host-PRIVATE-A=SECRET; Secure; Domain=PRIVATE.example; Path=/PRIVATE; HttpOnly; SameSite=Lax\r\n"
            "Set-Cookie: __Host-PRIVATE-B=SECRET; Secure; Path=/; HttpOnly; SameSite=Lax\r\n"
            "Set-Cookie: __Secure-PRIVATE-C=SECRET; HttpOnly; SameSite=Lax\r\n"
            "Set-Cookie: __Host-PRIVATE-D=SECRET; Expires=Thu, 02 Jan 2025 00:00:00 GMT\r\n"
            "Set-Cookie: __Secure-PRIVATE-E=SECRET; Expires=Thu, 02 Jan 2025 00:00:00 GMT; "
            "Max-Age=0; Max-Age=0042; HttpOnly; SameSite=Lax\r\n"
            "Set-Cookie: __Host-PRIVATE-F=SECRET; Max-Age=0; Max-Age=invalid\r\n"
        )
        with patch.object(t.time, "time", return_value=2_000_000_000):
            obs, sock, resolver, _, _ = observe_wire(wire, "https://app.example.com/review")
        self.assertIsNone(obs.error)
        resolver.assert_called_once()
        self.assertEqual(len(sock.requests), 1)
        self.assertEqual([v for k, v in obs.headers if k == "set-cookie"], [
            "__Host-cookie=x; secure; domain=present; path=/other; httponly; samesite=lax",
            "__Host-cookie=x; secure; path=/; httponly; samesite=lax",
            "__Secure-cookie=x; httponly; samesite=lax",
            "__Host-cookie=x; max-age=0",
            "__Secure-cookie=x; max-age=1; httponly; samesite=lax",
            "__Host-cookie=x; max-age=0",
        ])
        findings = {f.rule_id: f for f in check_headers(obs)}
        self.assertEqual(set(findings), {"website.cookie.host_prefix", "website.cookie.secure_prefix"})
        self.assertIn("1 Set-Cookie", findings["website.cookie.host_prefix"].evidence)
        self.assertIn("2 Set-Cookie", findings["website.cookie.secure_prefix"].evidence)
        for canary in ("PRIVATE", "SECRET", "Fri, 03 Jan", "Thu, 02 Jan", "0042"):
            self.assertNotIn(canary, repr(obs.headers))
            self.assertNotIn(canary, repr(findings))
        self.assertNotIn("date", dict(obs.headers))

    def test_html_bounds_and_empty_unsupported_bodies(self):
        with patch.object(t, "MAX_BODY_BYTES", 5):
            for data, truncated in [(b"abcde", False), (b"abcdef", True), (b"", False)]:
                obs, *_ = observe_wire(response("Content-Type: text/html; charset=utf-8\r\n", data))
                self.assertEqual(obs.body, data[:5].decode())
                self.assertEqual(obs.body_truncated, truncated)
        for hdr in ("Content-Type: application/json", "Content-Type: text/html\r\nContent-Encoding: gzip",
                    "Content-Type: text/html\r\nContent-Type: text/html", "Content-Type: text/html\r\n"
                    "Content-Disposition: attachment; filename=PRIVATE", "Content-Type: text/html\r\n"
                    "Content-Disposition: unknown"):
            with self.subTest(headers=hdr):
                obs, *_ = observe_wire(response(hdr + "\r\n", b"not parsed"))
                self.assertEqual(obs.body, "")
                self.assertNotIn("PRIVATE", repr(obs.headers))

    def test_bad_framing_and_short_body_are_not_reported_as_complete(self):
        for raw in [b"NOT HTTP\r\n\r\n",
                    response("Content-Type: text/html\r\nContent-Length: 5\r\n", b"xy"),
                    response("X-Long: " + "a" * t.MAX_HEADER_CHARS + "\r\n")]:
            obs, *_ = observe_wire(raw)
            self.assertEqual(obs.error, "invalid_response")
            self.assertIsNone(obs.status)
        with patch.object(t, "MAX_HEADER_CHARS", 400):
            raw = (b"HTTP/1.1 100 Continue\r\na: b\r\n\r\n" * 20) + response()
            obs, *_ = observe_wire(raw)
            self.assertEqual(obs.error, "invalid_response")

    def test_unsupported_or_ambiguous_framing_returns_no_observations(self):
        for header in (
            "Content-Length: 4\r\nContent-Length: 5",
            "Content-Length: 4, 4", "Content-Length: +4", "Content-Length: -1",
            "Content-Length: 4\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: gzip", "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        ):
            with self.subTest(header=header):
                obs, sock, *_ = observe_wire(response("Content-Type: text/html\r\n"
                                                       + header + "\r\n", b"text"))
                self.assertEqual(obs.error, "invalid_response")
                self.assertIsNone(obs.status)
                self.assertEqual((obs.headers, obs.body, len(sock.requests)), ((), "", 1))

    def test_incomplete_and_invalid_metadata_is_not_success(self):
        for wire in (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html",
            b"HTTP/1.1 200 OK\r\nnot-a-header-field\r\n\r\n",
            response("Content-Type: text/html\r\nX-Notes: one\r\n two\r\n", b"text"),
            response("Content-Type: text/html\r\n", code=999),
            response("Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n",
                     b"1\r\nx\r\n0\r\n"),
        ):
            with self.subTest(wire=wire):
                obs, *_ = observe_wire(wire)
                self.assertEqual((obs.status, obs.error, obs.body), (None, "invalid_response", ""))

    def test_inapplicable_bodies_are_never_read(self):
        for code, fields in ((302, ""), (404, ""), (204, ""), (205, ""),
                             (200, "Content-Encoding: gzip\r\n"),
                             (200, "Content-Disposition: attachment\r\n"),
                             (200, "Content-Disposition: inline\r\nContent-Disposition: inline\r\n")):
            with self.subTest(code=code, fields=fields), patch.object(
                    t.http.client.HTTPResponse, "read", side_effect=AssertionError("unexpected read")):
                obs, sock, *_ = observe_wire(response("Content-Type: text/html\r\n" + fields,
                                                     b"ignored", code))
                self.assertEqual((obs.status, obs.error, obs.body), (code, None, ""))
                self.assertEqual(len(sock.requests), 1)

    def test_html_decoding_is_conservative_and_handles_sample_boundary(self):
        for media in ("text/html; charset=utf-16", "text/html; charset=utf-8; charset=ascii"):
            with self.subTest(media=media), patch.object(
                    t.http.client.HTTPResponse, "read", side_effect=AssertionError("unexpected read")):
                obs, *_ = observe_wire(response(f"Content-Type: {media}\r\n", b"ignored"))
                self.assertEqual((obs.status, obs.body), (200, ""))
        for media, sample, expected in (
            ("text/html; charset=utf-8", b"bad\xff", ""),
            ("text/html", b"<\x00h\x00>", ""),
            ("text/html", b"\xef\xbb\xbf<p>ok</p>", "<p>ok</p>"),
            ('text/html; charset = "UTF-8"', "café".encode(), "café"),
            ("text/html; charset=US-ASCII", b"text", "text"),
            ("text/html; charset=US-ASCII", b"\xff", ""),
        ):
            with self.subTest(media=media, sample=sample):
                obs, *_ = observe_wire(response(f"Content-Type: {media}\r\n", sample))
                self.assertEqual((obs.status, obs.error, obs.body), (200, None, expected))
        with patch.object(t, "MAX_BODY_BYTES", 2):
            obs, *_ = observe_wire(response("Content-Type: text/html\r\n", "x€".encode()))
            self.assertEqual((obs.body, obs.body_truncated), ("x", True))

    def test_standard_content_length_and_contentless_response(self):
        for headers, code, expected in (("Content-Length: 0004", 200, "page"),
                                        ("Content-Length: 0", 204, "")):
            with self.subTest(headers=headers):
                obs, *_ = observe_wire(response("Content-Type: text/html\r\n" + headers + "\r\n",
                                                b"page", code))
                self.assertEqual((obs.status, obs.error, obs.body), (code, None, expected))

    def test_tls_default_never_trusts_or_writes_environment_config(self):
        with patch.dict(os.environ, {"SSLKEYLOGFILE": "/missing/path/secret", "SSL_CERT_FILE": "/does-not-exist"}):
            ctx = t._tls_context()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertIsNone(ctx.keylog_filename)

    def test_sanitizes_tls_network_and_dns_failures(self):
        sock = MemorySocket(b"")
        with (patch.object(t, "_tls_context") as ctx, patch.object(t.socket, "socket", return_value=sock),
              patch.object(t.socket, "getaddrinfo", return_value=[dns()])):
            sock.do_handshake = Mock(side_effect=ssl.SSLCertVerificationError("secret-detail"))
            ctx.return_value.wrap_socket.return_value = sock
            obs = t.observe("https://app.example.com/")
            self.assertEqual(obs.error, "tls_verification_failed")
            self.assertEqual(sock.requests, [])
            self.assertNotIn("secret-detail", repr(obs))
        with patch.object(t.socket, "getaddrinfo", side_effect=socket.gaierror("sensitive")):
            obs = t.observe("https://app.example.com/")
            self.assertEqual(obs.error, "dns_failure")
            self.assertNotIn("sensitive", repr(obs))

    def test_socket_deadline_interrupts_trickling_headers_and_body(self):
        # A socketpair exchanges bytes entirely on this machine; neither end can
        # resolve or contact an Internet host. The transport's real watchdog closes it.
        for prefix in (b"HTTP/1.1 200 OK\r\nX-Slow: ", response("Content-Type: text/html\r\n")):
            with self.subTest(prefix=prefix):
                client, server = socket.socketpair()
                client_socket = Mock(wraps=client)
                client_socket.connect = Mock()  # these endpoints are already connected
                stop = threading.Event()

                def fixture():
                    try:
                        server.settimeout(1)
                        server.recv(4096)
                        server.sendall(prefix)
                        while not stop.wait(0.005):
                            server.sendall(b"x")
                    except OSError:
                        pass

                worker = threading.Thread(target=fixture, daemon=True)
                worker.start()
                try:
                    start = time.monotonic()
                    with (patch.object(t, "TIMEOUT_SECONDS", 0.1),
                          patch.object(t.socket, "socket", return_value=client_socket)):
                        obs = t.observe("http://8.8.8.8/")
                    self.assertEqual(obs.error, "timeout")
                    self.assertLess(time.monotonic() - start, 4.0)
                finally:
                    stop.set()
                    worker.join(timeout=2)
                    server.close()
                    client.close()

    def test_chunked_html_is_bounded_and_decoded(self):
        wire = response("Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n",
                        b"3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n")
        obs, *_ = observe_wire(wire)
        self.assertEqual((obs.body, obs.body_truncated), ("abcdef", False))
        with patch.object(t, "MAX_BODY_BYTES", 4):
            obs, *_ = observe_wire(wire)
            self.assertEqual((obs.body, obs.body_truncated), ("abcd", True))

    def test_chunk_extensions_and_trailers_are_not_observations(self):
        fields = "Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n"
        wire = response(fields, b'0003 ; tag="a;\\"b"; other=ok\r\nabc\r\n'
                                b'1\r\nd\r\n0; end\r\nX-Private: ignored\r\n\r\n')
        with patch.object(t, "MAX_BODY_BYTES", 4):
            obs, sock, *_ = observe_wire(wire)
        self.assertEqual((obs.body, obs.body_truncated, obs.error), ("abcd", False, None))
        self.assertEqual(obs.headers, (("content-type", "text/html"),))
        self.assertEqual(len(sock.requests), 1)

    def test_invalid_chunk_framing_discards_whole_observation(self):
        fields = "Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n"
        cases = {
            "non-hex size": b"two\r\n",
            "non-token extension": b"2; name=(value)\r\nab\r\n0\r\n\r\n",
            "dangling quoted extension": b'2; name="value\r\nab\r\n0\r\n\r\n',
            "incomplete data": b"2\r\na",
            "wrong data delimiter": b"2\r\nab!!0\r\n\r\n",
            "invalid trailer": b"0\r\nno-colon\r\n\r\n",
            "incomplete trailer": b"0\r\nX-Trailer: value\r\n",
        }
        for name, body in cases.items():
            with self.subTest(case=name):
                obs, sock, *_ = observe_wire(response(fields, body))
                self.assertEqual((obs.error, obs.status, obs.headers, obs.body),
                                 ("invalid_response", None, (), ""))
                self.assertEqual(len(sock.requests), 1)

    def test_chunk_delimiters_share_total_metadata_budget(self):
        fields = "Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n"
        wire = response(fields, b"1\r\na\r\n1\r\nb\r\n0\r\n\r\n")
        overhead = len(wire) - 2
        for budget, expected in ((overhead, None), (overhead - 1, "invalid_response")):
            with self.subTest(budget=budget), patch.object(t, "MAX_HEADER_CHARS", budget):
                obs, *_ = observe_wire(wire)
                self.assertEqual(obs.error, expected)

    def test_sample_limit_does_not_drain_an_unseen_chunk_suffix(self):
        fields = "Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n"
        with patch.object(t, "MAX_BODY_BYTES", 3):
            obs, *_ = observe_wire(response(fields, b"10000000\r\nabcd"))
        self.assertEqual((obs.error, obs.body, obs.body_truncated), (None, "abc", True))

    def test_unsupported_wire_field_characters_are_rejected(self):
        for field in (b"X(Bad): ignored", b"X-Notes: private\x00value", b"X-Notes: private\x7fvalue"):
            with self.subTest(field=field):
                obs, *_ = observe_wire(b"HTTP/1.1 200 OK\r\n" + field + b"\r\n\r\n")
                self.assertEqual((obs.error, obs.status, obs.headers), ("invalid_response", None, ()))

    def test_dns_has_a_real_deadline(self):
        release = threading.Event()
        try:
            with (patch.object(t, "TIMEOUT_SECONDS", 0.03),
                  patch.object(t.socket, "getaddrinfo", side_effect=lambda *a, **kw: release.wait(3)),
                  patch.object(t.socket, "socket") as factory):
                obs = t.observe("https://app.example.com/")
                self.assertEqual(obs.error, "timeout")
                factory.assert_not_called()
        finally:
            release.set()


if __name__ == "__main__":
    unittest.main()
