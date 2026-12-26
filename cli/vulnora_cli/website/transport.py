"""One bounded, cookie-free GET to an authorized public URL. No redirects or retries."""
from __future__ import annotations

import http.client
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from contextlib import closing
from urllib.parse import urlsplit

import certifi

from .model import PageObservation

MAX_BODY_BYTES = 256 * 1024
MAX_HEADER_CHARS = 64 * 1024
TIMEOUT_SECONDS = 8.0
_DNS_SLOTS = threading.BoundedSemaphore(4)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
# Some special-use ranges are classified differently by Python 3.11/3.12/3.13.
_SPECIAL = tuple(map(ipaddress.ip_network, (
    "192.0.0.0/24", "192.88.99.0/24", "168.63.129.16/32",  # cloud platform VIP
    "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
)))
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")
_RETAIN = frozenset((
    "content-type", "content-encoding", "strict-transport-security",
    "content-security-policy", "content-security-policy-report-only", "referrer-policy",
    "permissions-policy", "content-disposition", "x-content-type-options", "x-frame-options", "set-cookie", "location",
))


def _public_ip(address: str):
    try:
        if "%" in address:
            raise ValueError
        ip = ipaddress.ip_address(address)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved
                or (ip.version == 6 and ip not in _GLOBAL_V6)
                or any(ip in network for network in _SPECIAL)):
            raise ValueError
    except ValueError:
        raise ValueError("Only public Internet addresses are allowed.") from None
    return ip


def _target(url: str):
    # urlsplit can silently strip whitespace/control characters: reject before parsing.
    if (not isinstance(url, str) or len(url) > 4096 or not url.isascii()
            or any(ord(c) < 33 or ord(c) > 126 or c in "\\?#" for c in url)):
        raise ValueError("Use an ASCII HTTP(S) URL without credentials, query, or fragment.")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
        default_port = {"http": 80, "https": 443}[parts.scheme]
        if (not host or parts.username is not None or parts.password is not None
                or "%" in host or port not in (None, default_port)):
            raise ValueError
        # Require a strictly unambiguous authority (no suffix after IPv6 brackets, etc.).
        display = f"[{host}]" if ":" in host else host
        if parts.netloc.lower() not in (display, f"{display}:{default_port}"):
            raise ValueError
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is None:
            labels = host.split(".")
            if (len(host) > 253 or len(labels) < 2
                    or not all(_LABEL.fullmatch(label) for label in labels)
                    or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", labels[-1])
                    or host.endswith((".localhost", ".local", ".internal", ".arpa", ".onion"))):
                raise ValueError
        elif ":" in host and literal.version != 6:
            raise ValueError
        path = parts.path or "/"
        if not path.startswith("/") or path.startswith("//") or re.search(r"%(?![0-9a-fA-F]{2})", path):
            raise ValueError
    except (KeyError, ValueError):
        raise ValueError("Use a public HTTP(S) URL with its standard port and no credentials.") from None
    if literal is not None:
        _public_ip(host)
    return parts.scheme, host, default_port, parts.netloc, path, literal


def _left(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _resolve(host, port, literal, deadline):
    if literal is not None:
        family = socket.AF_INET6 if literal.version == 6 else socket.AF_INET
        return family, (str(literal), port)
    # getaddrinfo has no portable timeout. Use a small bounded set of daemon workers:
    # a stalled OS resolver cannot keep the CLI alive or grow unbounded in the API.
    if not _DNS_SLOTS.acquire(blocking=False):
        raise socket.gaierror
    result = queue.Queue(maxsize=1)

    def lookup():
        try:
            # Absolute DNS name: do not resolve a search-suffix variant of the host.
            result.put(socket.getaddrinfo(host + ".", port, type=socket.SOCK_STREAM,
                                          proto=socket.IPPROTO_TCP))
        except (OSError, UnicodeError):
            result.put(None)
        finally:
            _DNS_SLOTS.release()

    try:
        threading.Thread(target=lookup, daemon=True).start()
    except RuntimeError:
        _DNS_SLOTS.release()
        raise socket.gaierror from None
    try:
        records = result.get(timeout=_left(deadline))
    except queue.Empty:
        raise TimeoutError from None
    if not records:
        raise socket.gaierror
    selected = None
    for family, _, _, _, sockaddr in records:
        ip = _public_ip(sockaddr[0])
        if family != (socket.AF_INET6 if ip.version == 6 else socket.AF_INET):
            raise ValueError("Address family mismatch.")
        if selected is None:
            # Rebuild the peer solely from checked numeric IP and the exact authorized port.
            selected = family, (str(ip), port)
    return selected


def _tls_context():
    # No SSLKEYLOGFILE, SSL_CERT_FILE, proxy configuration, .netrc, or client certificates.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=certifi.where())
    return context


def _safe_cookie(value: str) -> str | None:
    # Rules inspect cookie attributes, not credentials. Do not expose cookie names,
    # values, domains, paths, or expiry values to any downstream component.
    pair, *attributes = value.split(";")
    name, sep, payload = pair.strip().partition("=")
    if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-zA-Z-]+", name) or not payload.strip('" '):
        return None
    safe = ["cookie=x"]
    for attribute in attributes:
        name, sep, val = attribute.strip().partition("=")
        name = name.strip().lower()
        if name in {"secure", "httponly", "partitioned"}:
            safe.append(name)
        elif name == "max-age" and sep and re.fullmatch(r"-?[0-9]+", val.strip()):
            digits = val.strip()
            if digits.startswith("-") or not digits.strip("0"):
                safe.append("max-age=0")
        elif name == "samesite" and sep:
            val = val.strip().lower()
            safe.append("samesite=" + (val if val in {"lax", "strict", "none"} else "invalid"))
    return "; ".join(safe)


def _headers(pairs):
    for name, value in pairs:
        name = name.lower()
        if name not in _RETAIN:
            continue
        if name == "location":
            value = "present"
        elif name == "set-cookie":
            value = _safe_cookie(value)
            if value is None:
                continue
        elif name == "content-disposition":
            token = value.partition(";")[0].strip().lower()
            value = token if token in ("inline", "attachment") else "other"
        yield name, value


class _FramingBudget:
    """Bound all metadata on the wire, including interim headers and chunk trailers."""

    def __init__(self, fp):
        self.fp = fp
        self.remaining = MAX_HEADER_CHARS

    def readline(self, size=-1):
        cap = self.remaining + 1
        line = self.fp.readline(min(size, cap) if size >= 0 else cap)
        self.remaining -= len(line)
        if self.remaining < 0:
            raise http.client.HTTPException("HTTP metadata exceeded size limit.")
        return line

    def read(self, size):
        return self.fp.read(size)

    def flush(self):
        self.fp.flush()

    def close(self):
        self.fp.close()


def _html_body(response):
    content_types = response.headers.get_all("Content-Type", [])
    encodings = response.headers.get_all("Content-Encoding", [])
    if (len(content_types) != 1 or content_types[0].partition(";")[0].strip().lower() != "text/html"
            or (encodings and [v.strip().lower() for v in encodings] != ["identity"])):
        return "", False
    dispositions = response.headers.get_all("Content-Disposition", [])
    if any(v.partition(";")[0].strip().lower() != "inline" for v in dispositions):
        return "", False
    length = response.length
    data = response.read(MAX_BODY_BYTES + 1)
    if length is not None and len(data) < min(length, MAX_BODY_BYTES + 1):
        raise http.client.IncompleteRead(b"")
    return data[:MAX_BODY_BYTES].decode("utf-8", errors="replace"), len(data) > MAX_BODY_BYTES


def observe(url: str) -> PageObservation:
    """Read once without redirects or credentials. Caller must check owner authorization."""
    scheme, host, port, authority, path, literal = _target(url)
    deadline = time.monotonic() + TIMEOUT_SECONDS
    try:
        family, peer = _resolve(host, port, literal, deadline)
        raw = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        with closing(raw):
            # Keep hostname verification/SNI tied to the requested host, not the pinned IP.
            sock = (_tls_context().wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False)
                    if scheme == "https" else raw)
            with closing(sock):
                def stop():
                    try:
                        if isinstance(sock, ssl.SSLSocket):
                            # Interrupt blocking I/O without replacing _sslobj under
                            # a live reader (SSLSocket.shutdown mutates that state).
                            socket.SocketType.shutdown(sock, socket.SHUT_RDWR)
                        else:
                            sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

                # Socket timeouts alone reset per read and cannot bound slow responses.
                timer = threading.Timer(_left(deadline), stop)
                timer.daemon = True
                timer.start()
                try:
                    sock.settimeout(_left(deadline))
                    sock.connect(peer)
                    tls_protocol = tls_expires = None
                    if scheme == "https":
                        sock.settimeout(_left(deadline))
                        sock.do_handshake()
                        tls_protocol = sock.version()
                        tls_expires = (sock.getpeercert() or {}).get("notAfter")
                    sock.settimeout(_left(deadline))
                    sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {authority}\r\n"
                                  "User-Agent: Vulnora-Website/1\r\nAccept: text/html\r\n"
                                  "Accept-Encoding: identity\r\nConnection: close\r\n\r\n").encode("ascii"))
                    with http.client.HTTPResponse(sock, method="GET") as response:
                        response.fp = _FramingBudget(response.fp)
                        response.begin()
                        pairs = response.getheaders()
                        if sum(len(k) + len(v) for k, v in pairs) > MAX_HEADER_CHARS:
                            raise http.client.HTTPException
                        if 100 <= response.status < 200:
                            raise http.client.HTTPException
                        body, truncated = _html_body(response)
                        _left(deadline)
                        return PageObservation(url, response.status, tuple(_headers(pairs)), body,
                                               truncated, tls_protocol, tls_expires)
                finally:
                    timer.cancel()
    except TimeoutError:
        error = "timeout"
    except socket.gaierror:
        error = "dns_failure"
    except ssl.SSLCertVerificationError:
        error = "tls_verification_failed"
    except ssl.SSLError:
        error = "tls_failure"
    except http.client.HTTPException:
        error = "invalid_response"
    except OSError:
        error = "connection_failed"
    return PageObservation(url, None, (), "", error="timeout" if time.monotonic() >= deadline else error)
