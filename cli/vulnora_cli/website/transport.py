"""One bounded, cookie-free GET to an authorized public URL. No redirects or retries."""
from __future__ import annotations

import codecs
import http.client
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from contextlib import closing
from email.utils import format_datetime, parsedate_to_datetime
from urllib.parse import urlsplit

import certifi

from .model import PageObservation

MAX_BODY_BYTES = 256 * 1024
MAX_HEADER_CHARS = 64 * 1024
TIMEOUT_SECONDS = 8.0
_DNS_SLOTS = threading.BoundedSemaphore(4)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_TOKEN = rb"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+"
_FIELD_NAME = re.compile(_TOKEN)
_WIRE_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]+")
_CHUNK_EXTENSION = re.compile(
    rb"[ \t]*;[ \t]*" + _TOKEN + rb"(?:[ \t]*=[ \t]*(?:" + _TOKEN
    + rb'|"(?:[^"\\]|\\.)*"))?'
)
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
        scheme, sep, rest = url.partition("://")
        authority, _, tail = rest.partition("/")
        if not sep or scheme.lower() not in {"http", "https"} or not authority or "@" in authority or "%" in authority:
            raise ValueError
        # urlsplit caches its arguments. Never hand it the path or user info
        # (including credentials in rejected URLs). Keep the original path for
        # the exact, authorized GET rather than decoding or normalizing it.
        parts = urlsplit(f"{scheme}://{authority}")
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
        path = "/" + tail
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


def _http_date(value: str) -> float | None:
    # Restrict expiry inference to canonical IMF-fixdate. Historical or
    # ambiguous formats should not cause a cookie advisory to be suppressed.
    value = value.strip(" \t")
    if len(value) != 29 or not value.endswith(" GMT"):
        return None
    try:
        date = parsedate_to_datetime(value)
        if date.year >= 1601 and format_datetime(date, usegmt=True) == value:
            return date.timestamp()
    except (ValueError, OSError, OverflowError):
        pass
    return None


def _cookie_expiry_cutoff(dates: list[str]) -> float | None:
    # Some clients compensate for clock skew using the response Date. Suppress
    # an expiry observation only if neither clock makes the expiry future.
    now = time.time()
    if not dates:
        return now
    server_time = _http_date(dates[0]) if len(dates) == 1 else None
    return min(now, server_time) if server_time is not None else None


def _safe_cookie(value: str, expiry_cutoff: float | None) -> str | None:
    # Project only fixed tokens needed by the rules. Raw names, values,
    # dates, domains and paths must not reach PageObservation.
    pair, *attributes = value.split(";")
    name, sep, payload = pair.partition("=")
    name = name.strip(" \t")
    if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-zA-Z-]+", name) or not payload.strip(' \t"'):
        return None
    safe_name = "cookie"
    if name.startswith("__Host-"):
        safe_name = "__Host-cookie"
    elif name.startswith("__Secure-"):
        safe_name = "__Secure-cookie"
    safe_attrs = {}
    expires = []
    for attribute in attributes:
        key, sep, val = attribute.partition("=")
        key, val = key.strip(" \t").lower(), val.strip(" \t")
        if key in {"secure", "httponly", "partitioned"}:
            safe_attrs[key] = key
        elif key == "max-age" and sep and re.fullmatch(r"-?[0-9]+", val):
            # RFC 6265 §§5.2.2, 5.3: last valid Max-Age wins, not the last
            # raw attribute. Only its sign matters; never convert to an int.
            deleting = val.startswith("-") or not val.strip("0")
            safe_attrs[key] = "max-age=0" if deleting else "max-age=1"
        elif key == "expires":
            expires.append(val)
        elif key == "samesite":
            val = val.lower()
            safe_attrs[key] = "samesite=" + (val if val in {"lax", "strict", "none"} else "invalid")
        elif safe_name == "__Host-cookie" and key == "domain":
            safe_attrs[key] = "domain=present"
        elif safe_name == "__Host-cookie" and key == "path":
            safe_attrs[key] = "path=/" if val == "/" else "path=/other"
    if "max-age" not in safe_attrs and len(expires) == 1 and expiry_cutoff is not None:
        end = _http_date(expires[0])
        if end is not None and end <= expiry_cutoff:
            safe_attrs["max-age"] = "max-age=0"
    return "; ".join((safe_name + "=x", *safe_attrs.values()))


def _headers(pairs):
    # Date fields are consumed here for deletion inference but never retained.
    cutoff = _cookie_expiry_cutoff([value for name, value in pairs if name.lower() == "date"])
    for name, value in pairs:
        name = name.lower()
        if name not in _RETAIN:
            continue
        if name == "location":
            value = "present"
        elif name == "set-cookie":
            value = _safe_cookie(value, cutoff)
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
        # The standard reader also accepts EOF as the blank header/trailer line.
        # The auditor must not label an interrupted header section complete.
        if not line.endswith(b"\r\n") or _WIRE_CONTROL.search(line, 0, len(line) - 2):
            raise http.client.HTTPException("Incomplete or unsupported HTTP metadata.")
        return line

    def read(self, size):
        return self.fp.read(size)

    def flush(self):
        self.fp.flush()

    def close(self):
        self.fp.close()


def _check_framing(response):
    """Accept only unambiguous response framing supported by this HTTP/1.x reader."""
    fields = response.headers
    lengths = fields.get_all("Content-Length", [])
    codings = fields.get_all("Transfer-Encoding", [])
    if (fields.defects or any(not k.isascii() or not _FIELD_NAME.fullmatch(k.encode("ascii"))
                              or "\n" in v or "\r" in v for k, v in fields.raw_items())
            or not 200 <= response.status <= 599
            or len(lengths) > 1 or (lengths and codings)
            or (lengths and not re.fullmatch(r"[0-9]+", lengths[0].strip(" \t"), re.ASCII))
            or (codings and [v.strip(" \t").lower() for v in codings] != ["chunked"])):
        raise http.client.HTTPException("Unsupported or ambiguous response framing.")
    # Confirm http.client interpreted the fields rather than silently falling back
    # to a close-delimited read (e.g. an integer beyond its conversion limit).
    if (codings and not response.chunked) or (lengths and response.length is None):
        raise http.client.HTTPException("Unsupported response framing.")


def _chunked_sample(fp, limit):
    """Read at most limit payload bytes; charge every framing line to the same budget."""
    data = bytearray()
    while len(data) < limit:
        line = fp.readline()[:-2]
        size = _CHUNK_SIZE.match(line)
        if size is None or len(digits := size[0].lstrip(b"0")) > 16:
            raise http.client.HTTPException("Invalid chunk size.")
        pos = size.end()
        while pos < len(line):
            extension = _CHUNK_EXTENSION.match(line, pos)
            if extension is None:
                raise http.client.HTTPException("Invalid chunk extension.")
            pos = extension.end()
        length = int(digits or b"0", 16)
        if length == 0:
            # Trailers are metadata, never observations. Do not merge them into headers.
            while (line := fp.readline()) != b"\r\n":
                name, sep, _ = line.partition(b":")
                if not sep or not _FIELD_NAME.fullmatch(name):
                    raise http.client.HTTPException("Invalid trailer field.")
            break
        take = min(length, limit - len(data))
        part = fp.read(take)
        if len(part) != take:
            raise http.client.IncompleteRead(b"")
        data.extend(part)
        if take == length:
            # The framing reader requires CRLF. A two-byte limit accepts only
            # the delimiter and charges it to the metadata budget, not the body.
            fp.readline(2)
    return bytes(data)


def _html_body(response):
    # Preserve headers/connection observations but never wait for or retain an
    # error, redirect, no-content, encoded, non-HTML or attachment response body.
    if not 200 <= response.status < 300 or response.status in (204, 205):
        return "", False
    content_types = response.headers.get_all("Content-Type", [])
    encodings = response.headers.get_all("Content-Encoding", [])
    dispositions = response.headers.get_all("Content-Disposition", [])
    if (len(content_types) != 1
            or (encodings and [v.strip().lower() for v in encodings] != ["identity"])
            or (dispositions and [v.partition(";")[0].strip().lower() for v in dispositions] != ["inline"])):
        return "", False
    # No browser encoding-sniffing or arbitrary codecs. Skip unfamiliar or
    # ambiguous parameters instead of quietly parsing garbled markup as complete.
    media = re.fullmatch(
        r'text/html(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:"(utf-?8|us-ascii|ascii)"|(utf-?8|us-ascii|ascii)))?',
        content_types[0].strip(" \t"), re.I | re.ASCII)
    if media is None:
        return "", False
    codec = "ascii" if "ascii" in (media[1] or media[2] or "").lower() else "utf-8-sig"
    length = response.length
    # http.client intentionally accepts some non-standard chunk syntax. A complete
    # observation needs strictly delimited chunks and a complete trailer section.
    data = (_chunked_sample(response.fp, MAX_BODY_BYTES + 1) if response.chunked
            else response.read(MAX_BODY_BYTES + 1))
    if length is not None and len(data) < min(length, MAX_BODY_BYTES + 1):
        raise http.client.IncompleteRead(b"")
    truncated = len(data) > MAX_BODY_BYTES
    sample = data[:MAX_BODY_BYTES]
    if b"\x00" in sample:
        return "", False
    try:
        # An incomplete multi-byte character at the sampling boundary is not
        # malformed input. Only drop that unfinished suffix for a truncated page.
        body = codecs.getincrementaldecoder(codec)().decode(sample, final=not truncated)
    except UnicodeDecodeError:
        return "", False
    return body, truncated


def observe(url: str) -> PageObservation:
    """Read once without redirects or credentials. Caller must check owner authorization."""
    scheme, host, port, authority, path, literal = _target(url)
    # Every downstream rule compares only the origin. Do not retain the request
    # path in the observation or pass it to another URL parser's cache.
    origin = f"{scheme}://{authority}"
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
                        _check_framing(response)
                        pairs = response.getheaders()
                        if sum(len(k) + len(v) for k, v in pairs) > MAX_HEADER_CHARS:
                            raise http.client.HTTPException
                        body, truncated = _html_body(response)
                        _left(deadline)
                        return PageObservation(origin, response.status, tuple(_headers(pairs)), body,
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
    return PageObservation(origin, None, (), "", error="timeout" if time.monotonic() >= deadline else error)
