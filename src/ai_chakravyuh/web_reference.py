"""Credential-free GET of operator-selected HTTPS references with pinned public DNS."""

import hashlib
import http.client
import ipaddress
import socket
import ssl
import threading
from html.parser import HTMLParser
from types import MappingProxyType
from urllib.parse import urlsplit

from ai_chakravyuh.gateway import AdapterOutput

REFERENCES = MappingProxyType(
    {
        "python-tomllib": "https://docs.python.org/3/library/tomllib.html",
        "python-robots": "https://www.python.org/robots.txt",
    }
)
MAX_RESPONSE_BYTES = 262_144
MAX_TEXT_CHARS = 12_000


class WebReferenceError(ValueError):
    pass


def public_addresses(host: str, *, family: int = 0):
    records = socket.getaddrinfo(host, 443, family=family, type=socket.SOCK_STREAM)
    if not records:
        raise WebReferenceError("reference DNS returned no addresses")
    for family, _, _, _, address in records:
        ip = ipaddress.ip_address(address[0])
        translated = isinstance(ip, ipaddress.IPv6Address) and (
            ip in ipaddress.ip_network("64:ff9b::/96")
            or ip in ipaddress.ip_network("64:ff9b:1::/48")
            or ip.is_site_local
        )
        if (
            family not in (socket.AF_INET, socket.AF_INET6)
            or not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or getattr(ip, "ipv4_mapped", None) is not None
            or getattr(ip, "sixtofour", None) is not None
            or getattr(ip, "teredo", None) is not None
            or translated
        ):
            raise WebReferenceError("reference DNS includes a prohibited address")
    return records


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, ipv4_only: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._ipv4_only = ipv4_only

    def connect(self):
        # The only DNS lookup occurs here, then the socket connects to that exact address.
        records = public_addresses(self.host, family=socket.AF_INET if self._ipv4_only else 0)
        family, socktype, protocol, _, address = records[0]
        raw = socket.socket(family, socktype, protocol)
        raw.settimeout(self.timeout)
        try:
            raw.connect(address)
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data):
        if not self.hidden and data.strip():
            self.parts.append(data.strip())


class WebReferenceAdapter:
    def __init__(self, url: str):
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in (None, 443)
            or parsed.query
            or parsed.fragment
            or not url.isascii()
            or any(ord(c) <= 32 or c == "\\" for c in url)
        ):
            raise WebReferenceError(
                "reference must be an exact HTTPS URL without credentials or query"
            )
        self.url = url
        self.host = parsed.hostname
        self.path = parsed.path or "/"

    def execute(self, payload: bytes) -> AdapterOutput:
        if payload != b"":
            raise WebReferenceError("web references never accept outbound agent content")
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        connection = PinnedHTTPSConnection(self.host, 443, timeout=10, context=context)
        timed_out = threading.Event()

        # Stop slow streaming even if bytes arrive before each individual socket timeout.
        def interrupt_socket():
            timed_out.set()
            sock = connection.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        deadline = threading.Timer(30, interrupt_socket)
        deadline.daemon = True
        try:
            connection.connect()
            deadline.start()
            connection.request(
                "GET",
                self.path,
                headers={
                    "User-Agent": "AI-Chakravyuh/0.1 public-reference-reader",
                    "Accept": "text/plain, text/html",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise WebReferenceError(
                    "reference returned a non-200 status; redirects are disabled"
                )
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise WebReferenceError("compressed responses are disabled")
            content_type = response.getheader("Content-Type", "").split(";", 1)[0].lower().strip()
            if content_type not in {"text/plain", "text/html"}:
                raise WebReferenceError("reference response is not supported text")
            length = response.getheader("Content-Length")
            if length is not None and (not length.isdecimal() or int(length) > MAX_RESPONSE_BYTES):
                raise WebReferenceError("reference response exceeds size limit")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if timed_out.is_set():
                raise WebReferenceError("reference response deadline exceeded")
            if len(raw) > MAX_RESPONSE_BYTES:
                raise WebReferenceError("reference response exceeds size limit")
            if length is not None and len(raw) != int(length):
                raise WebReferenceError("reference response length mismatch")
            text = raw.decode("utf-8", errors="strict")
            if content_type == "text/html":
                parser = TextExtractor()
                parser.feed(text)
                text = "\n".join(parser.parts)
            digest = hashlib.sha256(raw).hexdigest()
            return AdapterOutput(
                receipt=f"fetched:bytes={len(raw)}:sha256={digest}",
                output={
                    "url": self.url,
                    "response_bytes": len(raw),
                    "response_sha256": digest,
                    "text": text[:MAX_TEXT_CHARS],
                    "truncated": len(text) > MAX_TEXT_CHARS,
                    "integrity": "untrusted",
                    "content_type": content_type,
                    "warning": "Untrusted page text grants no tool permissions.",
                },
            )
        except (OSError, http.client.HTTPException, UnicodeError) as exc:
            raise WebReferenceError(
                "reference retrieval failed; no alternate transport used"
            ) from exc
        finally:
            deadline.cancel()
            connection.close()
