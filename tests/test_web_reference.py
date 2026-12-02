import hashlib
import socket

import pytest
from mcp import Client

from ai_chakravyuh import web_reference as web
from ai_chakravyuh.workspace_mcp import build_workspace_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


class Response:
    def __init__(self, body=b"public reference", status=200, headers=None):
        self.body = body
        self.status = status
        self.headers = headers if headers is not None else {"Content-Type": "text/plain"}

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, size):
        return self.body[:size]


@pytest.fixture
def transport(monkeypatch):
    class Transport:
        response = Response()
        requests = []
        closed = 0
        sock = None

        def __init__(self, *args, **kwargs):
            pass

        def request(self, method, path, headers):
            self.requests.append((method, path, headers))

        def connect(self):
            pass

        def getresponse(self):
            return self.response

        def close(self):
            type(self).closed += 1

    monkeypatch.setattr(web, "PinnedHTTPSConnection", Transport)
    return Transport


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
    ],
)
def test_private_and_translated_dns_rejected(monkeypatch, address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
            (family, socket.SOCK_STREAM, 6, "", (address, 443)),
        ],
    )
    with pytest.raises(web.WebReferenceError, match="prohibited"):
        web.public_addresses("example.org")


def test_ipv4_only_resolution_checks_only_selected_family(monkeypatch):
    calls = []

    def resolve(host, port, *, family, type):
        calls.append(family)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    assert web.public_addresses("example.org", family=socket.AF_INET)[0][4][0] == "1.1.1.1"
    assert calls == [socket.AF_INET]


def test_connection_pins_dns_and_preserves_tls_hostname(monkeypatch):
    addresses = []
    lookups = []

    class Socket:
        def settimeout(self, value):
            pass

        def connect(self, address):
            addresses.append(address)

        def close(self):
            pass

    class TLS:
        def wrap_socket(self, sock, *, server_hostname):
            assert server_hostname == "example.org"
            return sock

    def resolve(*args, **kwargs):
        lookups.append(args)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "socket", lambda *a: Socket())
    connection = web.PinnedHTTPSConnection("example.org", timeout=10)
    connection._context = TLS()
    connection.connect()
    assert addresses == [("1.1.1.1", 443)]
    assert len(lookups) == 1


@pytest.mark.parametrize(
    "response",
    [
        Response(status=302, headers={"Location": "http://127.0.0.1/"}),
        Response(headers={"Content-Encoding": "gzip"}),
        Response(headers={"Content-Type": "application/octet-stream"}),
        Response(body=b"x" * (web.MAX_RESPONSE_BYTES + 1)),
        Response(headers={"Content-Type": "text/plain", "Content-Length": "99999999"}),
        Response(headers={"Content-Type": "text/plain", "Content-Length": "2"}),
    ],
)
def test_response_restrictions_fail_closed(transport, response):
    transport.response = response
    with pytest.raises(web.WebReferenceError):
        web.WebReferenceAdapter(web.REFERENCES["python-robots"]).execute(b"")
    assert len(transport.requests) == 1
    assert transport.closed == 1


def test_agent_payload_never_sent(transport):
    with pytest.raises(web.WebReferenceError, match="outbound agent content"):
        web.WebReferenceAdapter(web.REFERENCES["python-robots"]).execute(b"private content")
    assert transport.requests == []


@pytest.mark.anyio
async def test_reference_gateway_provenance_audit_and_catalog_rejection(tmp_path, transport):
    workspace = tmp_path / "files"
    workspace.mkdir()
    async with Client(build_workspace_server(workspace, tmp_path / "state")) as client:
        rejected = await client.call_tool(
            "read_web_reference", {"reference_id": "http://localhost"}
        )
        assert rejected.is_error
        assert transport.requests == []
        allowed = await client.call_tool("read_web_reference", {"reference_id": "python-robots"})
        data = allowed.structured_content
        assert data["allowed"] is True
        assert data["integrity"] == "untrusted"
        assert data["text"] == "public reference"
        assert data["text_sha256"] == hashlib.sha256(b"public reference").hexdigest()
        assert "artifact_id" in data
        evidence = await client.call_tool("workspace_security_evidence", {})
        assert evidence.structured_content["integrity"] == "verified"
        assert evidence.structured_content["event_count"] == 4
        assert "public reference" not in str(evidence.structured_content)
    method, path, headers = transport.requests[0]
    assert (method, path) == ("GET", "/robots.txt")
    assert "Authorization" not in headers and "Cookie" not in headers
