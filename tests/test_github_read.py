import base64
import hashlib
import json
from uuid import uuid4

import pytest
from mcp import Client

from ai_chakravyuh.credential_broker import SqliteCredentialBroker
from ai_chakravyuh.github_read import _RESOURCE, GitHubReadError, GitHubReadmeAdapter
from ai_chakravyuh.workspace_mcp import build_workspace_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


class Response:
    status = 200

    def __init__(self, body):
        self.body = body

    def getheader(self, name, default=None):
        return {"Content-Type": "application/json", "Content-Length": str(len(self.body))}.get(
            name, default
        )

    def read(self, limit):
        return self.body[:limit]


class Connection:
    sock = None

    def __init__(self, body):
        self.response = Response(body)
        self.calls = []

    def connect(self):
        self.calls.append("connect")

    def request(self, method, path, headers):
        self.calls.append((method, path, headers))

    def getresponse(self):
        return self.response

    def close(self):
        self.calls.append("close")


def repository_body(content=b"private repository README\n"):
    digest = hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
    return json.dumps(
        {
            "type": "file",
            "name": "README.md",
            "path": "README.md",
            "encoding": "base64",
            "size": len(content),
            "content": base64.b64encode(content).decode(),
            "sha": digest,
        }
    ).encode()


def broker(tmp_path):
    result = SqliteCredentialBroker(tmp_path / "vault.sqlite3", b"a" * 32, b"b" * 32)
    result.initialize()
    result.store(
        "github-readonly",
        "local-tenant",
        "github.read",
        _RESOURCE,
        b"github_pat_private-test-token",
    )
    return result


def test_fixed_github_read_redeems_lease_and_returns_no_private_data(tmp_path):
    connection = Connection(repository_body())
    adapter = GitHubReadmeAdapter(
        broker(tmp_path), uuid4(), "github-readonly", connection_factory=lambda: connection
    )
    result = adapter.execute(b"")
    assert result.output["bytes"] == len(b"private repository README\n")
    assert result.output["raw_content_returned"] is False
    assert connection.calls[1][0:2] == (
        "GET",
        "/repos/vaibhavbhagat123455/AI-Chakravyuh/contents/README.md",
    )
    assert connection.calls[1][2]["Authorization"] == "Bearer github_pat_private-test-token"
    assert "private repository README" not in str(result)
    assert "github_pat_private-test-token" not in str(result)


def test_github_read_refuses_payload_and_wrong_scope(tmp_path):
    connection = Connection(repository_body())
    stored = broker(tmp_path)
    adapter = GitHubReadmeAdapter(
        stored, uuid4(), "github-readonly", connection_factory=lambda: connection
    )
    with pytest.raises(GitHubReadError, match="agent-controlled"):
        adapter.execute(b"other path")
    assert connection.calls == []
    adapter = GitHubReadmeAdapter(stored, uuid4(), "unknown", connection_factory=lambda: connection)
    with pytest.raises(GitHubReadError, match="credential is unavailable"):
        adapter.execute(b"")
    assert connection.calls == []


@pytest.mark.parametrize(
    "change",
    [
        {"path": "secrets.txt"},
        {"size": 1},
        {"sha": "0" * 40},
        {"encoding": "utf-8"},
        {"content": "not-base64!"},
    ],
)
def test_github_response_must_match_exact_file(tmp_path, change):
    body = json.loads(repository_body()) | change
    adapter = GitHubReadmeAdapter(
        broker(tmp_path),
        uuid4(),
        "github-readonly",
        connection_factory=lambda: Connection(json.dumps(body).encode()),
    )
    with pytest.raises(GitHubReadError, match="failed validation"):
        adapter.execute(b"")


@pytest.mark.anyio
async def test_private_read_is_gateway_scoped_and_returns_metadata_only(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    stored = broker(tmp_path)
    connection = Connection(repository_body())
    monkeypatch.setattr(
        GitHubReadmeAdapter, "_default_connection", staticmethod(lambda: connection)
    )
    async with Client(
        build_workspace_server(workspace, tmp_path / "state", github_broker=stored)
    ) as client:
        tools = await client.list_tools()
        assert "read_private_repo_readme" in {item.name for item in tools.tools}
        result = await client.call_tool("read_private_repo_readme", {})
        assert result.structured_content["allowed"] is True
        assert result.structured_content["metadata"]["raw_content_returned"] is False
        evidence = (await client.call_tool("workspace_security_evidence", {})).structured_content
        assert evidence["integrity"] == "verified"
    assert "private repository README" not in str(result)
    assert "github_pat_private-test-token" not in str(result)
    assert "github_pat_private-test-token" not in str(evidence)
