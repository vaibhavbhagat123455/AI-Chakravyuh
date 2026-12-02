import hashlib
import json
import subprocess

import pytest
from mcp import Client

from ai_chakravyuh.document_inspection import INSPECT_PROGRAM, DocumentInspectionAdapter
from ai_chakravyuh.sandbox import SandboxPolicyError, SandboxResult, WslBubblewrapRunner
from ai_chakravyuh.workspace_mcp import build_workspace_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


def test_runner_passes_exact_bytes_on_stdin(monkeypatch):
    seen = []
    monkeypatch.setattr(WslBubblewrapRunner, "_normalize_workspace", lambda self, path: path)

    def run(args, **kwargs):
        seen.append((args, kwargs))
        payload = kwargs["input"]
        return subprocess.CompletedProcess(
            args,
            0,
            json.dumps(
                {
                    "bytes": len(payload),
                    "characters": len(payload.decode()),
                    "lines": 1,
                    "words": 1,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "windows_mount_visible": False,
                }
            ).encode(),
            b"",
        )

    monkeypatch.setattr(subprocess, "run", run)
    payload = b"__import__('os').system('do-not-execute')"
    result = DocumentInspectionAdapter("Ubuntu", "/home/user/isolated").execute(payload)
    assert result.output["bytes"] == len(payload)
    args, options = seen[0]
    assert options["input"] == payload
    assert payload.decode() not in args
    assert INSPECT_PROGRAM in args
    assert "--unshare-all" in args and "--clearenv" in args
    assert "-I" in args


@pytest.mark.anyio
async def test_missing_sandbox_fails_without_host_execution(tmp_path, monkeypatch):
    workspace = tmp_path / "files"
    workspace.mkdir()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected process"))
    async with Client(build_workspace_server(workspace, tmp_path / "state")) as client:
        result = await client.call_tool("inspect_document", {"content": "hello"})
        assert result.is_error


@pytest.mark.anyio
async def test_sandbox_failure_audited_without_success(tmp_path, monkeypatch):
    workspace = tmp_path / "files"
    workspace.mkdir()
    monkeypatch.setattr(
        WslBubblewrapRunner,
        "run",
        lambda *a, **k: SandboxResult(
            returncode=137,
            stdout="",
            stderr="timeout",
            timed_out=True,
        ),
    )
    server = build_workspace_server(
        workspace,
        tmp_path / "state",
        sandbox_distribution="Ubuntu",
        sandbox_workspace="/home/user/isolated",
    )
    async with Client(server) as client:
        result = await client.call_tool("inspect_document", {"content": "private text"})
        assert result.is_error
        evidence = (await client.call_tool("workspace_security_evidence", {})).structured_content
        assert any(e["reason"] == "adapter_failed" for e in evidence["recent_events"])
        assert not any(e["reason"] == "executed" for e in evidence["recent_events"])
        assert "private text" not in str(evidence)


@pytest.mark.parametrize("data", [{}, {"bytes": 1}, "not an object"])
def test_invalid_sandbox_response_rejected(monkeypatch, data):
    monkeypatch.setattr(
        WslBubblewrapRunner,
        "run",
        lambda *a, **k: SandboxResult(
            returncode=0,
            stdout=json.dumps(data),
            stderr="",
        ),
    )
    with pytest.raises(SandboxPolicyError):
        DocumentInspectionAdapter("Ubuntu", "/home/user/isolated").execute(b"a")
