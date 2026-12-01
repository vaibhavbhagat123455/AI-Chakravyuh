import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from ai_chakravyuh.workspace_mcp import build_workspace_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_workspace_server_creates_real_file_and_reports_verified_audit(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    server = build_workspace_server(workspace, state)

    async with Client(server, raise_exceptions=True) as client:
        listed = await client.list_tools()
        assert {tool.name for tool in listed.tools} == {
            "workspace_security_status",
            "create_workspace_file",
            "workspace_security_evidence",
            "export_workspace_evidence",
            "verify_workspace_evidence",
        }
        status = await client.call_tool("workspace_security_status", {})
        assert status.structured_content["mode"] == "real-local-workspace"
        created = await client.call_tool(
            "create_workspace_file",
            {"relative_path": "review.txt", "content": "actual workspace artifact\n"},
        )
        assert created.structured_content["allowed"] is True
        assert created.structured_content["reason"] == "allowed"
        assert (workspace / "review.txt").read_text(
            encoding="utf-8"
        ) == "actual workspace artifact\n"
        evidence = await client.call_tool("workspace_security_evidence", {})
        assert evidence.structured_content["integrity"] == "verified"
        assert evidence.structured_content["raw_content_stored"] is False
        assert evidence.structured_content["event_count"] == 3
        assert "actual workspace artifact" not in str(evidence.structured_content)
        exported = await client.call_tool("export_workspace_evidence", {})
        assert exported.structured_content["integrity"] == "verified"
        verified = await client.call_tool(
            "verify_workspace_evidence",
            {"bundle_json": exported.structured_content["bundle_json"]},
        )
        assert verified.structured_content["integrity"] == "verified"


def test_workspace_cannot_include_security_state(tmp_path: Path):
    with pytest.raises(ValueError, match="must be separate"):
        build_workspace_server(tmp_path, tmp_path / "state")


@pytest.mark.anyio
async def test_workspace_runs_over_stdio(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    child = StdioServerParameters(
        command=sys.executable,
        args=["-m", "ai_chakravyuh.workspace_mcp"],
        env={
            "AI_CHAKRAVYUH_WORKSPACE_ROOT": str(workspace),
            "AI_CHAKRAVYUH_WORKSPACE_STATE": str(tmp_path / "state"),
        },
    )
    async with Client(child) as client:
        result = await client.call_tool(
            "create_workspace_file", {"relative_path": "transport.txt", "content": "stdio output"}
        )
    assert result.structured_content["allowed"] is True
    assert (workspace / "transport.txt").read_bytes() == b"stdio output"


@pytest.mark.anyio
async def test_workspace_server_rejects_path_escape_and_existing_file(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "existing.txt").write_text("keep", encoding="utf-8")

    async with Client(
        build_workspace_server(workspace, tmp_path / "state"), raise_exceptions=True
    ) as client:
        escaped = await client.call_tool(
            "create_workspace_file", {"relative_path": "../escape.txt", "content": "no"}
        )
        assert escaped.is_error
        assert not (tmp_path / "escape.txt").exists()
        overwrite = await client.call_tool(
            "create_workspace_file", {"relative_path": "existing.txt", "content": "replace"}
        )
        assert overwrite.is_error
        assert "overwrite is disabled" in str(overwrite.content)
        assert (workspace / "existing.txt").read_text(encoding="utf-8") == "keep"
