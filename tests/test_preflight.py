import json

import pytest
from mcp import Client
from mcp.types import ElicitResult

from ai_chakravyuh.preflight import PreflightFileAdapter
from ai_chakravyuh.workspace import LocalWorkspaceFileAdapter, WorkspaceWriteError
from ai_chakravyuh.workspace_mcp import build_workspace_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


def proposal(content="original"):
    return json.dumps({"relative_path": "report.txt", "content": content}).encode()


def test_preflight_is_exact_single_use_and_does_not_write(tmp_path):
    adapter = PreflightFileAdapter(LocalWorkspaceFileAdapter(tmp_path))
    original = adapter.stage(proposal())
    assert list(tmp_path.iterdir()) == []
    assert adapter.stage(proposal()) is original
    with pytest.raises(WorkspaceWriteError, match="missing"):
        adapter.execute(proposal("changed"))
    assert adapter.execute(proposal()).startswith("created:")
    assert (tmp_path / "report.txt").read_text() == "original"
    with pytest.raises(WorkspaceWriteError, match="consumed"):
        adapter.execute(proposal())


def test_preflight_expiry_is_not_refreshed_on_resume(tmp_path, monkeypatch):
    clock = [10.0]
    monkeypatch.setattr("ai_chakravyuh.preflight.time.monotonic", lambda: clock[0])
    adapter = PreflightFileAdapter(LocalWorkspaceFileAdapter(tmp_path))
    first = adapter.stage(proposal())
    clock[0] = 131.0
    assert adapter.stage(proposal()) == first
    with pytest.raises(WorkspaceWriteError, match="expired"):
        adapter.execute(proposal())
    assert not (tmp_path / "report.txt").exists()


def test_new_target_after_preflight_is_preserved(tmp_path):
    adapter = PreflightFileAdapter(LocalWorkspaceFileAdapter(tmp_path))
    adapter.stage(proposal())
    (tmp_path / "report.txt").write_text("other writer")
    with pytest.raises(WorkspaceWriteError, match="already exists"):
        adapter.execute(proposal())
    assert (tmp_path / "report.txt").read_text() == "other writer"


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_parent_change_during_approval_denies_actual_mcp_write(tmp_path, mode):
    workspace = tmp_path / "files"
    workspace.mkdir()
    (workspace / "reports").mkdir()

    async def approve(context, params):
        assert "Preflight state SHA-256" in params.message
        (workspace / "reports").rename(workspace / "old-reports")
        (workspace / "reports").mkdir()
        return ElicitResult(action="accept", content={"approve": True})

    async with Client(
        build_workspace_server(workspace, tmp_path / "state"),
        mode=mode,
        elicitation_callback=approve,
    ) as client:
        result = await client.call_tool(
            "create_workspace_file", {"relative_path": "reports/report.txt", "content": "text"}
        )
        assert result.is_error
        assert "preflight state changed" in str(result.content)
        evidence = (await client.call_tool("workspace_security_evidence", {})).structured_content
        assert any(e["reason"] == "adapter_failed" for e in evidence["recent_events"])
    assert list(workspace.rglob("*.txt")) == []
