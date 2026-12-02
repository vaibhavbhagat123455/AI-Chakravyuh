import sqlite3
from uuid import UUID, uuid4

import pytest
from mcp import Client

from ai_chakravyuh.task_control import list_tasks, revoke_task
from ai_chakravyuh.workspace_mcp import build_workspace_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_operator_revoke_blocks_live_server_write(tmp_path, approve_workspace_write):
    workspace = tmp_path / "files"
    workspace.mkdir()
    state = tmp_path / "state"
    server = build_workspace_server(workspace, state)
    async with Client(server, elicitation_callback=approve_workspace_write) as client:
        status = (await client.call_tool("workspace_security_status", {})).structured_content
        task = UUID(status["task_id"])
        assert list_tasks(state)[0]["revoked"] is False
        result = revoke_task(state, task)
        assert result["audit"] == "recorded"
        status = (await client.call_tool("workspace_security_status", {})).structured_content
        assert status["revoked"] is True
        denied = await client.call_tool(
            "create_workspace_file",
            {
                "relative_path": "blocked.txt",
                "content": "must not write after revocation",
            },
        )
        assert denied.is_error
        assert not (workspace / "blocked.txt").exists()
        assert list_tasks(state)[0]["used_actions"] == 0
        evidence = (await client.call_tool("workspace_security_evidence", {})).structured_content
        assert any(
            event["reason"] == "operator_task_revoked" for event in evidence["recent_events"]
        )


def test_unknown_task_and_missing_state_not_created(tmp_path):
    with pytest.raises(sqlite3.Error):
        list_tasks(tmp_path / "missing")
    assert not (tmp_path / "missing").exists()
    workspace = tmp_path / "files"
    workspace.mkdir()
    state = tmp_path / "state"
    build_workspace_server(workspace, state)
    with pytest.raises(ValueError, match="does not exist"):
        revoke_task(state, uuid4())


def test_revocation_survives_audit_failure(tmp_path):
    workspace = tmp_path / "files"
    workspace.mkdir()
    state = tmp_path / "state"
    build_workspace_server(workspace, state)
    task = UUID(list_tasks(state)[0]["task_id"])
    with sqlite3.connect(state / "audit.sqlite3") as connection:
        connection.execute("DROP TABLE audit_events")
    result = revoke_task(state, task)
    assert result["revoked"] is True
    assert result["audit"].startswith("failed")
    assert list_tasks(state)[0]["revoked"] is True
