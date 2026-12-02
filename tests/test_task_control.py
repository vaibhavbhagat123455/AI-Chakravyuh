import sqlite3
from uuid import UUID, uuid4

import pytest
from mcp import Client

from ai_chakravyuh.audit import AuditIntegrityError
from ai_chakravyuh.task_control import contain_denial_burst, list_tasks, revoke_task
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


@pytest.mark.anyio
async def test_operator_containment_uses_verified_real_gateway_denials(tmp_path):
    workspace = tmp_path / "files"
    workspace.mkdir()
    state = tmp_path / "state"
    async with Client(build_workspace_server(workspace, state)) as client:
        task = UUID(
            (await client.call_tool("workspace_security_status", {})).structured_content["task_id"]
        )
        clean = contain_denial_burst(state, task)
        assert clean["audit_integrity"] == "verified"
        assert clean["burst_detected"] is False
        assert clean["revoked"] is False
        for index in range(3):
            denied = await client.call_tool(
                "read_web_reference", {"reference_id": f"unlisted-{index}"}
            )
            assert denied.is_error
        contained = contain_denial_burst(state, task)
        assert contained["burst_detected"] is True
        assert contained["distinct_denials"] == 3
        assert contained["revoked"] is True
        assert contained["audit"] == "recorded"
        assert contained["reason"] == "operator_denial_burst_contained"
        assert contain_denial_burst(state, task)["effect"] == "Task was already revoked"
        status = (await client.call_tool("workspace_security_status", {})).structured_content
        assert status["revoked"] is True
        blocked = await client.call_tool("read_web_reference", {"reference_id": "python-robots"})
        assert blocked.is_error
        evidence = (await client.call_tool("workspace_security_evidence", {})).structured_content
        assert any(
            event["reason"] == "operator_denial_burst_contained"
            for event in evidence["recent_events"]
        )


def test_containment_refuses_corrupt_audit_without_revoking(tmp_path):
    workspace = tmp_path / "files"
    workspace.mkdir()
    state = tmp_path / "state"
    build_workspace_server(workspace, state)
    task = UUID(list_tasks(state)[0]["task_id"])
    with sqlite3.connect(state / "audit.sqlite3") as connection:
        connection.execute(
            "INSERT INTO audit_events (event_json, previous_hash, event_hash) VALUES (?, ?, ?)",
            ("{}", "0" * 64, "0" * 64),
        )
    with pytest.raises(AuditIntegrityError):
        contain_denial_burst(state, task)
    assert list_tasks(state)[0]["revoked"] is False
