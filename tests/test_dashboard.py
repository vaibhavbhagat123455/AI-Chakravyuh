import sqlite3
from pathlib import Path

import pytest
from mcp import Client

from ai_chakravyuh.audit import AuditIntegrityError
from ai_chakravyuh.dashboard import render_dashboard
from ai_chakravyuh.demo_mcp import build_demo_server
from ai_chakravyuh.workspace_mcp import build_workspace_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_dashboard_shows_verdicts_without_report_content(tmp_path: Path) -> None:
    server = build_demo_server(tmp_path)
    async with Client(server, raise_exceptions=True) as client:
        await client.call_tool("try_synthetic_report", {"destination": "external"})
        await client.call_tool("try_synthetic_report", {"destination": "internal"})

    output = render_dashboard(tmp_path, tmp_path / "dashboard.html")
    html = output.read_text(encoding="utf-8")
    assert "destination clearance exceeded" in html
    assert "Recorded completions" in html
    assert "Written" in html
    assert "Verified" in html
    assert "Synthetic private repository review" not in html
    assert "default-src 'none'" in html


def test_dashboard_refuses_modified_audit_history(tmp_path: Path) -> None:
    build_demo_server(tmp_path)
    with sqlite3.connect(tmp_path / "audit.sqlite3") as connection:
        connection.execute(
            "INSERT INTO audit_events (sequence, event_json, previous_hash, event_hash) "
            "VALUES (1, '{}', ?, ?)",
            ("0" * 64, "f" * 64),
        )
    with pytest.raises(AuditIntegrityError):
        render_dashboard(tmp_path, tmp_path / "dashboard.html")
    assert not (tmp_path / "dashboard.html").exists()


@pytest.mark.anyio
async def test_workspace_dashboard_distinguishes_completions_and_failures(
    tmp_path: Path, approve_workspace_write
):
    workspace = tmp_path / "files"
    workspace.mkdir()
    state = tmp_path / "state"
    async with Client(
        build_workspace_server(workspace, state), elicitation_callback=approve_workspace_write
    ) as client:
        await client.call_tool(
            "create_workspace_file", {"relative_path": "review.txt", "content": "private content"}
        )
        await client.call_tool(
            "create_workspace_file", {"relative_path": "review.txt", "content": "replacement"}
        )
    output = render_dashboard(state, state / "dashboard.html", workspace=True)
    html = output.read_text(encoding="utf-8")
    assert "Real local workspace" in html
    assert "adapter failed" in html
    assert 'Recorded completions</div><div class="value">1' in html
    assert 'Failed executions</div><div class="value" style="font-size: 22px">1' in html
    assert "private content" not in html
    assert "replacement" not in html.replace("history replacement", "")
