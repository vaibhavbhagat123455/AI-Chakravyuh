import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from ai_chakravyuh.demo_mcp import build_demo_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_mcp_demo_exposes_two_tools_and_real_allow_deny_effects(tmp_path: Path) -> None:
    server = build_demo_server(tmp_path)
    async with Client(server, raise_exceptions=True) as client:
        listed = await client.list_tools()
        names = {tool.name for tool in listed.tools}
        assert names == {"security_status", "try_synthetic_report"}

        status = await client.call_tool("security_status", {})
        assert status.structured_content["mode"] == "synthetic-local-demo"

        denied = await client.call_tool("try_synthetic_report", {"destination": "external"})
        assert denied.structured_content["allowed"] is False
        assert denied.structured_content["reason"] == "destination_clearance_exceeded"
        assert "dependency updates" not in str(denied.structured_content)
        assert not (tmp_path / "blocked_external.txt").exists()

        allowed = await client.call_tool("try_synthetic_report", {"destination": "internal"})
        assert allowed.structured_content["allowed"] is True
        assert allowed.structured_content["reason"] == "allowed"
        assert (tmp_path / "internal_report.txt").read_bytes().startswith(b"Synthetic private")


@pytest.mark.anyio
async def test_mcp_demo_works_over_real_stdio_subprocess(tmp_path: Path) -> None:
    child = StdioServerParameters(
        command=sys.executable,
        args=["-m", "ai_chakravyuh.demo_mcp"],
        env={"AI_CHAKRAVYUH_DEMO_DIR": str(tmp_path)},
    )
    async with Client(child) as client:
        result = await client.call_tool("try_synthetic_report", {"destination": "external"})
    assert result.structured_content["allowed"] is False
    assert not (tmp_path / "blocked_external.txt").exists()
