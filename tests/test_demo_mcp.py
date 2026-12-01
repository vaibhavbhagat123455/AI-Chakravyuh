import os
import sqlite3
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from ai_chakravyuh.codex_hook import evaluate_pre_tool_use
from ai_chakravyuh.demo_mcp import build_demo_server


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_mcp_demo_exposes_evidence_and_real_allow_deny_effects(tmp_path: Path) -> None:
    server = build_demo_server(tmp_path)
    async with Client(server, raise_exceptions=True) as client:
        listed = await client.list_tools()
        names = {tool.name for tool in listed.tools}
        assert names == {
            "security_status",
            "security_evidence",
            "codex_hook_evidence",
            "export_security_evidence",
            "verify_security_evidence",
            "try_synthetic_report",
        }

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

        evidence = await client.call_tool("security_evidence", {})
        summary = evidence.structured_content
        assert summary["audit_integrity"] == "verified"
        assert summary["audit_event_count"] == 4
        assert len(summary["audit_head_sha256"]) == 64
        assert summary["internal_report_written"] is True
        assert summary["external_report_written"] is False
        assert [event["stage"] for event in summary["recent_events"]] == [
            "outcome",
            "execution_started",
            "decision",
            "decision",
        ]
        assert "dependency updates" not in str(summary)

        exported = await client.call_tool("export_security_evidence", {})
        assert exported.structured_content["verified_before_export"] is True
        assert exported.structured_content["verification_key_persistent"] is (
            os.name == "nt" or os.environ.get("AI_CHAKRAVYUH_DEMO_CHECKPOINT_KEY") is not None
        )
        verified = await client.call_tool(
            "verify_security_evidence",
            {"bundle_json": exported.structured_content["bundle_json"]},
        )
        assert verified.structured_content["integrity"] == "verified"
        restarted_server = build_demo_server(tmp_path)
        async with Client(restarted_server, raise_exceptions=True) as restarted_client:
            verified_after_restart = await restarted_client.call_tool(
                "verify_security_evidence",
                {"bundle_json": exported.structured_content["bundle_json"]},
            )
        assert verified_after_restart.structured_content["integrity"] == "verified"
        tampered = exported.structured_content["bundle_json"].replace(
            '"reason":"allowed"', '"reason":"denied"', 1
        )
        rejected = await client.call_tool("verify_security_evidence", {"bundle_json": tampered})
        assert rejected.is_error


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


@pytest.mark.anyio
async def test_mcp_evidence_refuses_tampered_audit(tmp_path: Path) -> None:
    server = build_demo_server(tmp_path)
    async with Client(server, raise_exceptions=True) as client:
        await client.call_tool("try_synthetic_report", {"destination": "external"})
        with sqlite3.connect(tmp_path / "audit.sqlite3") as connection:
            connection.execute(
                "UPDATE audit_events SET event_hash = ? WHERE sequence = 1", ("0" * 64,)
            )
        result = await client.call_tool("security_evidence", {})
        assert result.is_error
        assert "verified" not in str(result)


@pytest.mark.anyio
async def test_codex_hook_evidence_is_visible_without_raw_arguments(
    tmp_path: Path, monkeypatch
) -> None:
    hook_audit_path = tmp_path / "codex-hook-audit.sqlite3"
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        '{"schema_version":1,"policy_version":"codex-v1",'
        '"gateway_tool_prefix":"mcp__ai-chakravyuh-demo__",'
        '"allowed_tool_names":["mcp__ai-chakravyuh-demo__security_status"]}',
        encoding="utf-8",
    )
    monkeypatch.setenv("AI_CHAKRAVYUH_CODEX_AUDIT", str(hook_audit_path))
    first = (
        b'{"hook_event_name":"PreToolUse","session_id":"session-1",'
        b'"tool_use_id":"call-1","tool_name":"mcp__ai-chakravyuh-demo__security_status",'
        b'"tool_input":{"token":"private-value"}}'
    )
    second = first.replace(b"security_status", b"private_read")
    assert evaluate_pre_tool_use(first, policy_path=policy_path, audit_path=hook_audit_path) is None
    assert (
        evaluate_pre_tool_use(second, policy_path=policy_path, audit_path=hook_audit_path)
        is not None
    )

    async with Client(build_demo_server(tmp_path), raise_exceptions=True) as client:
        result = await client.call_tool("codex_hook_evidence", {})
    evidence = result.structured_content
    assert evidence["audit_integrity"] == "verified"
    assert evidence["audit_event_count"] == 2
    assert evidence["raw_tool_arguments_stored"] is False
    assert "codex_tool_blocked_mcp__ai-chakravyuh-demo__private_read" in str(
        evidence["recent_decisions"]
    )
    assert "private-value" not in str(evidence)


def test_demo_checkpoint_key_must_be_exactly_32_bytes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_CHAKRAVYUH_DEMO_CHECKPOINT_KEY", "11" * 31)
    with pytest.raises(ValueError, match="64 hexadecimal characters"):
        build_demo_server(tmp_path)
