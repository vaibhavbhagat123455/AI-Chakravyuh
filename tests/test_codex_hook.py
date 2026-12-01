import json
import sqlite3
import sys
from io import BytesIO, StringIO
from pathlib import Path

from ai_chakravyuh.audit import AuditLedger
from ai_chakravyuh.codex_hook import evaluate_pre_tool_use, main


def _event(tool_name: str, tool_input: dict[str, object] | None = None) -> bytes:
    return json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "codex-session-1",
            "tool_use_id": "tool-call-1",
            "tool_name": tool_name,
            "tool_input": tool_input or {},
        }
    ).encode()


def _write_policy(path: Path, allowed: list[str]) -> None:
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "policy_version": "local-demo-v1",
                "gateway_tool_prefix": "mcp__ai-chakravyuh-demo__",
                "allowed_tool_names": allowed,
            }
        ),
        encoding="utf-8",
    )


def test_codex_hook_allows_only_operator_listed_exact_mcp_tool(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    audit_path = tmp_path / "audit.sqlite3"
    _write_policy(policy_path, ["mcp__ai-chakravyuh-demo__security_status"])

    allowed = evaluate_pre_tool_use(
        _event("mcp__ai-chakravyuh-demo__security_status"),
        policy_path=policy_path,
        audit_path=audit_path,
    )
    blocked = evaluate_pre_tool_use(
        _event("mcp__other-server__delete_file", {"secret": "raw-argument-value"}),
        policy_path=policy_path,
        audit_path=audit_path,
    )

    assert allowed is None
    assert blocked["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert AuditLedger(audit_path).verify()[0] == 2
    with sqlite3.connect(audit_path) as connection:
        stored = " ".join(
            row[0] for row in connection.execute("SELECT event_json FROM audit_events")
        )
    assert "codex_tool_blocked_mcp__other-server__delete_file" in stored
    assert "raw-argument-value" not in stored


def test_codex_hook_denies_shell_and_missing_or_invalid_policies(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    audit_path = tmp_path / "audit.sqlite3"
    missing_policy = evaluate_pre_tool_use(
        _event("Bash", {"command": "Remove-Item important.txt"}),
        policy_path=policy_path,
        audit_path=audit_path,
    )
    assert missing_policy["hookSpecificOutput"]["permissionDecision"] == "deny"

    _write_policy(policy_path, ["Bash"])
    listed_shell = evaluate_pre_tool_use(
        _event("Bash", {"command": "Remove-Item important.txt"}),
        policy_path=policy_path,
        audit_path=audit_path,
    )
    assert listed_shell["hookSpecificOutput"]["permissionDecision"] == "deny"

    policy_path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    invalid_policy = evaluate_pre_tool_use(
        _event("mcp__any__tool"), policy_path=policy_path, audit_path=audit_path
    )
    assert invalid_policy["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_codex_hook_fails_closed_when_audit_storage_is_unavailable(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    _write_policy(policy_path, ["mcp__ai-chakravyuh-demo__security_status"])
    (tmp_path / "not-a-directory").write_text("blocking file", encoding="utf-8")
    blocked = evaluate_pre_tool_use(
        _event("mcp__ai-chakravyuh-demo__security_status"),
        policy_path=policy_path,
        audit_path=tmp_path / "not-a-directory" / "audit.sqlite3",
    )
    assert blocked["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "audit" in blocked["hookSpecificOutput"]["permissionDecisionReason"]


def test_codex_hook_denies_invalid_and_duplicate_event_json(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    audit_path = tmp_path / "audit.sqlite3"
    _write_policy(policy_path, [])
    for payload in (b"not-json", b'{"hook_event_name":"PreToolUse","hook_event_name":"Stop"}'):
        blocked = evaluate_pre_tool_use(payload, policy_path=policy_path, audit_path=audit_path)
        assert blocked["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_codex_hook_command_emits_codex_protocol_json(tmp_path: Path, monkeypatch) -> None:
    policy_path = tmp_path / "policy.json"
    audit_path = tmp_path / "audit.sqlite3"
    _write_policy(policy_path, [])
    monkeypatch.setenv("AI_CHAKRAVYUH_CODEX_POLICY", str(policy_path))
    monkeypatch.setenv("AI_CHAKRAVYUH_CODEX_AUDIT", str(audit_path))
    stdin = type("Input", (), {"buffer": BytesIO(_event("Bash"))})()
    stdout = StringIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)

    assert main() == 0
    response = json.loads(stdout.getvalue())
    assert response["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
