import json
import sqlite3
import sys
from io import BytesIO, StringIO
from pathlib import Path

import pytest

from ai_chakravyuh.audit import AuditLedger
from ai_chakravyuh.codex_hook import evaluate_pre_tool_use, main
from ai_chakravyuh.hook_doctor import check_hook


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
    stderr = StringIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    assert main() == 2
    response = json.loads(stdout.getvalue())
    assert response["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "blocked tool 'Bash'" in stderr.getvalue()


def test_codex_hook_command_allows_exact_tool_silently(tmp_path: Path, monkeypatch) -> None:
    policy_path = tmp_path / "policy.json"
    audit_path = tmp_path / "audit.sqlite3"
    tool_name = "mcp__ai-chakravyuh-demo__security_status"
    _write_policy(policy_path, [tool_name])
    monkeypatch.setenv("AI_CHAKRAVYUH_CODEX_POLICY", str(policy_path))
    monkeypatch.setenv("AI_CHAKRAVYUH_CODEX_AUDIT", str(audit_path))
    monkeypatch.setattr(sys, "stdin", type("Input", (), {"buffer": BytesIO(_event(tool_name))})())
    stdout, stderr = StringIO(), StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)
    assert main() == 0
    assert stdout.getvalue() == ""
    assert stderr.getvalue() == ""
    assert AuditLedger(audit_path).verify()[0] == 1


def test_hook_doctor_checks_fixtures_without_mutating_policy(tmp_path):
    policy = tmp_path / "policy.json"
    assert check_hook(policy)["passed"] is False
    assert not policy.exists()
    _write_policy(policy, ["mcp__ai-chakravyuh-demo__security_status"])
    original = policy.read_bytes()
    result = check_hook(policy)
    assert result["passed"] is True
    assert result["configuration_changed"] is False
    assert "not a live host" in result["scope"]
    assert policy.read_bytes() == original
    assert list(tmp_path.iterdir()) == [policy]


@pytest.mark.parametrize("tool_input", [{"command": "secret text"}, "patch text", None, [1]])
def test_documented_host_metadata_does_not_change_allowlist(tmp_path, tool_input):
    policy = tmp_path / "policy.json"
    audit = tmp_path / "audit.sqlite3"
    name = "mcp__ai-chakravyuh-demo__security_status"
    _write_policy(policy, [name])
    event = json.loads(_event(name))
    event.update(
        cwd="C:/private/workspace",
        transcript_path="C:/private/transcript.jsonl",
        model="host-model",
        turn_id="turn-123",
        permission_mode="bypassPermissions",
        tool_input=tool_input,
    )
    assert (
        evaluate_pre_tool_use(json.dumps(event).encode(), policy_path=policy, audit_path=audit)
        is None
    )
    event["tool_name"] = "Bash"
    result = evaluate_pre_tool_use(json.dumps(event).encode(), policy_path=policy, audit_path=audit)
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    with sqlite3.connect(audit) as connection:
        stored = str(connection.execute("SELECT event_json FROM audit_events").fetchall())
    assert "private" not in stored
    assert "secret text" not in stored
    assert "patch text" not in stored


def test_hook_diagnoses_policy_and_payload_separately(tmp_path):
    policy = tmp_path / "missing.json"
    audit = tmp_path / "audit.sqlite3"
    for payload in (b"{}", _event("Bash")):
        result = evaluate_pre_tool_use(payload, policy_path=policy, audit_path=audit)
        assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    reasons = {event.reason for event in AuditLedger(audit).recent_events(10)}
    assert reasons == {"codex_hook_policy_invalid", "codex_hook_payload_invalid"}


@pytest.mark.parametrize(
    "change", [{"cwd": 123}, {"permission_mode": "allow_all"}, {"unknown_permission": "allow"}]
)
def test_invalid_envelope_metadata_remains_denied(tmp_path, change):
    policy = tmp_path / "policy.json"
    name = "mcp__ai-chakravyuh-demo__security_status"
    _write_policy(policy, [name])
    event = json.loads(_event(name)) | change
    result = evaluate_pre_tool_use(
        json.dumps(event).encode(), policy_path=policy, audit_path=tmp_path / "audit.sqlite3"
    )
    assert "invalid hook input" in result["hookSpecificOutput"]["permissionDecisionReason"]
