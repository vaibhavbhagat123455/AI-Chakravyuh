import http.client
import json
import sqlite3
import threading
from datetime import datetime, timezone
from uuid import uuid4

from ai_chakravyuh.audit import AuditEvent, AuditLedger
from ai_chakravyuh.chat_monitor import ChatMonitor
from ai_chakravyuh.codex_hook import evaluate_pre_tool_use
from ai_chakravyuh.live_demo_ui import DemoHTTPServer


def _hook_call(policy, audit, name):
    return evaluate_pre_tool_use(
        json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "session_id": "fresh-company-chat",
                "tool_use_id": str(uuid4()),
                "tool_name": name,
                "tool_input": {"secret": "must-not-leak"},
            }
        ).encode(),
        policy_path=policy,
        audit_path=audit,
    )


def test_monitor_follows_real_hook_and_gateway_records_without_arguments(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    codex = tmp_path / ".codex"
    codex.mkdir()
    hooks = codex / "hooks.json"
    hooks.write_text("{}", encoding="utf-8")
    (codex / "config.toml").write_text(
        f"[hooks.state.'{hooks}:pre_tool_use:0:0']\nenabled = true\n",
        encoding="utf-8",
    )
    policy = state / "codex-tool-policy.json"
    policy.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "policy_version": "test-v1",
                "gateway_tool_prefix": "mcp__ai_chakravyuh_workspace__",
                "allowed_tool_names": ["mcp__ai_chakravyuh_workspace__workspace_security_status"],
            }
        ),
        encoding="utf-8",
    )
    hook_audit = state / "hook.sqlite3"
    gateway_audit = state / "gateway.sqlite3"
    AuditLedger(hook_audit).initialize()
    gateway = AuditLedger(gateway_audit)
    gateway.initialize()
    _hook_call(policy, hook_audit, "Bash")
    monitor = ChatMonitor(
        hook_path=hook_audit,
        gateway_path=gateway_audit,
        config_dir=codex,
        policy_path=policy,
    )
    assert monitor.snapshot()["timeline"] == []

    assert (
        _hook_call(policy, hook_audit, "mcp__ai_chakravyuh_workspace__workspace_security_status")
        is None
    )
    assert _hook_call(policy, hook_audit, "Bash") is not None
    task = uuid4()
    invocation = uuid4()
    for kind, reason in (("decision", "allowed"), ("outcome", "executed")):
        gateway.append(
            AuditEvent(
                task_id=task,
                invocation_id=invocation,
                occurred_at=datetime.now(timezone.utc),
                kind=kind,
                reason=reason,
                request_digest="0" * 64,
                policy_version="test-v1",
            )
        )
    result = monitor.snapshot()
    assert result["hook"]["integrity"] == "verified"
    assert result["gateway"]["integrity"] == "verified"
    assert result["configuration"]["enabled_in_user_config"] is True
    assert result["configuration"]["workspace_policy"] is True
    assert result["counts"] == {"allowed": 2, "blocked": 1, "executed": 1}
    assert "must-not-leak" not in json.dumps(result)
    assert "codex_tool_blocked_Bash" in {item["reason"] for item in result["timeline"]}

    server = DemoHTTPServer(None, monitor)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
        connection.request("GET", "/monitor")
        response = connection.getresponse()
        assert response.status == 200
        page = response.read()
        assert b'id="welcome-screen"' in page
        assert b'id="live-dashboard" hidden' in page
        assert b"Illustrative animation" in page
        connection.close()
        for path in (
            "/static/welcome.css",
            "/static/welcome-3d.js",
            "/static/vendor/three.module.min.js",
            "/static/vendor/three.core.min.js",
            "/assets/security-core-reference.png",
        ):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", path)
            asset = connection.getresponse()
            assert asset.status == 200, path
            assert asset.read(), path
            connection.close()
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
        connection.request("GET", "/api/monitor")
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["counts"]["blocked"] == 1
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    with sqlite3.connect(hook_audit) as connection:
        connection.execute("UPDATE audit_events SET event_hash = ? WHERE sequence = 2", ("1" * 64,))
    damaged = monitor.snapshot()
    assert damaged["hook"]["integrity"] == "failed"
    assert all(item["source"] != "Codex hook" for item in damaged["timeline"])
