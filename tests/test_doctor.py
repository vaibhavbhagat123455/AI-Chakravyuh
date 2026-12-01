import json
import sqlite3
import sys
from datetime import datetime, timezone
from uuid import uuid4

from ai_chakravyuh.audit import AuditEvent, AuditLedger
from ai_chakravyuh.doctor import diagnose


def config_for(tmp_path, *, overlapping=False):
    root = tmp_path / "files"
    root.mkdir()
    state = root / "state" if overlapping else tmp_path / "state"
    config = tmp_path / "config.toml"
    config.write_text(
        "[mcp_servers.ai-chakravyuh-workspace]\n"
        f"command = {json.dumps(sys.executable)}\n"
        'args = ["-m", "ai_chakravyuh.workspace_mcp"]\n'
        "[mcp_servers.ai-chakravyuh-workspace.env]\n"
        f"AI_CHAKRAVYUH_WORKSPACE_ROOT = {json.dumps(str(root))}\n"
        f"AI_CHAKRAVYUH_WORKSPACE_STATE = {json.dumps(str(state))}\n"
        'UNRELATED_SECRET = "do-not-display-this"\n',
        encoding="utf-8",
    )
    return config, state


def test_unstarted_setup_is_pending_without_creating_state_or_exposing_secrets(tmp_path):
    config, state = config_for(tmp_path)
    before = config.read_bytes()
    report = diagnose(config)
    assert report["configuration_checks_passed"] is True
    assert report["desktop_connection_verified"] is False
    assert any(c["name"] == "audit" and c["status"] == "pending" for c in report["checks"])
    assert not state.exists()
    assert config.read_bytes() == before
    assert "do-not-display-this" not in json.dumps(report)


def test_overlapping_workspace_and_security_state_fails(tmp_path):
    config, _ = config_for(tmp_path, overlapping=True)
    report = diagnose(config)
    assert report["configuration_checks_passed"] is False
    assert any(c["name"] == "state_separation" and c["status"] == "fail" for c in report["checks"])


def test_audit_tampering_is_reported(tmp_path):
    config, state = config_for(tmp_path)
    state.mkdir()
    ledger = AuditLedger(state / "audit.sqlite3")
    ledger.initialize()
    ledger.append(
        AuditEvent(
            task_id=uuid4(),
            invocation_id=uuid4(),
            occurred_at=datetime.now(timezone.utc),
            kind="decision",
            reason="allowed",
            request_digest="a" * 64,
            policy_version="workspace-v1",
        )
    )
    assert diagnose(config)["configuration_checks_passed"] is True
    with sqlite3.connect(state / "audit.sqlite3") as connection:
        connection.execute("UPDATE audit_events SET event_hash = ?", ("0" * 64,))
    report = diagnose(config)
    assert report["configuration_checks_passed"] is False
    assert any(c["name"] == "audit" and c["status"] == "fail" for c in report["checks"])


def test_invalid_config_does_not_echo_content(tmp_path):
    config = tmp_path / "config.toml"
    config.write_text('secret = "do-not-display-this"\n[broken', encoding="utf-8")
    report = diagnose(config)
    assert report["configuration_checks_passed"] is False
    assert "do-not-display-this" not in json.dumps(report)


def test_read_only_ledger_never_creates_missing_database(tmp_path):
    import pytest

    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(sqlite3.OperationalError):
        AuditLedger(missing, read_only=True).verify()
    assert not missing.exists()
