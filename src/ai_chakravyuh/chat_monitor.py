"""Read-only, redacted live view of local Codex hook and workspace audit events."""

from pathlib import Path

import tomllib

from ai_chakravyuh.audit import AuditLedger
from ai_chakravyuh.codex_hook import _load_policy


def _audit_snapshot(path: Path, since: int) -> dict:
    if not path.is_file():
        return {"integrity": "not_configured", "event_count": 0, "head": None, "events": []}
    try:
        sequence, head, recent = AuditLedger(path, read_only=True).recent_snapshot(1000)
    except Exception:
        return {"integrity": "failed", "event_count": 0, "head": None, "events": []}
    events = []
    for index, event in enumerate(recent):
        if sequence - index <= since or event.kind == "execution_started":
            continue
        events.append(
            {
                "time": event.occurred_at.isoformat(),
                "kind": event.kind,
                "reason": event.reason,
                "session": str(event.task_id)[:8],
            }
        )
    return {
        "integrity": "verified",
        "event_count": sequence,
        "head": head[:16],
        "events": events,
        "truncated": sequence - since > 1000,
    }


def _hook_configuration(config_path: Path, hooks_path: Path, policy_path: Path) -> dict:
    """Do not infer that a hook ran from configuration alone."""
    configured = hooks_path.is_file()
    enabled = False
    try:
        config = tomllib.loads(config_path.read_text("utf-8"))
        states = config.get("hooks", {}).get("state", {})
        target = str(hooks_path).lower()
        enabled = any(
            isinstance(value, dict) and value.get("enabled") is True
            for key, value in states.items()
            if target in key.lower()
        )
    except (OSError, ValueError, TypeError):
        pass
    try:
        policy = _load_policy(policy_path)
        workspace_policy = policy.gateway_tool_prefix == "mcp__ai_chakravyuh_workspace__"
    except Exception:
        workspace_policy = False
    return {
        "configured": configured,
        "enabled_in_user_config": enabled,
        "workspace_policy": workspace_policy,
    }


class ChatMonitor:
    """Start from each source's current head; show only new redacted records."""

    def __init__(self, *, hook_path: Path, gateway_path: Path, config_dir: Path, policy_path: Path):
        self.hook_path = hook_path
        self.gateway_path = gateway_path
        self.config_dir = config_dir
        self.policy_path = policy_path
        self.hook_baseline = _audit_snapshot(hook_path, 0)["event_count"]
        self.gateway_baseline = _audit_snapshot(gateway_path, 0)["event_count"]

    def snapshot(self) -> dict:
        hook = _audit_snapshot(self.hook_path, self.hook_baseline)
        gateway = _audit_snapshot(self.gateway_path, self.gateway_baseline)
        timeline = [
            {"source": source, **event}
            for source, snapshot in (("Codex hook", hook), ("Gateway", gateway))
            for event in snapshot["events"]
        ]
        timeline.sort(key=lambda item: item["time"], reverse=True)
        decisions = [item for item in timeline if item["kind"] == "decision"]
        return {
            "hook": {key: value for key, value in hook.items() if key != "events"},
            "gateway": {key: value for key, value in gateway.items() if key != "events"},
            "configuration": _hook_configuration(
                self.config_dir / "config.toml",
                self.config_dir / "hooks.json",
                self.policy_path,
            ),
            "counts": {
                "allowed": sum(
                    item["reason"] == "allowed" or item["reason"].startswith("codex_tool_allowed_")
                    for item in decisions
                ),
                "blocked": sum(
                    item["reason"].startswith("codex_tool_blocked_")
                    or item["reason"] not in {"allowed"}
                    and not item["reason"].startswith("codex_tool_allowed_")
                    for item in decisions
                ),
                "executed": sum(
                    item["source"] == "Gateway"
                    and item["kind"] == "outcome"
                    and item["reason"] == "executed"
                    for item in timeline
                ),
            },
            "timeline": timeline[:100],
            "since_launch_only": True,
            "host_coverage_verified": False,
        }
