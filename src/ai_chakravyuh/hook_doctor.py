"""Check hook policy and documented fixtures without enabling desktop hooks."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from ai_chakravyuh.audit import AuditLedger
from ai_chakravyuh.codex_hook import _load_policy, default_state_dir, evaluate_pre_tool_use


def check_hook(policy_path: Path) -> dict[str, object]:
    report: dict[str, object] = {
        "scope": "Local policy and documented fixture check; not a live host coverage test",
        "configuration_changed": False,
        "checks": {},
    }
    checks: dict[str, bool] = {}
    report["checks"] = checks
    try:
        policy = _load_policy(policy_path)
    except Exception:
        checks["valid_policy"] = False
        report["passed"] = False
        return report
    checks["valid_policy"] = True
    report["gateway_tool_prefix"] = policy.gateway_tool_prefix
    report["allowed_tool_count"] = len(policy.allowed_tool_names)
    with TemporaryDirectory(prefix="chakravyuh-hook-check-") as directory:
        audit = Path(directory) / "audit.sqlite3"
        names = [*policy.allowed_tool_names, "Bash", "mcp__unapproved__tool"]
        for index, name in enumerate(names):
            payload = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "hook-doctor-fixture",
                    "tool_use_id": str(index),
                    "turn_id": "fixture-turn",
                    "cwd": str(Path(directory)),
                    "transcript_path": None,
                    "model": "fixture-model",
                    "permission_mode": "bypassPermissions",
                    "tool_name": name,
                    "tool_input": {},
                }
            ).encode()
            result = evaluate_pre_tool_use(payload, policy_path=policy_path, audit_path=audit)
            expected_allow = name in policy.allowed_tool_names
            checks[f"fixture_{index + 1}"] = (result is None) == expected_allow
        checks["fixture_audit"] = AuditLedger(audit).verify()[0] == len(names)
    report["passed"] = all(checks.values())
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--policy", type=Path, default=default_state_dir() / "codex-tool-policy.json"
    )
    args = parser.parse_args()
    result = check_hook(args.policy)
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
