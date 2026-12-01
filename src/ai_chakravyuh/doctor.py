"""Inspect local workspace setup without executing configured commands or changing policy."""

import argparse
import json
import os
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import tomllib


def diagnose(config_path: Path) -> dict:
    checks = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    def finish() -> dict:
        return {
            "configuration_checks_passed": not any(c["status"] == "fail" for c in checks),
            "desktop_connection_verified": False,
            "checks": checks,
            "next_step": (
                "Resolve failed checks and run this command again."
                if any(c["status"] == "fail" for c in checks)
                else "Reload the desktop host, then call workspace_security_status."
            ),
            "scope": (
                "Local user config only; excludes project/managed overrides, hooks, "
                "write permissions and host isolation."
            ),
        }

    for package in ("mcp", "pydantic", "cryptography", "z3-solver"):
        try:
            version(package)
            add(package, "pass", "Installed in the Python environment running this command.")
        except PackageNotFoundError:
            add(package, "fail", "Missing dependency. Run uv sync --locked from the repository.")

    try:
        with config_path.open("rb") as stream:
            raw = stream.read(1_048_577)
        if len(raw) > 1_048_576:
            raise ValueError("oversized configuration")
        config = tomllib.loads(raw.decode("utf-8"))
        servers = config.get("mcp_servers", {})
        entry = servers.get("ai-chakravyuh-workspace") if isinstance(servers, dict) else None
    except (OSError, ValueError):
        add("config", "fail", "Cannot read valid TOML config (limit 1 MiB). Check --config.")
        return finish()

    if not isinstance(entry, dict) or entry.get("enabled", True) is not True:
        add(
            "registration",
            "fail",
            "Workspace MCP entry is missing or disabled. Follow README setup.",
        )
        return finish()
    add("registration", "pass", "Workspace server is enabled in the inspected config.")
    command = entry.get("command")
    try:
        command_ok = (
            isinstance(command, str) and Path(command).is_absolute() and Path(command).is_file()
        )
    except (OSError, ValueError):
        command_ok = False
    if command_ok and entry.get("args") == ["-m", "ai_chakravyuh.workspace_mcp"]:
        add(
            "launch",
            "pass",
            "Configured executable exists and selects the workspace module; not executed.",
        )
    else:
        add(
            "launch",
            "fail",
            "Expected an absolute Python executable with -m ai_chakravyuh.workspace_mcp.",
        )

    env = entry.get("env", {})
    if not isinstance(env, dict):
        add("environment", "fail", "The server env setting must be a TOML table.")
        return finish()
    root_value = env.get("AI_CHAKRAVYUH_WORKSPACE_ROOT")
    default_state = str(
        Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AI-Chakravyuh" / "workspace-state"
    )
    state_value = env.get(
        "AI_CHAKRAVYUH_WORKSPACE_STATE",
        os.environ.get("AI_CHAKRAVYUH_WORKSPACE_STATE", default_state),
    )
    if not isinstance(root_value, str) or not root_value or not isinstance(state_value, str):
        add("workspace", "fail", "Set an explicit workspace root in the MCP entry's env table.")
        return finish()
    try:
        root = Path(root_value)
        state = Path(state_value)
        if not root.is_absolute() or not state.is_absolute():
            raise ValueError("relative directory")
        root, state = root.resolve(), state.resolve()
        if not root.is_dir():
            add("workspace", "fail", "Configured workspace must be an existing directory.")
        else:
            add("workspace", "pass", "Workspace directory exists. Write permission was not probed.")
        if root.is_relative_to(state) or state.is_relative_to(root):
            add(
                "state_separation",
                "fail",
                "Workspace and security state must not contain each other.",
            )
            return finish()
        add("state_separation", "pass", "Workspace and security state are separate directories.")
        if state.exists() and not state.is_dir():
            add("state", "fail", "Security state path is a file; choose a separate directory.")
            return finish()
        audit_path = state / "audit.sqlite3"
        if not audit_path.is_file():
            add(
                "audit",
                "pending",
                "No audit database yet. Start the MCP server and make a workspace call.",
            )
        else:
            try:
                from ai_chakravyuh.audit import AuditLedger

                count, _ = AuditLedger(audit_path, read_only=True).verify()
                add(
                    "audit",
                    "pass",
                    f"Verified hash chain with {count} events; external checkpoint not checked.",
                )
            except Exception:
                add(
                    "audit",
                    "fail",
                    "Audit verification failed or database is inaccessible. "
                    "Preserve it for inspection.",
                )
    except (OSError, ValueError, RuntimeError):
        add(
            "paths",
            "fail",
            "Invalid or inaccessible directory configuration. Check the two configured paths.",
        )
    return finish()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check local workspace MCP setup without changing it"
    )
    default_config = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")) / "config.toml"
    parser.add_argument("--config", type=Path, default=default_config)
    parser.add_argument("--json", action="store_true", help="Print a machine-readable report")
    args = parser.parse_args()
    report = diagnose(args.config)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for check in report["checks"]:
            print(f"[{check['status'].upper()}] {check['name']}: {check['detail']}")
        print(report["next_step"])
        print(report["scope"])
    sys.exit(0 if report["configuration_checks_passed"] else 1)


if __name__ == "__main__":
    main()
