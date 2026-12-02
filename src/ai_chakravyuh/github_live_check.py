"""Make one fixed, metadata-only private GitHub read through the real MCP gateway."""

import asyncio
import json
import os
from pathlib import Path

from mcp import Client

from ai_chakravyuh.protected_credentials import open_windows_broker
from ai_chakravyuh.workspace_mcp import build_workspace_server


async def check() -> dict[str, object]:
    root = os.environ.get("AI_CHAKRAVYUH_WORKSPACE_ROOT")
    vault = os.environ.get("AI_CHAKRAVYUH_GITHUB_VAULT")
    if not root or not vault:
        raise ValueError("Workspace root and GitHub vault must be configured")
    state = Path(
        os.environ.get(
            "AI_CHAKRAVYUH_WORKSPACE_STATE",
            Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AI-Chakravyuh" / "workspace-state",
        )
    )
    server = build_workspace_server(
        Path(root),
        state,
        github_broker=open_windows_broker(Path(vault)),
        sandbox_distribution=os.environ.get("AI_CHAKRAVYUH_WSL_DISTRO"),
        sandbox_workspace=os.environ.get("AI_CHAKRAVYUH_LINUX_WORKSPACE"),
    )
    async with Client(server) as client:
        status = (await client.call_tool("workspace_security_status", {})).structured_content
        response = await client.call_tool("read_private_repo_readme", {})
        if response.is_error or not response.structured_content:
            return {
                "allowed": False,
                "detail": "Gateway or GitHub read failed; no private data returned",
            }
        result = response.structured_content
        evidence = (await client.call_tool("workspace_security_evidence", {})).structured_content
        metadata = result.get("metadata") or {}
        if (
            result.get("allowed") is not True
            or metadata.get("raw_content_returned") is not False
            or evidence.get("integrity") != "verified"
        ):
            return {"allowed": False, "detail": "Response or audit verification failed"}
        return {
            "allowed": True,
            "task_id": status["task_id"],
            "repository": metadata["repository"],
            "path": metadata["path"],
            "bytes": metadata["bytes"],
            "sha256": metadata["sha256"],
            "raw_content_returned": False,
            "audit_integrity": "verified",
        }


def main() -> None:
    try:
        result = asyncio.run(check())
    except Exception:
        result = {"allowed": False, "detail": "Setup or connection failed; no secret printed"}
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["allowed"] else 1)


if __name__ == "__main__":
    main()
