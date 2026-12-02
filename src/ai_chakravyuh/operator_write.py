"""User-run terminal client for workspace confirmation when a host cannot show forms."""

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters
from mcp.types import ElicitResult


def read_source(path: Path) -> str:
    with path.open("rb") as source:
        payload = source.read(262_145)
    if len(payload) > 262_144:
        raise ValueError("Source exceeds the 256 KiB workspace limit.")
    return payload.decode("utf-8")


def confirm_in_terminal(message: str) -> bool:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError(
            "Operator review requires an interactive terminal; piped approval is refused."
        )
    print(message)
    print("Type APPROVE to create this file, or press Enter to decline: ", end="", flush=True)
    return sys.stdin.readline(64).strip() == "APPROVE"


async def review_write(root: Path, state: Path, filename: str, content: str) -> dict:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Run this command yourself in an interactive terminal.")
    child = StdioServerParameters(
        command=sys.executable,
        args=["-m", "ai_chakravyuh.workspace_mcp"],
        env={
            "AI_CHAKRAVYUH_WORKSPACE_ROOT": str(root.resolve(strict=True)),
            "AI_CHAKRAVYUH_WORKSPACE_STATE": str(state.resolve()),
        },
    )

    async def review(context, params):
        # Accept only the expected boolean form from this locally launched server.
        schema = getattr(params, "requested_schema", {})
        if (
            getattr(params, "mode", "form") != "form"
            or set(schema.get("properties", {})) != {"approve"}
            or schema["properties"]["approve"].get("type") != "boolean"
        ):
            return ElicitResult(action="decline")
        approved = await asyncio.to_thread(confirm_in_terminal, params.message)
        return (
            ElicitResult(action="accept", content={"approve": True})
            if approved
            else ElicitResult(action="decline")
        )

    async with Client(child, elicitation_callback=review) as client:
        result = await client.call_tool(
            "create_workspace_file", {"relative_path": filename, "content": content}
        )
        if result.is_error:
            return {
                "allowed": False,
                "reason": "workspace_tool_error",
                "message": "The gateway rejected the request. Check filename and audit evidence.",
            }
        if result.structured_content is None:
            raise ValueError(
                "Server returned no structured result; inspect evidence before retrying."
            )
        return result.structured_content


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Review a real local file copy through the gateway"
    )
    parser.add_argument("--source", type=Path, required=True, help="Existing UTF-8 file to copy")
    parser.add_argument(
        "--filename", required=True, help="New relative filename inside the workspace"
    )
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path(os.environ.get("LOCALAPPDATA", Path.home()))
        / "AI-Chakravyuh"
        / "workspace-state",
    )
    args = parser.parse_args()
    try:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ValueError("Run this command yourself in an interactive terminal.")
        content = read_source(args.source)
        result = asyncio.run(review_write(args.workspace, args.state_dir, args.filename, content))
    except (OSError, ValueError) as exc:
        print(json.dumps({"allowed": False, "error": str(exc)}, ensure_ascii=True))
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        print("Review interrupted. Inspect workspace evidence before retrying an uncertain write.")
        raise SystemExit(130) from None
    print(json.dumps(result, indent=2, ensure_ascii=True))
    raise SystemExit(0 if result.get("allowed") is True else 1)


if __name__ == "__main__":
    main()
