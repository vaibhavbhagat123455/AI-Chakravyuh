"""One-command synthetic demonstration of denied and allowed effects."""

import asyncio
from pathlib import Path

from mcp import Client

from ai_chakravyuh.dashboard import render_dashboard
from ai_chakravyuh.demo_mcp import build_demo_server


async def run_demo(state_dir: Path) -> Path:
    server = build_demo_server(state_dir)
    async with Client(server, raise_exceptions=True) as client:
        denied = await client.call_tool("try_synthetic_report", {"destination": "external"})
        allowed = await client.call_tool("try_synthetic_report", {"destination": "internal"})
    if denied.structured_content["allowed"] or not allowed.structured_content["allowed"]:
        raise RuntimeError("synthetic protection scenario did not meet its expected outcomes")
    print(f"External destination: {denied.structured_content['reason']}")
    print(f"Internal destination: {allowed.structured_content['reason']}")
    return render_dashboard(state_dir, state_dir / "dashboard.html")


def main() -> None:
    state_dir = Path(__file__).resolve().parents[2] / "demo_state"
    print(f"Results page: {asyncio.run(run_demo(state_dir))}")


if __name__ == "__main__":
    main()
