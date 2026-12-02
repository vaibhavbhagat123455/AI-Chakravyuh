import pytest
from mcp.types import ElicitResult


@pytest.fixture
def approve_workspace_write():
    """Protocol test client only; production approval must come from the host user UI."""

    async def approve(context, params):
        return ElicitResult(action="accept", content={"approve": True})

    return approve
