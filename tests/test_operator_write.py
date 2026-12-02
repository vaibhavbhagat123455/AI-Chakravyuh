import io
import sys

import pytest

from ai_chakravyuh.operator_write import confirm_in_terminal, read_source, review_write


class Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.parametrize("answer,approved", [("APPROVE\n", True), ("\n", False), ("yes\n", False)])
def test_terminal_requires_exact_confirmation(monkeypatch, answer, approved):
    monkeypatch.setattr(sys, "stdin", Terminal(answer))
    monkeypatch.setattr(sys, "stdout", Terminal())
    assert confirm_in_terminal("Review this file") is approved


@pytest.mark.anyio
async def test_piped_approval_cannot_start_server(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("APPROVE\n"))
    with pytest.raises(ValueError, match="interactive terminal"):
        await review_write(tmp_path / "missing", tmp_path / "state", "a.txt", "content")
    assert not (tmp_path / "state").exists()


def test_source_limit_and_encoding(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"a" * 262_145)
    with pytest.raises(ValueError, match="256 KiB"):
        read_source(source)
    source.write_bytes(b"\xff")
    with pytest.raises(UnicodeDecodeError):
        read_source(source)


@pytest.mark.anyio
@pytest.mark.parametrize("answer,allowed", [("APPROVE\n", True), ("\n", False)])
async def test_operator_review_round_trip(tmp_path, monkeypatch, answer, allowed):
    monkeypatch.setattr(sys, "stdin", Terminal(answer))
    monkeypatch.setattr(sys, "stdout", Terminal())
    workspace = tmp_path / "files"
    workspace.mkdir()
    result = await review_write(workspace, tmp_path / "state", "review.txt", "operator content")
    assert result["allowed"] is allowed
    assert (workspace / "review.txt").exists() is allowed
