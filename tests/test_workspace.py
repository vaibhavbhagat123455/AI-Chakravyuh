import hashlib
import json

import pytest

from ai_chakravyuh.workspace import LocalWorkspaceFileAdapter, WorkspaceWriteError


def test_adapter_creates_real_file_and_returns_digest(tmp_path):
    (tmp_path / "reports").mkdir()
    adapter = LocalWorkspaceFileAdapter(tmp_path)
    content = "approved workspace output\n"
    receipt = adapter.execute(
        json.dumps({"relative_path": "reports/result.txt", "content": content}).encode()
    )

    encoded = content.encode("utf-8")
    assert (tmp_path / "reports" / "result.txt").read_bytes() == encoded
    assert receipt == (
        f"created:reports/result.txt:bytes={len(encoded)}:sha256="
        f"{hashlib.sha256(encoded).hexdigest()}"
    )


def test_adapter_requires_existing_parent_and_refuses_overwrite(tmp_path):
    adapter = LocalWorkspaceFileAdapter(tmp_path)
    (tmp_path / "exists.txt").write_text("original", encoding="utf-8")
    payload = json.dumps({"relative_path": "exists.txt", "content": "replacement"}).encode()

    with pytest.raises(WorkspaceWriteError, match="already exists"):
        adapter.execute(payload)
    assert (tmp_path / "exists.txt").read_text(encoding="utf-8") == "original"

    missing_parent = json.dumps(
        {"relative_path": "missing/result.txt", "content": "no implicit folders"}
    ).encode()
    with pytest.raises(WorkspaceWriteError, match="parent directories"):
        adapter.execute(missing_parent)


@pytest.mark.parametrize(
    "relative_path",
    [
        "../escape.txt",
        "folder/../../escape.txt",
        "C:/escape.txt",
        "/absolute.txt",
        "folder\\escape.txt",
        "NUL.txt",
        "COM1",
        "report.txt:stream",
        "file. ",
        "bad\u0000file",
    ],
)
def test_adapter_rejects_unsafe_paths(tmp_path, relative_path):
    adapter = LocalWorkspaceFileAdapter(tmp_path)
    payload = json.dumps({"relative_path": relative_path, "content": "no"}).encode()

    with pytest.raises(WorkspaceWriteError):
        adapter.execute(payload)


def test_adapter_rejects_extra_fields_and_oversized_content(tmp_path):
    adapter = LocalWorkspaceFileAdapter(tmp_path, max_bytes=4)
    with pytest.raises(WorkspaceWriteError, match="only relative_path and content"):
        adapter.execute(b'{"relative_path":"a.txt","content":"x","approved":true}')
    with pytest.raises(WorkspaceWriteError, match="size limit"):
        adapter.execute(b'{"relative_path":"a.txt","content":"12345"}')
