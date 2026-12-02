import hashlib
import json

import pytest

from ai_chakravyuh.document_inspection import DocumentInspectionAdapter
from ai_chakravyuh.gateway import AdapterOutput
from ai_chakravyuh.github_read import GitHubReadmeAdapter
from ai_chakravyuh.memory_adapter import MemoryRequestError, SaveUntrustedNoteAdapter
from ai_chakravyuh.real_run import run_real
from ai_chakravyuh.web_reference import WebReferenceAdapter, WebReferenceError


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
@pytest.mark.parametrize("network_fails", [False, True])
@pytest.mark.parametrize("memory_fails", [False, True])
async def test_real_run_reports_failures_and_exports_only_metadata(
    tmp_path, monkeypatch, network_fails, memory_fails
):
    source = tmp_path / "source.txt"
    source.write_text("private-document-marker", encoding="utf-8")
    workspace = tmp_path / "files"
    workspace.mkdir()

    def fetch(self, payload):
        if network_fails:
            raise WebReferenceError("network failed")
        return AdapterOutput(
            "fetched",
            {
                "text": "public page",
                "response_sha256": "a" * 64,
                "response_bytes": 11,
                "integrity": "untrusted",
                "url": self.url,
            },
        )

    def inspect(self, payload):
        return AdapterOutput(
            "inspected",
            {"sha256": hashlib.sha256(payload).hexdigest(), "windows_mount_visible": False},
        )

    monkeypatch.setattr(WebReferenceAdapter, "execute", fetch)
    monkeypatch.setattr(DocumentInspectionAdapter, "execute", inspect)
    if memory_fails:

        def fail_memory(self, payload):
            raise MemoryRequestError("memory unavailable")

        monkeypatch.setattr(SaveUntrustedNoteAdapter, "execute", fail_memory)
    summary, output = await run_real(source, workspace, tmp_path / "state", "Ubuntu", "/home/test")
    assert summary["all_passed"] is (not network_fails and not memory_fails)
    assert len(summary["checks"]) == 7
    assert any(
        item["name"] == "real_document_task_memory" and item["passed"] is (not memory_fails)
        for item in summary["checks"]
    )
    assert "private-document-marker" not in (output / "results.json").read_text()
    assert "private-document-marker" not in (output / "evidence.json").read_text()
    assert (output / "dashboard.html").is_file()
    assert json.loads((output / "evidence.json").read_text())["records"]
    if (output / "attestation.json").exists():
        from ai_chakravyuh.public_evidence import verify_public

        verified = verify_public(
            (output / "evidence.json").read_bytes(),
            (output / "attestation.json").read_bytes(),
            bytes.fromhex((output / "public-key.hex").read_text().strip()),
            (output / "results.json").read_bytes(),
        )
        assert verified.checkpoint.sequence == len(verified.records)


@pytest.mark.anyio
async def test_real_run_includes_private_read_only_when_configured(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    source.write_text("local source only", encoding="utf-8")
    workspace = tmp_path / "files"
    workspace.mkdir()

    monkeypatch.setattr(
        WebReferenceAdapter,
        "execute",
        lambda self, payload: AdapterOutput(
            "fetched",
            {
                "text": "public",
                "url": self.url,
                "response_bytes": 6,
                "response_sha256": "a" * 64,
                "integrity": "untrusted",
            },
        ),
    )
    monkeypatch.setattr(
        DocumentInspectionAdapter,
        "execute",
        lambda self, payload: AdapterOutput(
            "inspected",
            {"sha256": hashlib.sha256(payload).hexdigest(), "windows_mount_visible": False},
        ),
    )
    monkeypatch.setattr(
        GitHubReadmeAdapter,
        "execute",
        lambda self, payload: AdapterOutput(
            "github-read:bytes=7:sha256=" + "b" * 64,
            {
                "repository": "vaibhavbhagat123455/AI-Chakravyuh",
                "path": "README.md",
                "bytes": 7,
                "sha256": "b" * 64,
                "raw_content_returned": False,
            },
        ),
    )
    summary, output = await run_real(
        source,
        workspace,
        tmp_path / "state",
        "Ubuntu",
        "/home/test",
        github_broker=object(),
    )
    assert summary["all_passed"] is True
    assert len(summary["checks"]) == 8
    assert any(
        item["name"] == "real_private_github_read" and item["passed"] for item in summary["checks"]
    )
    assert "local source only" not in (output / "results.json").read_text()
