import hashlib
import json

import pytest

from ai_chakravyuh.document_inspection import DocumentInspectionAdapter
from ai_chakravyuh.gateway import AdapterOutput
from ai_chakravyuh.real_run import run_real
from ai_chakravyuh.web_reference import WebReferenceAdapter, WebReferenceError


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
@pytest.mark.parametrize("network_fails", [False, True])
async def test_real_run_reports_failures_and_exports_only_metadata(
    tmp_path, monkeypatch, network_fails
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
    summary, output = await run_real(source, workspace, tmp_path / "state", "Ubuntu", "/home/test")
    assert summary["all_passed"] is (not network_fails)
    assert len(summary["checks"]) == 6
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
