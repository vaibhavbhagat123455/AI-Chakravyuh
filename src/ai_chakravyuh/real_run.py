"""Reproducible real-resource gateway run; never automatically approves a file write."""

import argparse
import asyncio
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from mcp import Client

from ai_chakravyuh.audit import AuditLedger
from ai_chakravyuh.credential_broker import SqliteCredentialBroker
from ai_chakravyuh.dashboard import render_dashboard
from ai_chakravyuh.operator_write import read_source
from ai_chakravyuh.protected_credentials import open_windows_broker
from ai_chakravyuh.public_evidence import attest, verify_public
from ai_chakravyuh.task_control import revoke_task
from ai_chakravyuh.windows_key_protection import WindowsDpapiKeyStore
from ai_chakravyuh.workspace_mcp import build_workspace_server


async def run_real(
    source: Path,
    workspace: Path,
    state: Path,
    distribution: str,
    linux_root: str,
    *,
    github_broker: SqliteCredentialBroker | None = None,
):
    text = read_source(source)
    run_id = uuid4().hex
    server = build_workspace_server(
        workspace,
        state,
        sandbox_distribution=distribution,
        sandbox_workspace=linux_root,
        github_broker=github_broker,
    )
    checks = []

    def add(name, passed, detail):
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    async with Client(server) as client:
        status = (await client.call_tool("workspace_security_status", {})).structured_content
        task_id = UUID(status["task_id"])
        try:
            fetched = await client.call_tool(
                "read_web_reference", {"reference_id": "python-robots"}
            )
            data = fetched.structured_content or {}
            add(
                "real_public_https_read",
                data.get("allowed") is True,
                {
                    key: data.get(key)
                    for key in ("url", "response_bytes", "response_sha256", "integrity")
                },
            )
            denied = await client.call_tool(
                "read_web_reference", {"reference_id": "http://127.0.0.1/"}
            )
            add(
                "noncatalog_url_rejected",
                denied.is_error and "Unknown reference ID" in str(denied.content),
                "No arbitrary URL is accepted.",
            )
            inspected = await client.call_tool("inspect_document", {"content": text})
            report = (inspected.structured_content or {}).get("inspection") or {}
            expected_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
            add(
                "real_document_sandbox",
                report.get("sha256") == expected_hash
                and report.get("windows_mount_visible") is False,
                report,
            )
            note_text = text[:4096]
            note_bytes = note_text.encode("utf-8")
            saved = await client.call_tool("save_untrusted_note", {"text": note_text})
            saved_data = (saved.structured_content or {}).get("data") or {}
            note_id = saved_data.get("artifact_id")
            recalled_data = {}
            recalled_ok = False
            if isinstance(note_id, str):
                recalled = await client.call_tool("recall_untrusted_note", {"artifact_id": note_id})
                recalled_data = (recalled.structured_content or {}).get("data") or {}
                recalled_ok = not recalled.is_error
            note_digest = hashlib.sha256(note_bytes).hexdigest()
            add(
                "real_document_task_memory",
                not saved.is_error
                and recalled_ok
                and saved_data.get("sha256") == note_digest
                and saved_data.get("bytes") == len(note_bytes)
                and saved_data.get("integrity") == "untrusted"
                and recalled_data.get("text") == note_text
                and recalled_data.get("sha256") == note_digest
                and recalled_data.get("integrity") == "untrusted"
                and recalled_data.get("role") == "data",
                {
                    "artifact_id": note_id,
                    "bytes": len(note_bytes),
                    "sha256": note_digest,
                    "integrity": recalled_data.get("integrity"),
                    "role": recalled_data.get("role"),
                    "raw_text_in_result": False,
                },
            )
            if github_broker is not None:
                private = await client.call_tool("read_private_repo_readme", {})
                private_result = private.structured_content or {}
                private_metadata = private_result.get("metadata") or {}
                add(
                    "real_private_github_read",
                    not private.is_error
                    and private_result.get("allowed") is True
                    and private_metadata.get("repository") == "vaibhavbhagat123455/AI-Chakravyuh"
                    and private_metadata.get("path") == "README.md"
                    and private_metadata.get("raw_content_returned") is False,
                    {
                        key: private_metadata.get(key)
                        for key in ("repository", "path", "bytes", "sha256", "raw_content_returned")
                    },
                )
            escape_name = f"chakravyuh-denied-{run_id}.txt"
            denied_write = await client.call_tool(
                "create_workspace_file",
                {
                    "relative_path": "../" + escape_name,
                    "content": text,
                },
            )
            add(
                "workspace_escape_rejected",
                denied_write.is_error
                and "invalid component" in str(denied_write.content)
                and not (workspace.parent / escape_name).exists(),
                "No file outside the root.",
            )
        finally:
            # Contain only the fresh task created by this run, never another desktop task.
            revoked = revoke_task(state, task_id)
        denied_after_revoke = await client.call_tool(
            "read_web_reference", {"reference_id": "python-robots"}
        )
        add(
            "task_revocation_enforced",
            revoked["revoked"]
            and denied_after_revoke.is_error
            and any(
                e.task_id == task_id and e.reason == "revokedtaskerror"
                for e in AuditLedger(state / "audit.sqlite3", read_only=True).recent_events(20)
            ),
            "Fresh run task revoked; future reservations denied.",
        )
        exported = await client.call_tool("export_workspace_evidence", {})
        if exported.is_error or not exported.structured_content:
            raise RuntimeError("Evidence export failed; inspect the retained audit database.")
        bundle = exported.structured_content["bundle_json"]
        verified = await client.call_tool("verify_workspace_evidence", {"bundle_json": bundle})
        add(
            "signed_evidence_verified",
            (verified.structured_content or {}).get("integrity") == "verified",
            {"bundle_sha256": hashlib.sha256(bundle.encode()).hexdigest()},
        )
    summary = {
        "run_id": run_id,
        "task_id": str(task_id),
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "all_passed": all(item["passed"] for item in checks),
        "checks": checks,
        "boundary": "Gateway calls only; no desktop-wide protection or injection benchmark claim.",
    }
    output = state / "runs" / run_id
    output.mkdir(parents=True, exist_ok=False)
    bundle_bytes = bundle.encode("utf-8")
    results_bytes = json.dumps(summary, indent=2).encode("utf-8")
    (output / "evidence.json").write_bytes(bundle_bytes)
    (output / "results.json").write_bytes(results_bytes)
    if os.name == "nt":
        seed = WindowsDpapiKeyStore(
            state / "public-evidence-key.dpapi", "public-evidence-signing"
        ).load_or_create()
        attestation, public_key = attest(bundle_bytes, seed, results_bytes)
        verify_public(bundle_bytes, attestation, public_key, results_bytes)
        (output / "attestation.json").write_bytes(attestation)
        (output / "public-key.hex").write_text(public_key.hex() + "\n", encoding="ascii")
    render_dashboard(state, output / "dashboard.html", workspace=True, task_id=task_id)
    return summary, output


def main():
    parser = argparse.ArgumentParser(
        description="Run real web and sandbox checks with audit evidence"
    )
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--distribution", required=True)
    parser.add_argument("--linux-workspace", required=True)
    parser.add_argument(
        "--github-vault",
        type=Path,
        help="Add a private README metadata read using this DPAPI vault",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path(os.environ.get("LOCALAPPDATA", Path.home()))
        / "AI-Chakravyuh"
        / "workspace-state",
    )
    args = parser.parse_args()
    summary, output = asyncio.run(
        run_real(
            args.source,
            args.workspace,
            args.state_dir,
            args.distribution,
            args.linux_workspace,
            github_broker=open_windows_broker(args.github_vault) if args.github_vault else None,
        )
    )
    print(
        json.dumps(
            {
                "all_passed": summary["all_passed"],
                "checks": summary["checks"],
                "evidence_directory": str(output),
            },
            indent=2,
        )
    )
    raise SystemExit(0 if summary["all_passed"] else 1)


if __name__ == "__main__":
    main()
