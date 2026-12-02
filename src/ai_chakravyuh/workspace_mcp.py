"""MCP gateway for create-only writes under an explicitly configured local root."""

import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.server import MCPServer
from mcp.server.mcpserver import (
    Context,
    Elicit,
    ElicitationResult,
    RequestStateSecurity,
    Resolve,
)
from mcp.server.mcpserver.exceptions import ToolError

from ai_chakravyuh.artifact_store import SqliteArtifactRepository
from ai_chakravyuh.audit import AuditEvent, AuditLedger
from ai_chakravyuh.budget import ActionBudgetStore
from ai_chakravyuh.capability import CapabilityVerifier, TrustedCapabilityIssuer
from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContract
from ai_chakravyuh.flow import DestinationRegistry, DestinationRule, OutboundAction
from ai_chakravyuh.forensics import export_evidence, verify_evidence
from ai_chakravyuh.gateway import (
    AgentToolRequest,
    ApprovedToolBinding,
    ExecutionGateway,
)
from ai_chakravyuh.graph import SqliteExecutionGraph
from ai_chakravyuh.policy_proof import ForbiddenRoute
from ai_chakravyuh.provenance import Integrity, bind_source
from ai_chakravyuh.signing import ContractVerifier, TrustedContractSigner
from ai_chakravyuh.storage import SqliteContractRepository
from ai_chakravyuh.tool_trust import (
    ToolManifest,
    ToolTrustVerifier,
    TrustedToolApprover,
    descriptor_digest,
)
from ai_chakravyuh.windows_key_protection import WindowsDpapiKeyStore
from ai_chakravyuh.workspace import LocalWorkspaceFileAdapter, WorkspaceWriteError
from ai_chakravyuh.workspace_approval import WriteConfirmation, approval_message

_MAX_CONTENT_BYTES = 262_144
_MAX_EVIDENCE_BYTES = 1 * 1024 * 1024


def build_workspace_server(workspace_root: Path, state_dir: Path) -> MCPServer:
    """Build a real-resource server with one exact local create-only capability."""

    workspace_root = workspace_root.resolve(strict=True)
    state_dir = state_dir.resolve()
    if state_dir.is_relative_to(workspace_root) or workspace_root.is_relative_to(state_dir):
        raise ValueError("workspace and security state directories must be separate")
    adapter = LocalWorkspaceFileAdapter(workspace_root, max_bytes=_MAX_CONTENT_BYTES)
    state_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    task_key = secrets.token_bytes(32)
    capability_key = secrets.token_bytes(32)
    checkpoint_key = (
        WindowsDpapiKeyStore(
            state_dir / "workspace-checkpoint-key.dpapi", "workspace-audit-checkpoint"
        ).load_or_create()
        if os.name == "nt"
        else secrets.token_bytes(32)
    )
    contract = TaskContract(
        task_id=uuid4(),
        tenant_id="local-tenant",
        user_id="local-user",
        agent_id="mcp-agent",
        approved_by="local-operator-config",
        purpose="Create new untrusted text files in the configured local workspace",
        policy_version="workspace-v1",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        max_actions=100,
        grants=(
            ActionGrant(
                action="workspace.write",
                resource="workspace:files",
                destinations=("workspace:local",),
                max_data_classification=DataClassification.RESTRICTED,
            ),
        ),
    )
    contract_verifier = ContractVerifier({"workspace-task-key": task_key}, "workspace-v1")
    signed_contract = TrustedContractSigner("workspace-task-key", task_key).sign(contract)
    contracts = SqliteContractRepository(state_dir / "contracts.sqlite3", contract_verifier)
    contracts.initialize()
    contracts.save(signed_contract)

    artifacts = SqliteArtifactRepository(state_dir / "artifacts.sqlite3")
    artifacts.initialize()
    budget = ActionBudgetStore(state_dir / "budget.sqlite3", contract_verifier)
    budget.initialize()
    audit = AuditLedger(state_dir / "audit.sqlite3")
    audit.initialize()
    graph = SqliteExecutionGraph(state_dir / "graph.sqlite3")
    graph.initialize()
    destinations = DestinationRegistry(
        "workspace-v1",
        (
            DestinationRule(
                destination="workspace:local",
                max_data_classification=DataClassification.RESTRICTED,
                accepts_untrusted=True,
            ),
        ),
    )
    tool_key = Ed25519PrivateKey.generate()
    tool_approver = TrustedToolApprover("workspace-tool-key", tool_key)
    tool_name = "create_workspace_file"
    descriptor = {
        "name": tool_name,
        "description": "Create a new file under the configured workspace directory",
        "inputSchema": {
            "type": "object",
            "properties": {
                "relative_path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["relative_path", "content"],
            "additionalProperties": False,
        },
    }
    approval = tool_approver.sign(
        ToolManifest(
            server_id="local-workspace-server",
            tool_name=tool_name,
            release_id="v2",
            descriptor_sha256=descriptor_digest(descriptor),
            approved_at=now,
            expires_at=now + timedelta(hours=1),
        )
    )
    gateway = ExecutionGateway(
        tenant_id="local-tenant",
        user_id="local-user",
        agent_id="mcp-agent",
        contracts=contracts,
        artifacts=artifacts,
        destinations=destinations,
        budget=budget,
        contract_verifier=contract_verifier,
        capability_verifier=CapabilityVerifier(
            {"workspace-cap-key": capability_key}, "workspace-gateway", "workspace-v1"
        ),
        audit=audit,
        graph=graph,
        tool_trust=ToolTrustVerifier(
            {"workspace-tool-key": tool_key.public_key()},
            {("local-workspace-server", tool_name): "v2"},
        ),
        policy_invariants=(
            ForbiddenRoute(
                action="workspace.write",
                resource="workspace:files",
                destination="web:external",
                minimum_classification=DataClassification.INTERNAL,
            ),
        ),
        adapters={
            ("workspace.write", "workspace:files", "workspace:local"): ApprovedToolBinding(
                adapter, "local-workspace-server", descriptor, approval
            ),
        },
    )
    issuer = TrustedCapabilityIssuer(
        "workspace-cap-key", capability_key, contract_verifier, "workspace-gateway"
    )
    mcp = MCPServer(
        "AI Chakravyuh Local Workspace",
        request_state_security=RequestStateSecurity.ephemeral(ttl=120),
    )
    consumed_proposals: set[str] = set()

    def proposal_payload(relative_path: str, content: str) -> bytes:
        payload = json.dumps(
            {"relative_path": relative_path, "content": content},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > _MAX_CONTENT_BYTES + 4096:
            raise ToolError("workspace request exceeds the configured size limit")
        return payload

    def confirm_write(relative_path: str, content: str, ctx: Context):
        payload = proposal_payload(relative_path, content)
        reason = "approval_requested"
        try:
            adapter.prepare(payload)
            capabilities = ctx.client_capabilities
            if (
                capabilities is None
                or capabilities.elicitation is None
                or capabilities.elicitation.form is None
            ):
                reason = "approval_unavailable"
                raise ToolError("This client must support MCP form elicitation before writing.")
            if hashlib.sha256(payload).hexdigest() in consumed_proposals:
                reason = "approval_replayed"
                raise ToolError("This exact proposal was already consumed in this server session.")
        except WorkspaceWriteError as exc:
            reason = "adapter_failed"
            raise ToolError(str(exc)) from None
        finally:
            audit.append(
                AuditEvent(
                    task_id=contract.task_id,
                    invocation_id=uuid4(),
                    occurred_at=datetime.now(timezone.utc),
                    kind="error" if reason == "adapter_failed" else "approval",
                    reason=reason,
                    request_digest=hashlib.sha256(payload).hexdigest(),
                    policy_version="workspace-v1",
                )
            )
        return Elicit(
            approval_message(relative_path, content, str(workspace_root)), WriteConfirmation
        )

    @mcp.tool()
    def workspace_security_status() -> dict[str, object]:
        """Describe the configured real workspace capability and its fixed limits."""

        return {
            "mode": "real-local-workspace",
            "action": "create a new UTF-8 file beneath the configured root",
            "maximum_content_bytes": _MAX_CONTENT_BYTES,
            "overwrite": "disabled",
            "external_destinations": "not registered",
            "approval_scope": "one local workspace root, one write action, one hour, 100 actions",
            "approval_mode": "explicit host confirmation required for each write",
            "approval_trust": "MCP client response; no independent approver authentication",
            "task_id": str(contract.task_id),
            "expires_at": contract.expires_at.isoformat(),
            "limitation": "Only these workspace calls are mediated; no host or process isolation",
        }

    @mcp.tool()
    async def create_workspace_file(
        relative_path: str,
        content: str,
        confirmation: Annotated[ElicitationResult[WriteConfirmation], Resolve(confirm_write)],
    ) -> dict[str, object]:
        """Request host confirmation, then create one new file in the configured workspace."""

        payload = proposal_payload(relative_path, content)
        invocation_id = uuid4()
        proposal_digest = hashlib.sha256(payload).hexdigest()

        def record(stage: str, reason: str) -> None:
            audit.append(
                AuditEvent(
                    task_id=contract.task_id,
                    invocation_id=invocation_id,
                    occurred_at=datetime.now(timezone.utc),
                    kind=stage,
                    reason=reason,
                    request_digest=proposal_digest,
                    policy_version="workspace-v1",
                )
            )

        approval_reason = "approval_cancelled"
        if confirmation.action == "accept":
            approval_reason = (
                "approval_accepted" if confirmation.data.approve else "approval_declined"
            )
        elif confirmation.action == "decline":
            approval_reason = "approval_declined"
        record("approval", approval_reason)
        if approval_reason != "approval_accepted":
            return {
                "allowed": False,
                "reason": approval_reason,
                "detail": (
                    "The MCP client did not return explicit approval. "
                    "This does not prove a person saw or declined a form."
                ),
                "receipt": None,
                "content_written_to_audit": False,
            }
        if proposal_digest in consumed_proposals:
            record("approval", "approval_replayed")
            raise ToolError("This exact proposal was already consumed in this server session.")
        consumed_proposals.add(proposal_digest)
        artifact = bind_source(
            payload,
            tenant_id="local-tenant",
            task_id=contract.task_id,
            source_id="agent:proposed-workspace-content",
            confidentiality=DataClassification.RESTRICTED,
            integrity=Integrity.UNTRUSTED,
        )
        artifacts.register(artifact, payload)
        action = OutboundAction(
            tenant_id="local-tenant",
            user_id="local-user",
            agent_id="mcp-agent",
            action="workspace.write",
            resource="workspace:files",
            destination="workspace:local",
        )
        capability = issuer.issue_outbound(
            signed_contract, action, artifact, payload, destinations, invocation_id
        )
        try:
            result = gateway.execute(
                AgentToolRequest(
                    task_id=contract.task_id,
                    invocation_id=invocation_id,
                    artifact_id=artifact.artifact_id,
                    capability=capability,
                    action="workspace.write",
                    resource="workspace:files",
                    destination="workspace:local",
                    payload=payload,
                )
            )
        except WorkspaceWriteError as exc:
            raise ToolError(str(exc)) from None
        return {
            "allowed": result.decision.allowed,
            "reason": result.decision.reason.value,
            "receipt": result.receipt,
            "content_written_to_audit": False,
        }

    @mcp.tool()
    def workspace_security_evidence() -> dict[str, object]:
        """Verify and summarize workspace gateway audit metadata without file contents."""

        sequence, head = audit.verify()
        return {
            "integrity": "verified",
            "event_count": sequence,
            "head_sha256": head,
            "recent_events": [
                {
                    "stage": event.kind,
                    "reason": event.reason,
                    "occurred_at": event.occurred_at.isoformat(),
                    "request_digest_prefix": event.request_digest[:12],
                }
                for event in audit.recent_events(20)
            ],
            "raw_content_stored": False,
        }

    @mcp.tool()
    def export_workspace_evidence() -> dict[str, object]:
        """Export a signed, redacted workspace audit bundle for independent review."""

        payload = export_evidence(audit, "workspace-checkpoint-v1", checkpoint_key)
        if len(payload) > _MAX_EVIDENCE_BYTES:
            raise ValueError("evidence export exceeds the 1 MiB response limit")
        bundle = verify_evidence(payload, {"workspace-checkpoint-v1": checkpoint_key})
        return {
            "integrity": "verified",
            "event_count": len(bundle.records),
            "checkpoint_sha256": bundle.checkpoint.head_hash,
            "bundle_sha256": hashlib.sha256(payload).hexdigest(),
            "bundle_json": payload.decode("utf-8"),
        }

    @mcp.tool()
    def verify_workspace_evidence(bundle_json: str) -> dict[str, object]:
        """Verify a workspace audit export using this server's checkpoint key."""

        payload = bundle_json.encode("utf-8")
        if len(payload) > _MAX_EVIDENCE_BYTES:
            raise ValueError("evidence input exceeds the 1 MiB limit")
        bundle = verify_evidence(payload, {"workspace-checkpoint-v1": checkpoint_key})
        return {"integrity": "verified", "event_count": len(bundle.records)}

    return mcp


def main() -> None:
    root_value = os.environ.get("AI_CHAKRAVYUH_WORKSPACE_ROOT")
    if not root_value:
        raise SystemExit(
            "Set AI_CHAKRAVYUH_WORKSPACE_ROOT to the directory this server may write in"
        )
    state_dir = Path(
        os.environ.get(
            "AI_CHAKRAVYUH_WORKSPACE_STATE",
            Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AI-Chakravyuh" / "workspace-state",
        )
    )
    build_workspace_server(Path(root_value), state_dir).run(transport="stdio")


if __name__ == "__main__":
    main()
