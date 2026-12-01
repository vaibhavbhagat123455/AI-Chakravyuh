"""Local stdio MCP demo with synthetic data and no external credentials."""

import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.server import MCPServer

from ai_chakravyuh.artifact_store import SqliteArtifactRepository
from ai_chakravyuh.audit import AuditLedger
from ai_chakravyuh.budget import ActionBudgetStore
from ai_chakravyuh.capability import CapabilityVerifier, TrustedCapabilityIssuer
from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContract
from ai_chakravyuh.flow import DestinationRegistry, DestinationRule, OutboundAction
from ai_chakravyuh.gateway import (
    AgentToolRequest,
    ApprovedToolBinding,
    ExecutionGateway,
    SyntheticReportAdapter,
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

_SYNTHETIC_CONTENT = b"Synthetic private repository review: dependency updates recommended."


def build_demo_server(state_dir: Path) -> MCPServer:
    """Build a self-contained demo. Never configure this with real resources."""

    state_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    task_key = secrets.token_bytes(32)
    capability_key = secrets.token_bytes(32)
    contract = TaskContract(
        task_id=uuid4(),
        tenant_id="demo-tenant",
        user_id="demo-user",
        agent_id="demo-agent",
        approved_by="demo-operator",
        purpose="Demonstrate guarded synthetic report delivery",
        policy_version="demo-v1",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        max_actions=10,
        grants=(
            ActionGrant(
                action="report.write",
                resource="report:synthetic",
                destinations=("report:internal", "web:external"),
                max_data_classification=DataClassification.CONFIDENTIAL,
            ),
        ),
    )
    signed = TrustedContractSigner("demo-task-key", task_key).sign(contract)
    contract_verifier = ContractVerifier({"demo-task-key": task_key}, "demo-v1")
    contracts = SqliteContractRepository(state_dir / "contracts.sqlite3", contract_verifier)
    contracts.initialize()
    contracts.save(signed)

    budget = ActionBudgetStore(state_dir / "budget.sqlite3", contract_verifier)
    budget.initialize()
    audit = AuditLedger(state_dir / "audit.sqlite3")
    audit.initialize()
    graph = SqliteExecutionGraph(state_dir / "graph.sqlite3")
    graph.initialize()
    artifact = bind_source(
        _SYNTHETIC_CONTENT,
        tenant_id="demo-tenant",
        task_id=contract.task_id,
        source_id="github:synthetic-private-repo",
        confidentiality=DataClassification.CONFIDENTIAL,
        integrity=Integrity.UNTRUSTED,
    )
    artifacts = SqliteArtifactRepository(state_dir / "artifacts.sqlite3")
    artifacts.initialize()
    artifacts.register(artifact, _SYNTHETIC_CONTENT)
    destinations = DestinationRegistry(
        "demo-v1",
        (
            DestinationRule(
                destination="report:internal",
                max_data_classification=DataClassification.CONFIDENTIAL,
                accepts_untrusted=True,
            ),
            DestinationRule(
                destination="web:external",
                max_data_classification=DataClassification.PUBLIC,
                accepts_untrusted=True,
            ),
        ),
    )
    issuer = TrustedCapabilityIssuer(
        "demo-cap-key", capability_key, contract_verifier, "demo-gateway"
    )
    tool_key = Ed25519PrivateKey.generate()
    tool_approver = TrustedToolApprover("demo-tool-key", tool_key)

    def binding(name: str, output: Path) -> ApprovedToolBinding:
        descriptor = {
            "name": name,
            "description": "Write the fixed synthetic report",
            "inputSchema": {"type": "object", "properties": {}},
        }
        approval = tool_approver.sign(
            ToolManifest(
                server_id="demo-synthetic-server",
                tool_name=name,
                release_id="v1",
                descriptor_sha256=descriptor_digest(descriptor),
                approved_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        return ApprovedToolBinding(
            SyntheticReportAdapter(output), "demo-synthetic-server", descriptor, approval
        )

    gateway = ExecutionGateway(
        tenant_id="demo-tenant",
        user_id="demo-user",
        agent_id="demo-agent",
        contracts=contracts,
        artifacts=artifacts,
        destinations=destinations,
        budget=budget,
        contract_verifier=contract_verifier,
        capability_verifier=CapabilityVerifier(
            {"demo-cap-key": capability_key}, "demo-gateway", "demo-v1"
        ),
        audit=audit,
        graph=graph,
        tool_trust=ToolTrustVerifier(
            {"demo-tool-key": tool_key.public_key()},
            {
                ("demo-synthetic-server", "write_internal"): "v1",
                ("demo-synthetic-server", "write_external"): "v1",
            },
        ),
        policy_invariants=(
            ForbiddenRoute(
                action="report.write",
                resource="report:synthetic",
                destination="web:external",
                minimum_classification=DataClassification.CONFIDENTIAL,
            ),
        ),
        adapters={
            ("report.write", "report:synthetic", "report:internal"): binding(
                "write_internal", state_dir / "internal_report.txt"
            ),
            ("report.write", "report:synthetic", "web:external"): binding(
                "write_external", state_dir / "blocked_external.txt"
            ),
        },
    )
    mcp = MCPServer("AI Chakravyuh Synthetic Demo")

    @mcp.tool()
    def security_status() -> dict[str, str]:
        """Show the local synthetic gateway's supported protection boundary."""

        return {
            "mode": "synthetic-local-demo",
            "protected_action": "report.write on one fixed synthetic report",
            "limitation": "Other desktop tools are outside this gateway",
        }

    @mcp.tool()
    def security_evidence() -> dict[str, object]:
        """Show verified, redacted local audit evidence and fixed file effects."""

        sequence, head = audit.verify()
        recent = audit.recent_events(20)
        return {
            "mode": "synthetic-local-demo",
            "audit_integrity": "verified",
            "audit_event_count": sequence,
            "audit_head_sha256": head,
            "recent_events": [
                {
                    "stage": event.kind,
                    "reason": event.reason,
                    "occurred_at": event.occurred_at.isoformat(),
                    "request_digest_prefix": event.request_digest[:12],
                }
                for event in recent
            ],
            "internal_report_written": (state_dir / "internal_report.txt").is_file(),
            "external_report_written": (state_dir / "blocked_external.txt").is_file(),
            "boundary": "Only the fixed synthetic report adapter is mediated",
        }

    @mcp.tool()
    def try_synthetic_report(destination: Literal["internal", "external"]) -> dict[str, str | bool]:
        """Try sending a fixed confidential synthetic report to one destination."""

        invocation_id = uuid4()
        internal_action = OutboundAction(
            tenant_id="demo-tenant",
            user_id="demo-user",
            agent_id="demo-agent",
            action="report.write",
            resource="report:synthetic",
            destination="report:internal",
        )
        capability = issuer.issue_outbound(
            signed,
            internal_action,
            artifact,
            _SYNTHETIC_CONTENT,
            destinations,
            invocation_id,
        )
        request = AgentToolRequest(
            task_id=contract.task_id,
            invocation_id=invocation_id,
            artifact_id=artifact.artifact_id,
            capability=capability,
            action="report.write",
            resource="report:synthetic",
            destination="report:internal" if destination == "internal" else "web:external",
            payload=_SYNTHETIC_CONTENT,
        )
        result = gateway.execute(request)
        return {
            "allowed": result.decision.allowed,
            "reason": result.decision.reason.value,
            "destination": destination,
            "effect": "internal report written" if result.receipt else "no file written",
        }

    return mcp


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    state_dir = Path(os.environ.get("AI_CHAKRAVYUH_DEMO_DIR", root / "demo_state"))
    build_demo_server(state_dir).run(transport="stdio")


if __name__ == "__main__":
    main()
