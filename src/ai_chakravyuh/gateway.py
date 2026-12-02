"""Minimal trusted execution path for registered synthetic tools."""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from pydantic import Field

from ai_chakravyuh.audit import AuditEvent, AuditLedger
from ai_chakravyuh.authorization import Decision
from ai_chakravyuh.budget import (
    ActionBudgetStore,
    BudgetExhaustedError,
    DuplicateInvocationError,
    RevokedInvocationError,
    RevokedTaskError,
)
from ai_chakravyuh.capability import CapabilityError, CapabilityVerifier, SignedCapability
from ai_chakravyuh.contracts import ActionName, Identifier, OpaqueId, StrictModel
from ai_chakravyuh.flow import DestinationRegistry, OutboundAction, evaluate_outbound_action
from ai_chakravyuh.graph import GraphAction, SqliteExecutionGraph
from ai_chakravyuh.policy_proof import ForbiddenRoute, PolicyProofError, verify_forbidden_routes
from ai_chakravyuh.provenance import LabeledArtifact
from ai_chakravyuh.signing import ContractVerifier
from ai_chakravyuh.storage import SqliteContractRepository
from ai_chakravyuh.tool_trust import SignedToolManifest, ToolTrustError, ToolTrustVerifier


class GatewayConfigurationError(Exception):
    pass


class GatewayRequestError(Exception):
    pass


class AgentToolRequest(StrictModel):
    """Model-proposed fields; identity and labels are deliberately absent."""

    task_id: UUID
    invocation_id: UUID
    artifact_id: UUID
    capability: SignedCapability
    action: ActionName
    resource: OpaqueId
    destination: OpaqueId
    payload: bytes = Field(max_length=1_000_000)


class GatewayResult(StrictModel):
    decision: Decision
    receipt: str | None = None
    output: dict[str, Any] | None = None


@dataclass(frozen=True)
class AdapterOutput:
    receipt: str
    output: dict[str, Any]


class ToolAdapter(Protocol):
    def execute(self, payload: bytes) -> str | AdapterOutput: ...


@dataclass(frozen=True)
class ApprovedToolBinding:
    """Trusted operator registration; never constructed from an agent request."""

    adapter: ToolAdapter
    server_id: str
    descriptor: Mapping[str, Any]
    approval: SignedToolManifest


class ArtifactLookup(Protocol):
    def get(self, artifact_id: UUID) -> LabeledArtifact | None: ...


class TrustedArtifactRegistry:
    """Gateway-owned memory registry; callers cannot add labels through the agent API."""

    def __init__(self) -> None:
        self._artifacts: dict[UUID, LabeledArtifact] = {}

    def register(self, artifact: LabeledArtifact) -> None:
        checked = LabeledArtifact.model_validate(
            artifact.model_dump(mode="python", warnings="error")
        )
        if checked.artifact_id in self._artifacts:
            raise GatewayConfigurationError("artifact ID already registered")
        self._artifacts[checked.artifact_id] = checked

    def get(self, artifact_id: UUID) -> LabeledArtifact | None:
        return self._artifacts.get(artifact_id)


class SyntheticReportAdapter:
    """Test-only write to one fixed file chosen by the trusted operator."""

    def __init__(self, output_file: Path) -> None:
        if not output_file.parent.is_dir():
            raise GatewayConfigurationError("report output directory must already exist")
        self._output_file = output_file

    def execute(self, payload: bytes) -> str:
        self._output_file.write_bytes(payload)
        return f"synthetic-report:{self._output_file.name}"


class ExecutionGateway:
    """Construct in the trusted process with authenticated identity and fixed adapters."""

    def __init__(
        self,
        *,
        tenant_id: Identifier,
        user_id: Identifier,
        agent_id: Identifier,
        contracts: SqliteContractRepository,
        artifacts: ArtifactLookup,
        destinations: DestinationRegistry,
        budget: ActionBudgetStore,
        contract_verifier: ContractVerifier,
        capability_verifier: CapabilityVerifier,
        audit: AuditLedger,
        graph: SqliteExecutionGraph,
        tool_trust: ToolTrustVerifier,
        policy_invariants: tuple[ForbiddenRoute, ...],
        adapters: Mapping[tuple[str, str, str], ApprovedToolBinding],
    ) -> None:
        self._tenant_id = tenant_id
        self._user_id = user_id
        self._agent_id = agent_id
        self._contracts = contracts
        self._artifacts = artifacts
        self._destinations = destinations
        self._budget = budget
        self._contract_verifier = contract_verifier
        self._capability_verifier = capability_verifier
        self._audit = audit
        self._graph = graph
        self._tool_trust = tool_trust
        self._policy_invariants = tuple(
            ForbiddenRoute.model_validate(rule.model_dump(mode="python", warnings="error"))
            for rule in policy_invariants
        )
        self._adapters = dict(adapters)

    def _record(self, request: AgentToolRequest, kind: str, reason: str, digest: str) -> None:
        self._audit.append(
            AuditEvent(
                task_id=request.task_id,
                invocation_id=request.invocation_id,
                occurred_at=datetime.now(timezone.utc),
                kind=kind,
                reason=reason,
                request_digest=digest,
                policy_version=self._destinations.policy_version,
            )
        )

    @staticmethod
    def _fallback_digest(request: AgentToolRequest) -> str:
        raw = json.dumps(
            {
                "task_id": str(request.task_id),
                "invocation_id": str(request.invocation_id),
                "artifact_id": str(request.artifact_id),
                "action": request.action,
                "resource": request.resource,
                "destination": request.destination,
                "payload_sha256": hashlib.sha256(request.payload).hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def execute(self, request: AgentToolRequest) -> GatewayResult:
        """A denied or unsupported request never reaches a registered adapter."""

        request = AgentToolRequest.model_validate(
            request.model_dump(mode="python", warnings="error")
        )
        fallback_digest = self._fallback_digest(request)
        try:
            envelope = self._contracts.load_verified(request.task_id, self._tenant_id)
        except Exception:
            self._record(request, "error", "contract_invalid", fallback_digest)
            raise
        if envelope is None:
            self._record(request, "error", "task_not_found", fallback_digest)
            raise GatewayRequestError("task does not exist for this tenant")
        try:
            proof = verify_forbidden_routes(
                envelope,
                self._contract_verifier,
                self._destinations,
                self._policy_invariants,
            )
            if not proof.proven:
                raise PolicyProofError("approved task policy violates a forbidden route")
        except PolicyProofError:
            self._record(request, "error", "policy_proof_failed", fallback_digest)
            raise
        artifact = self._artifacts.get(request.artifact_id)
        if artifact is None:
            self._record(request, "error", "artifact_not_registered", fallback_digest)
            raise GatewayRequestError("artifact is not registered")
        binding = self._adapters.get((request.action, request.resource, request.destination))
        if binding is None:
            self._record(request, "error", "tool_not_registered", fallback_digest)
            raise GatewayRequestError("tool action is not registered")
        try:
            self._tool_trust.verify(
                binding.approval, server_id=binding.server_id, descriptor=binding.descriptor
            )
        except ToolTrustError:
            self._record(request, "error", "tool_approval_rejected", fallback_digest)
            raise
        action = OutboundAction(
            tenant_id=self._tenant_id,
            user_id=self._user_id,
            agent_id=self._agent_id,
            action=request.action,
            resource=request.resource,
            destination=request.destination,
        )
        scope = evaluate_outbound_action(
            envelope,
            action,
            artifact,
            request.payload,
            self._contract_verifier,
            self._destinations,
        )
        self._record(request, "decision", scope.reason.value, scope.request_digest)
        if not scope.allowed:
            self._graph.record_action(
                GraphAction(
                    tenant_id=self._tenant_id,
                    task_id=request.task_id,
                    agent_id=self._agent_id,
                    invocation_id=request.invocation_id,
                    artifact_id=request.artifact_id,
                    resource=request.resource,
                    destination=request.destination,
                    outcome="denied",
                )
            )
            return GatewayResult(decision=scope)
        try:
            self._capability_verifier.verify_outbound(
                request.capability,
                action,
                artifact,
                scope.request_digest,
                request.invocation_id,
                request.task_id,
            )
        except CapabilityError:
            self._record(request, "error", "capability_rejected", scope.request_digest)
            raise
        try:
            decision = self._budget.reserve_outbound(
                envelope,
                action,
                artifact,
                request.payload,
                self._destinations,
                request.invocation_id,
            )
        except (BudgetExhaustedError, DuplicateInvocationError) as exc:
            self._record(request, "error", type(exc).__name__.lower(), scope.request_digest)
            raise
        except (RevokedTaskError, RevokedInvocationError) as exc:
            self._record(request, "error", type(exc).__name__.lower(), scope.request_digest)
            raise
        except Exception:
            self._record(request, "error", "reservation_failed", scope.request_digest)
            raise
        if not decision.allowed:
            self._record(request, "decision", decision.reason.value, decision.request_digest)
            self._graph.record_action(
                GraphAction(
                    tenant_id=self._tenant_id,
                    task_id=request.task_id,
                    agent_id=self._agent_id,
                    invocation_id=request.invocation_id,
                    artifact_id=request.artifact_id,
                    resource=request.resource,
                    destination=request.destination,
                    outcome="denied",
                )
            )
            return GatewayResult(decision=decision)
        self._record(request, "execution_started", "reserved", decision.request_digest)
        self._graph.record_action(
            GraphAction(
                tenant_id=self._tenant_id,
                task_id=request.task_id,
                agent_id=self._agent_id,
                invocation_id=request.invocation_id,
                artifact_id=request.artifact_id,
                resource=request.resource,
                destination=request.destination,
                outcome="allowed",
            )
        )
        try:
            execution = binding.adapter.execute(request.payload)
        except Exception:
            self._record(request, "error", "adapter_failed", decision.request_digest)
            raise
        self._record(request, "outcome", "executed", decision.request_digest)
        if isinstance(execution, AdapterOutput):
            return GatewayResult(
                decision=decision, receipt=execution.receipt, output=execution.output
            )
        return GatewayResult(decision=decision, receipt=execution)
