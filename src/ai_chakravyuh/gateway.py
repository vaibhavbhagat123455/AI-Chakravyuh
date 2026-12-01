"""Minimal trusted execution path for registered synthetic tools."""

from collections.abc import Mapping
from pathlib import Path
from typing import Protocol
from uuid import UUID

from pydantic import Field

from ai_chakravyuh.authorization import Decision
from ai_chakravyuh.budget import ActionBudgetStore
from ai_chakravyuh.capability import CapabilityVerifier, SignedCapability
from ai_chakravyuh.contracts import ActionName, Identifier, OpaqueId, StrictModel
from ai_chakravyuh.flow import DestinationRegistry, OutboundAction, evaluate_outbound_action
from ai_chakravyuh.provenance import LabeledArtifact
from ai_chakravyuh.signing import ContractVerifier
from ai_chakravyuh.storage import SqliteContractRepository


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


class ToolAdapter(Protocol):
    def execute(self, payload: bytes) -> str: ...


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
        artifacts: TrustedArtifactRegistry,
        destinations: DestinationRegistry,
        budget: ActionBudgetStore,
        contract_verifier: ContractVerifier,
        capability_verifier: CapabilityVerifier,
        adapters: Mapping[tuple[str, str, str], ToolAdapter],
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
        self._adapters = dict(adapters)

    def execute(self, request: AgentToolRequest) -> GatewayResult:
        """A denied or unsupported request never reaches a registered adapter."""

        request = AgentToolRequest.model_validate(
            request.model_dump(mode="python", warnings="error")
        )
        envelope = self._contracts.load_verified(request.task_id, self._tenant_id)
        if envelope is None:
            raise GatewayRequestError("task does not exist for this tenant")
        artifact = self._artifacts.get(request.artifact_id)
        if artifact is None:
            raise GatewayRequestError("artifact is not registered")
        adapter = self._adapters.get((request.action, request.resource, request.destination))
        if adapter is None:
            raise GatewayRequestError("tool action is not registered")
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
        if not scope.allowed:
            return GatewayResult(decision=scope)
        self._capability_verifier.verify_outbound(
            request.capability,
            action,
            artifact,
            scope.request_digest,
            request.invocation_id,
            request.task_id,
        )
        decision = self._budget.reserve_outbound(
            envelope,
            action,
            artifact,
            request.payload,
            self._destinations,
            request.invocation_id,
        )
        if not decision.allowed:
            return GatewayResult(decision=decision)
        return GatewayResult(decision=decision, receipt=adapter.execute(request.payload))
