"""Deterministic data-flow gate for actions carrying an outbound payload."""

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime
from types import MappingProxyType

from pydantic import Field

from ai_chakravyuh.authorization import (
    ActionContext,
    Decision,
    DecisionReason,
    evaluate_action,
)
from ai_chakravyuh.contracts import (
    CLASSIFICATION_RANK,
    ActionName,
    DataClassification,
    Identifier,
    OpaqueId,
    StrictModel,
)
from ai_chakravyuh.provenance import Integrity, LabeledArtifact, verify_payload
from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract


class OutboundAction(StrictModel):
    """A normalized request. It cannot claim a classification or provenance."""

    tenant_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    action: ActionName
    resource: OpaqueId
    destination: OpaqueId


class DestinationRule(StrictModel):
    destination: OpaqueId
    max_data_classification: DataClassification
    accepts_untrusted: bool = Field(strict=True)


class DestinationRegistry:
    """Trusted, versioned exact-destination rules; never built from agent output."""

    def __init__(self, policy_version: str, rules: Iterable[DestinationRule]) -> None:
        if not policy_version:
            raise ValueError("policy version is required")
        checked = tuple(
            DestinationRule.model_validate(rule.model_dump(mode="python", warnings="error"))
            for rule in rules
        )
        if len({rule.destination for rule in checked}) != len(checked):
            raise ValueError("destination rules must be unique")
        self.policy_version = policy_version
        self._rules = MappingProxyType({rule.destination: rule for rule in checked})

    def get(self, destination: str) -> DestinationRule | None:
        return self._rules.get(destination)


def _label_digest(artifact: LabeledArtifact) -> str:
    payload = json.dumps(
        artifact.label.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def evaluate_outbound_action(
    envelope: SignedTaskContract,
    action: OutboundAction,
    artifact: LabeledArtifact,
    payload: bytes,
    verifier: ContractVerifier,
    destinations: DestinationRegistry,
    *,
    now: datetime | None = None,
) -> Decision:
    """Return a decision only. An execution gateway must enforce it before a side effect."""

    actual_payload_digest = hashlib.sha256(payload).hexdigest()
    context = ActionContext(
        tenant_id=action.tenant_id,
        user_id=action.user_id,
        agent_id=action.agent_id,
        action=action.action,
        resource=action.resource,
        destination=action.destination,
        data_classification=artifact.label.confidentiality,
        artifact_id=artifact.artifact_id,
        content_sha256=actual_payload_digest,
        label_sha256=_label_digest(artifact),
    )
    scope = evaluate_action(envelope, context, verifier, now=now)
    if not scope.allowed:
        return scope

    def deny(reason: DecisionReason) -> Decision:
        return Decision(
            allowed=False,
            reason=reason,
            task_id=scope.task_id,
            request_digest=scope.request_digest,
        )

    if artifact.tenant_id != action.tenant_id or artifact.task_id != scope.task_id:
        return deny(DecisionReason.ARTIFACT_SCOPE_MISMATCH)
    if not verify_payload(artifact, payload):
        return deny(DecisionReason.PAYLOAD_DIGEST_MISMATCH)
    if destinations.policy_version != verifier.policy_version:
        return deny(DecisionReason.FLOW_POLICY_VERSION_MISMATCH)
    rule = destinations.get(action.destination)
    if rule is None:
        return deny(DecisionReason.DESTINATION_UNREGISTERED)
    if artifact.label.has_unknown_source:
        return deny(DecisionReason.UNKNOWN_PROVENANCE)
    if (
        CLASSIFICATION_RANK[artifact.label.confidentiality]
        > CLASSIFICATION_RANK[rule.max_data_classification]
    ):
        return deny(DecisionReason.DESTINATION_CLEARANCE_EXCEEDED)
    if artifact.label.integrity is Integrity.UNTRUSTED and not rule.accepts_untrusted:
        return deny(DecisionReason.UNTRUSTED_INPUT)
    return scope
