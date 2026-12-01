"""Pure scope decision over an authenticated, normalized action context."""

import hashlib
import json
from datetime import datetime
from enum import Enum
from uuid import UUID

from pydantic import Field

from ai_chakravyuh.contracts import (
    CLASSIFICATION_RANK,
    ActionName,
    DataClassification,
    Identifier,
    OpaqueId,
    StrictModel,
)
from ai_chakravyuh.signing import (
    ContractVerificationError,
    ContractVerifier,
    SignedTaskContract,
)


class ActionContext(StrictModel):
    """The gateway must populate identity, labels, and IDs from trusted adapters."""

    tenant_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    action: ActionName
    resource: OpaqueId
    destination: OpaqueId | None = None
    data_classification: DataClassification
    artifact_id: UUID | None = None
    content_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    label_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class DecisionReason(str, Enum):
    ALLOWED = "allowed"
    INVALID_CONTRACT = "invalid_contract"
    UNKNOWN_KEY = "unknown_key"
    INVALID_SIGNATURE = "invalid_signature"
    POLICY_VERSION_MISMATCH = "policy_version_mismatch"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    PRINCIPAL_MISMATCH = "principal_mismatch"
    ACTION_OUT_OF_SCOPE = "action_out_of_scope"
    RESOURCE_OUT_OF_SCOPE = "resource_out_of_scope"
    DESTINATION_OUT_OF_SCOPE = "destination_out_of_scope"
    CLASSIFICATION_TOO_HIGH = "classification_too_high"
    ARTIFACT_SCOPE_MISMATCH = "artifact_scope_mismatch"
    PAYLOAD_DIGEST_MISMATCH = "payload_digest_mismatch"
    FLOW_POLICY_VERSION_MISMATCH = "flow_policy_version_mismatch"
    DESTINATION_UNREGISTERED = "destination_unregistered"
    UNKNOWN_PROVENANCE = "unknown_provenance"
    DESTINATION_CLEARANCE_EXCEEDED = "destination_clearance_exceeded"
    UNTRUSTED_INPUT = "untrusted_input"
    FORBIDDEN_SEQUENCE = "forbidden_sequence"


class Decision(StrictModel):
    allowed: bool
    reason: DecisionReason
    task_id: UUID | None
    request_digest: str


def _request_digest(context: ActionContext) -> str:
    payload = json.dumps(
        context.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def evaluate_action(
    envelope: SignedTaskContract,
    context: ActionContext,
    verifier: ContractVerifier,
    *,
    now: datetime | None = None,
) -> Decision:
    """Deny by default; this function does not execute, reserve budget, or audit."""

    digest = _request_digest(context)

    def deny(reason: DecisionReason, task_id: UUID | None = None) -> Decision:
        return Decision(allowed=False, reason=reason, task_id=task_id, request_digest=digest)

    try:
        contract = verifier.verify(envelope, now=now)
    except ContractVerificationError as exc:
        return deny(DecisionReason(exc.reason))

    if (
        context.tenant_id != contract.tenant_id
        or context.user_id != contract.user_id
        or context.agent_id != contract.agent_id
    ):
        return deny(DecisionReason.PRINCIPAL_MISMATCH, contract.task_id)

    action_grants = [grant for grant in contract.grants if grant.action == context.action]
    if not action_grants:
        return deny(DecisionReason.ACTION_OUT_OF_SCOPE, contract.task_id)

    grant = next((grant for grant in action_grants if grant.resource == context.resource), None)
    if grant is None:
        return deny(DecisionReason.RESOURCE_OUT_OF_SCOPE, contract.task_id)

    if context.destination is None:
        if grant.destinations:
            return deny(DecisionReason.DESTINATION_OUT_OF_SCOPE, contract.task_id)
    elif context.destination not in grant.destinations:
        return deny(DecisionReason.DESTINATION_OUT_OF_SCOPE, contract.task_id)

    if (
        CLASSIFICATION_RANK[context.data_classification]
        > CLASSIFICATION_RANK[grant.max_data_classification]
    ):
        return deny(DecisionReason.CLASSIFICATION_TOO_HIGH, contract.task_id)

    return Decision(
        allowed=True,
        reason=DecisionReason.ALLOWED,
        task_id=contract.task_id,
        request_digest=digest,
    )
