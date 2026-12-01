"""Trusted approval boundary for issuing signed task contracts."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from ai_chakravyuh.contracts import Identifier, StrictModel, TaskContract, TaskContractRequest
from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract, TrustedContractSigner
from ai_chakravyuh.storage import SqliteContractRepository


class ApproverIdentity(StrictModel):
    """Must be constructed by a verified authentication adapter, not model output."""

    tenant_id: Identifier
    subject_id: Identifier
    scopes: frozenset[str]


class ContractIssuer:
    def __init__(
        self,
        signer: TrustedContractSigner,
        verifier: ContractVerifier,
        repository: SqliteContractRepository,
    ) -> None:
        self._signer = signer
        self._verifier = verifier
        self._repository = repository

    def issue(
        self,
        request: TaskContractRequest,
        approver: ApproverIdentity,
        *,
        now: datetime | None = None,
    ) -> SignedTaskContract:
        request = TaskContractRequest.model_validate(
            request.model_dump(mode="python", warnings="error")
        )
        approver = ApproverIdentity.model_validate(
            approver.model_dump(mode="python", warnings="error")
        )
        if "task:approve" not in approver.scopes:
            raise PermissionError("task approval scope is required")
        if approver.tenant_id != request.tenant_id or approver.subject_id != request.user_id:
            raise PermissionError("approver cannot approve this user's task")

        issued_at = now or datetime.now(timezone.utc)
        if issued_at.tzinfo is None or issued_at.utcoffset() != timedelta(0):
            raise ValueError("clock must be UTC")
        contract = TaskContract(
            task_id=uuid4(),
            tenant_id=request.tenant_id,
            user_id=request.user_id,
            agent_id=request.agent_id,
            approved_by=approver.subject_id,
            purpose=request.purpose,
            policy_version=self._verifier.policy_version,
            issued_at=issued_at,
            expires_at=issued_at + timedelta(minutes=request.duration_minutes),
            max_actions=request.max_actions,
            grants=request.grants,
        )
        signed = self._signer.sign(contract)
        self._repository.save(signed, now=issued_at)
        return signed
