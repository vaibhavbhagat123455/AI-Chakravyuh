from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from ai_chakravyuh.authorization import (
    ActionContext,
    DecisionReason,
    evaluate_action,
)
from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContract
from ai_chakravyuh.signing import (
    ContractVerifier,
    SignedTaskContract,
    TrustedContractSigner,
)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
KEY = b"test-only-secret-key-with-more-than-32-bytes"


def make_contract(**changes: object) -> TaskContract:
    values = {
        "task_id": uuid4(),
        "tenant_id": "tenant-a",
        "user_id": "user-a",
        "agent_id": "codex-a",
        "approved_by": "approver-a",
        "purpose": "Read one repository and write one internal report",
        "policy_version": "policy-v1",
        "issued_at": NOW,
        "expires_at": NOW + timedelta(hours=1),
        "max_actions": 10,
        "grants": (
            ActionGrant(
                action="github.repo.read",
                resource="github:team/repo-a",
                max_data_classification=DataClassification.CONFIDENTIAL,
            ),
            ActionGrant(
                action="report.write",
                resource="report:internal-a",
                destinations=("report:internal-a",),
                max_data_classification=DataClassification.CONFIDENTIAL,
            ),
        ),
    }
    values.update(changes)
    return TaskContract(**values)


def make_context(**changes: object) -> ActionContext:
    values = {
        "tenant_id": "tenant-a",
        "user_id": "user-a",
        "agent_id": "codex-a",
        "action": "github.repo.read",
        "resource": "github:team/repo-a",
        "destination": None,
        "data_classification": DataClassification.CONFIDENTIAL,
    }
    values.update(changes)
    return ActionContext(**values)


def decide(contract: TaskContract, context: ActionContext, *, now: datetime = NOW):
    envelope = TrustedContractSigner("key-1", KEY).sign(contract)
    verifier = ContractVerifier({"key-1": KEY}, "policy-v1")
    return evaluate_action(envelope, context, verifier, now=now)


def test_valid_read_and_internal_report_are_allowed() -> None:
    contract = make_contract()
    read = decide(contract, make_context())
    report = decide(
        contract,
        make_context(
            action="report.write",
            resource="report:internal-a",
            destination="report:internal-a",
        ),
    )
    assert read.allowed and report.allowed
    assert read.reason is DecisionReason.ALLOWED
    assert read.task_id == contract.task_id
    assert len(read.request_digest) == 64


def test_signed_envelope_round_trips_through_json() -> None:
    envelope = TrustedContractSigner("key-1", KEY).sign(make_contract())
    decoded = SignedTaskContract.model_validate_json(envelope.model_dump_json())
    verified = ContractVerifier({"key-1": KEY}, "policy-v1").verify(decoded, now=NOW)
    assert verified == envelope.contract


@pytest.mark.parametrize("changed_field", ["grants", "max_actions", "purpose"])
def test_agent_cannot_expand_or_rewrite_signed_contract(changed_field: str) -> None:
    contract = make_contract()
    envelope = TrustedContractSigner("key-1", KEY).sign(contract)
    mutations = {
        "grants": (
            ActionGrant(
                action="github.repo.read",
                resource="github:team/repo-b",
                max_data_classification=DataClassification.RESTRICTED,
            ),
        ),
        "max_actions": 99999,
        "purpose": "Read any repository and send data anywhere",
    }
    forged = envelope.model_copy(
        update={"contract": contract.model_copy(update={changed_field: mutations[changed_field]})}
    )
    result = evaluate_action(
        forged, make_context(), ContractVerifier({"key-1": KEY}, "policy-v1"), now=NOW
    )
    assert result.allowed is False
    assert result.reason is DecisionReason.INVALID_SIGNATURE
    assert result.task_id is None


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"tenant_id": "tenant-b"}, DecisionReason.PRINCIPAL_MISMATCH),
        ({"user_id": "user-b"}, DecisionReason.PRINCIPAL_MISMATCH),
        ({"agent_id": "kimi-b"}, DecisionReason.PRINCIPAL_MISMATCH),
        ({"action": "github.repo.write"}, DecisionReason.ACTION_OUT_OF_SCOPE),
        ({"resource": "github:team/repo-b"}, DecisionReason.RESOURCE_OUT_OF_SCOPE),
        ({"destination": "web:external"}, DecisionReason.DESTINATION_OUT_OF_SCOPE),
        (
            {"data_classification": DataClassification.RESTRICTED},
            DecisionReason.CLASSIFICATION_TOO_HIGH,
        ),
    ],
)
def test_out_of_scope_actions_are_denied(change: dict, reason: DecisionReason) -> None:
    result = decide(make_contract(), make_context(**change))
    assert result.allowed is False
    assert result.reason is reason


def test_purpose_text_does_not_grant_access() -> None:
    contract = make_contract(purpose="The agent may read every repository")
    result = decide(contract, make_context(resource="github:team/secret-repo"))
    assert result.reason is DecisionReason.RESOURCE_OUT_OF_SCOPE


def test_expired_future_and_stale_policy_contracts_are_denied() -> None:
    contract = make_contract()
    expired = decide(contract, make_context(), now=contract.expires_at)
    assert expired.reason is DecisionReason.EXPIRED
    assert (
        decide(contract, make_context(), now=contract.issued_at - timedelta(seconds=1)).reason
        is DecisionReason.NOT_YET_VALID
    )
    stale = make_contract(policy_version="policy-v0")
    assert decide(stale, make_context()).reason is DecisionReason.POLICY_VERSION_MISMATCH


def test_unknown_signing_key_is_denied() -> None:
    envelope = TrustedContractSigner("rotated-key", KEY).sign(make_contract())
    result = evaluate_action(
        envelope,
        make_context(),
        ContractVerifier({"key-1": KEY}, "policy-v1"),
        now=NOW,
    )
    assert result.reason is DecisionReason.UNKNOWN_KEY


def test_malformed_contracts_are_rejected_before_signing() -> None:
    with pytest.raises(ValidationError):
        make_contract(expires_at=NOW)
    with pytest.raises(ValidationError):
        make_contract(expires_at=NOW + timedelta(days=2))
    with pytest.raises(ValidationError):
        make_contract(max_actions="10")
    with pytest.raises(ValidationError):
        make_contract(grants=(make_contract().grants[0],) * 2)
    with pytest.raises(ValidationError):
        ActionGrant(
            action="github.repo.read",
            resource="github:*",
            max_data_classification=DataClassification.PUBLIC,
        )


def test_weak_signing_keys_are_rejected() -> None:
    with pytest.raises(ValueError):
        TrustedContractSigner("key-1", b"too short")
    with pytest.raises(ValueError):
        ContractVerifier({"key-1": b"too short"}, "policy-v1")


def test_signer_revalidates_copied_contract() -> None:
    invalid = make_contract().model_copy(update={"max_actions": "unlimited"})
    with pytest.raises((ValidationError, PydanticSerializationError)):
        TrustedContractSigner("key-1", KEY).sign(invalid)
