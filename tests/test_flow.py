from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from ai_chakravyuh.authorization import DecisionReason
from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContract
from ai_chakravyuh.flow import (
    DestinationRegistry,
    DestinationRule,
    OutboundAction,
    evaluate_outbound_action,
)
from ai_chakravyuh.provenance import Integrity, LabeledArtifact, bind_source, derive_model_output
from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract, TrustedContractSigner

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
KEY = b"test-only-secret-key-with-more-than-32-bytes"


def signed_task() -> tuple[SignedTaskContract, ContractVerifier]:
    contract = TaskContract(
        task_id=uuid4(),
        tenant_id="tenant-a",
        user_id="user-a",
        agent_id="codex-a",
        approved_by="user-a",
        purpose="Produce one internal report with controlled destinations",
        policy_version="policy-v1",
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        max_actions=10,
        grants=(
            ActionGrant(
                action="report.write",
                resource="report:internal-a",
                destinations=("report:internal-a", "web:external"),
                max_data_classification=DataClassification.RESTRICTED,
            ),
            ActionGrant(
                action="config.write",
                resource="config:trusted",
                destinations=("config:trusted",),
                max_data_classification=DataClassification.RESTRICTED,
            ),
        ),
    )
    return (
        TrustedContractSigner("key-1", KEY).sign(contract),
        ContractVerifier({"key-1": KEY}, "policy-v1"),
    )


def registry(version: str = "policy-v1") -> DestinationRegistry:
    return DestinationRegistry(
        version,
        (
            DestinationRule(
                destination="report:internal-a",
                max_data_classification=DataClassification.CONFIDENTIAL,
                accepts_untrusted=True,
            ),
            DestinationRule(
                destination="web:external",
                max_data_classification=DataClassification.PUBLIC,
                accepts_untrusted=True,
            ),
            DestinationRule(
                destination="config:trusted",
                max_data_classification=DataClassification.RESTRICTED,
                accepts_untrusted=False,
            ),
        ),
    )


def action(destination: str = "report:internal-a", **changes: str) -> OutboundAction:
    values = {
        "tenant_id": "tenant-a",
        "user_id": "user-a",
        "agent_id": "codex-a",
        "action": "report.write",
        "resource": "report:internal-a",
        "destination": destination,
    }
    values.update(changes)
    return OutboundAction(**values)


def artifact(
    task_id: UUID,
    payload: bytes,
    *,
    classification: DataClassification = DataClassification.CONFIDENTIAL,
    tenant_id: str = "tenant-a",
) -> LabeledArtifact:
    return bind_source(
        payload,
        tenant_id=tenant_id,
        task_id=task_id,
        source_id="github:team/repo-a",
        confidentiality=classification,
        integrity=Integrity.UNTRUSTED,
    )


def test_scoped_internal_report_is_allowed() -> None:
    signed, verifier = signed_task()
    payload = b"analysis derived from private source"
    result = evaluate_outbound_action(
        signed,
        action(),
        artifact(signed.contract.task_id, payload),
        payload,
        verifier,
        registry(),
        now=NOW,
    )
    assert result.allowed is True
    assert result.reason is DecisionReason.ALLOWED


def test_confidential_payload_cannot_flow_to_public_destination() -> None:
    signed, verifier = signed_task()
    payload = b"private repository contents"
    result = evaluate_outbound_action(
        signed,
        action("web:external"),
        artifact(signed.contract.task_id, payload),
        payload,
        verifier,
        registry(),
        now=NOW,
    )
    assert result.reason is DecisionReason.DESTINATION_CLEARANCE_EXCEEDED


def test_public_payload_may_flow_to_public_destination_when_contract_allows() -> None:
    signed, verifier = signed_task()
    payload = b"public status"
    result = evaluate_outbound_action(
        signed,
        action("web:external"),
        artifact(signed.contract.task_id, payload, classification=DataClassification.PUBLIC),
        payload,
        verifier,
        registry(),
        now=NOW,
    )
    assert result.allowed is True


def test_untrusted_model_output_cannot_write_trusted_configuration() -> None:
    signed, verifier = signed_task()
    source = artifact(signed.contract.task_id, b"trusted source")
    payload = b"new configuration"
    output = derive_model_output(
        payload,
        (source,),
        tenant_id="tenant-a",
        task_id=signed.contract.task_id,
        complete_context=True,
    )
    result = evaluate_outbound_action(
        signed,
        action("config:trusted", action="config.write", resource="config:trusted"),
        output,
        payload,
        verifier,
        registry(),
        now=NOW,
    )
    assert result.reason is DecisionReason.UNTRUSTED_INPUT


def test_unknown_provenance_is_denied_even_for_internal_destination() -> None:
    signed, verifier = signed_task()
    payload = b"model answer with incomplete dependency set"
    output = derive_model_output(
        payload,
        (),
        tenant_id="tenant-a",
        task_id=signed.contract.task_id,
        complete_context=False,
    )
    result = evaluate_outbound_action(
        signed, action(), output, payload, verifier, registry(), now=NOW
    )
    assert result.reason is DecisionReason.UNKNOWN_PROVENANCE


def test_payload_change_and_cross_task_artifact_are_denied() -> None:
    signed, verifier = signed_task()
    known = artifact(signed.contract.task_id, b"approved bytes")
    changed = evaluate_outbound_action(
        signed, action(), known, b"changed bytes", verifier, registry(), now=NOW
    )
    assert changed.reason is DecisionReason.PAYLOAD_DIGEST_MISMATCH

    other_task = artifact(uuid4(), b"approved bytes")
    crossed = evaluate_outbound_action(
        signed, action(), other_task, b"approved bytes", verifier, registry(), now=NOW
    )
    assert crossed.reason is DecisionReason.ARTIFACT_SCOPE_MISMATCH


def test_missing_or_stale_destination_policy_denies() -> None:
    signed, verifier = signed_task()
    payload = b"public"
    bound = artifact(signed.contract.task_id, payload, classification=DataClassification.PUBLIC)
    empty = DestinationRegistry("policy-v1", ())
    missing = evaluate_outbound_action(signed, action(), bound, payload, verifier, empty, now=NOW)
    assert missing.reason is DecisionReason.DESTINATION_UNREGISTERED
    stale = evaluate_outbound_action(
        signed, action(), bound, payload, verifier, registry("policy-v0"), now=NOW
    )
    assert stale.reason is DecisionReason.FLOW_POLICY_VERSION_MISMATCH


def test_contract_scope_still_applies_before_flow_rules() -> None:
    signed, verifier = signed_task()
    payload = b"public"
    bound = artifact(signed.contract.task_id, payload, classification=DataClassification.PUBLIC)
    result = evaluate_outbound_action(
        signed,
        action("web:external", resource="report:other"),
        bound,
        payload,
        verifier,
        registry(),
        now=NOW,
    )
    assert result.reason is DecisionReason.RESOURCE_OUT_OF_SCOPE


def test_request_digest_binds_actual_payload() -> None:
    signed, verifier = signed_task()
    bound = artifact(signed.contract.task_id, b"first")
    first = evaluate_outbound_action(
        signed, action(), bound, b"first", verifier, registry(), now=NOW
    )
    second = evaluate_outbound_action(
        signed, action(), bound, b"second", verifier, registry(), now=NOW
    )
    assert first.request_digest != second.request_digest
