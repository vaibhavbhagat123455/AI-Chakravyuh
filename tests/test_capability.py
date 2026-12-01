from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from ai_chakravyuh.capability import CapabilityError, CapabilityVerifier, TrustedCapabilityIssuer
from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContract
from ai_chakravyuh.flow import DestinationRegistry, DestinationRule, OutboundAction
from ai_chakravyuh.provenance import Integrity, bind_source
from ai_chakravyuh.signing import ContractVerifier, TrustedContractSigner

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
TASK_KEY = b"test-task-key-at-least-thirty-two-bytes-long"
CAP_KEY = b"different-capability-key-at-least-thirty-two-bytes"


def setup():
    contract = TaskContract(
        task_id=uuid4(),
        tenant_id="tenant-a",
        user_id="user-a",
        agent_id="agent-a",
        approved_by="user-a",
        purpose="Write one synthetic report",
        policy_version="policy-v1",
        issued_at=NOW,
        expires_at=NOW + timedelta(minutes=6),
        max_actions=2,
        grants=(
            ActionGrant(
                action="report.write",
                resource="report:internal",
                destinations=("report:internal",),
                max_data_classification=DataClassification.INTERNAL,
            ),
        ),
    )
    envelope = TrustedContractSigner("task-key", TASK_KEY).sign(contract)
    verifier = ContractVerifier({"task-key": TASK_KEY}, "policy-v1")
    action = OutboundAction(
        tenant_id="tenant-a",
        user_id="user-a",
        agent_id="agent-a",
        action="report.write",
        resource="report:internal",
        destination="report:internal",
    )
    destinations = DestinationRegistry(
        "policy-v1",
        (
            DestinationRule(
                destination="report:internal",
                max_data_classification=DataClassification.INTERNAL,
                accepts_untrusted=True,
            ),
        ),
    )
    payload = b"internal content"
    artifact = bind_source(
        payload,
        tenant_id="tenant-a",
        task_id=contract.task_id,
        source_id="user:input",
        confidentiality=DataClassification.INTERNAL,
        integrity=Integrity.UNTRUSTED,
    )
    invocation_id = uuid4()
    token = TrustedCapabilityIssuer("cap-key", CAP_KEY, verifier, "gateway-a").issue_outbound(
        envelope,
        action,
        artifact,
        payload,
        destinations,
        invocation_id,
        now=NOW,
        lifetime=timedelta(minutes=10),
    )
    return token, action, artifact, invocation_id, contract.task_id


def test_capability_is_bounded_by_contract_expiry() -> None:
    token, action, artifact, invocation_id, task_id = setup()
    assert token.claims.expires_at == NOW + timedelta(minutes=6)
    verifier = CapabilityVerifier({"cap-key": CAP_KEY}, "gateway-a", "policy-v1")
    assert (
        verifier.verify_outbound(
            token,
            action,
            artifact,
            token.claims.request_digest,
            invocation_id,
            task_id,
            now=NOW + timedelta(minutes=5),
        )
        == token.claims
    )
    with pytest.raises(CapabilityError, match="not currently valid"):
        verifier.verify_outbound(
            token,
            action,
            artifact,
            token.claims.request_digest,
            invocation_id,
            task_id,
            now=NOW + timedelta(minutes=6),
        )


def test_capability_rejects_wrong_audience_and_changed_request() -> None:
    token, action, artifact, invocation_id, task_id = setup()
    wrong_audience = CapabilityVerifier({"cap-key": CAP_KEY}, "gateway-b", "policy-v1")
    with pytest.raises(CapabilityError, match="audience"):
        wrong_audience.verify_outbound(
            token, action, artifact, token.claims.request_digest, invocation_id, task_id, now=NOW
        )
    verifier = CapabilityVerifier({"cap-key": CAP_KEY}, "gateway-a", "policy-v1")
    changed = action.model_copy(update={"resource": "report:other"})
    with pytest.raises(CapabilityError, match="does not match"):
        verifier.verify_outbound(
            token, changed, artifact, token.claims.request_digest, invocation_id, task_id, now=NOW
        )
    with pytest.raises(CapabilityError, match="does not match"):
        verifier.verify_outbound(token, action, artifact, "0" * 64, invocation_id, task_id, now=NOW)
