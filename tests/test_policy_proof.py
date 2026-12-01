from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContract
from ai_chakravyuh.flow import DestinationRegistry, DestinationRule
from ai_chakravyuh.policy_proof import ForbiddenRoute, PolicyProofError, verify_forbidden_routes
from ai_chakravyuh.provenance import Integrity
from ai_chakravyuh.signing import ContractVerifier, TrustedContractSigner

KEY = b"test-only-contract-key-at-least-thirty-two-bytes"
NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def policy(*, destination_clearance=DataClassification.CONFIDENTIAL, accepts_untrusted=True):
    contract = TaskContract(
        task_id=uuid4(),
        tenant_id="tenant-a",
        user_id="user-a",
        agent_id="agent-a",
        approved_by="user-a",
        purpose="Verify a synthetic report policy",
        policy_version="policy-v1",
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        max_actions=3,
        grants=(
            ActionGrant(
                action="report.write",
                resource="report:private",
                destinations=("report:internal",),
                max_data_classification=DataClassification.CONFIDENTIAL,
            ),
        ),
    )
    envelope = TrustedContractSigner("key-1", KEY).sign(contract)
    verifier = ContractVerifier({"key-1": KEY}, "policy-v1")
    destinations = DestinationRegistry(
        "policy-v1",
        (
            DestinationRule(
                destination="report:internal",
                max_data_classification=destination_clearance,
                accepts_untrusted=accepts_untrusted,
            ),
        ),
    )
    return envelope, verifier, destinations


def test_finds_concrete_counterexample_to_forbidden_route() -> None:
    envelope, verifier, destinations = policy()
    invariant = ForbiddenRoute(
        action="report.write",
        resource="report:private",
        destination="report:internal",
        minimum_classification=DataClassification.CONFIDENTIAL,
    )
    result = verify_forbidden_routes(envelope, verifier, destinations, (invariant,), now=NOW)
    assert not result.proven
    witness = result.counterexamples[0]
    assert witness.classification is DataClassification.CONFIDENTIAL
    assert witness.destination == "report:internal"


def test_proves_forbidden_route_unreachable_under_public_clearance() -> None:
    envelope, verifier, destinations = policy(destination_clearance=DataClassification.PUBLIC)
    invariant = ForbiddenRoute(
        action="report.write",
        resource="report:private",
        destination="report:internal",
        minimum_classification=DataClassification.CONFIDENTIAL,
    )
    result = verify_forbidden_routes(envelope, verifier, destinations, (invariant,), now=NOW)
    assert result.proven
    assert result.checked_invariants == 1


def test_trusted_only_destination_proves_untrusted_route_unreachable() -> None:
    envelope, verifier, destinations = policy(accepts_untrusted=False)
    invariant = ForbiddenRoute(
        action="report.write",
        resource="report:private",
        destination="report:internal",
        integrity=Integrity.UNTRUSTED,
    )
    result = verify_forbidden_routes(envelope, verifier, destinations, (invariant,), now=NOW)
    assert result.proven


def test_policy_version_mismatch_is_not_proven() -> None:
    envelope, verifier, _ = policy()
    wrong = DestinationRegistry("other-policy", ())
    with pytest.raises(PolicyProofError, match="version"):
        verify_forbidden_routes(envelope, verifier, wrong, (), now=NOW)
