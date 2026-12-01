from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from ai_chakravyuh.authorization import DecisionReason
from ai_chakravyuh.budget import (
    ActionBudgetStore,
    BudgetExhaustedError,
    DuplicateInvocationError,
    ForbiddenSequence,
    RevokedInvocationError,
    RevokedTaskError,
)
from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContract
from ai_chakravyuh.flow import DestinationRegistry, DestinationRule, OutboundAction
from ai_chakravyuh.provenance import Integrity, bind_source
from ai_chakravyuh.signing import ContractVerifier, TrustedContractSigner

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
KEY = b"test-only-secret-key-with-more-than-32-bytes"


def setup(tmp_path: Path, limit: int = 3, rules: tuple[ForbiddenSequence, ...] = ()):
    contract = TaskContract(
        task_id=uuid4(),
        tenant_id="tenant-a",
        user_id="user-a",
        agent_id="agent-a",
        approved_by="user-a",
        purpose="Produce a bounded internal report",
        policy_version="policy-v1",
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        max_actions=limit,
        grants=(
            ActionGrant(
                action="report.write",
                resource="report:internal",
                destinations=("report:internal",),
                max_data_classification=DataClassification.INTERNAL,
            ),
        ),
    )
    envelope = TrustedContractSigner("key-1", KEY).sign(contract)
    verifier = ContractVerifier({"key-1": KEY}, "policy-v1")
    store = ActionBudgetStore(tmp_path / "budget.sqlite3", verifier, rules)
    store.initialize()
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
    payload = b"internal report"
    artifact = bind_source(
        payload,
        tenant_id="tenant-a",
        task_id=contract.task_id,
        source_id="user:input",
        confidentiality=DataClassification.INTERNAL,
        integrity=Integrity.UNTRUSTED,
    )
    return store, envelope, action, artifact, payload, destinations


def test_reservation_is_durable_and_same_invocation_cannot_run_twice(tmp_path: Path) -> None:
    store, envelope, action, artifact, payload, destinations = setup(tmp_path, limit=1)
    invocation_id = uuid4()
    first = store.reserve_outbound(
        envelope, action, artifact, payload, destinations, invocation_id, now=NOW
    )
    assert first.allowed
    assert store.used(envelope.contract.task_id) == 1

    restarted = ActionBudgetStore(
        tmp_path / "budget.sqlite3", ContractVerifier({"key-1": KEY}, "policy-v1")
    )
    with pytest.raises(DuplicateInvocationError):
        restarted.reserve_outbound(
            envelope, action, artifact, payload, destinations, invocation_id, now=NOW
        )
    with pytest.raises(BudgetExhaustedError):
        restarted.reserve_outbound(
            envelope, action, artifact, payload, destinations, uuid4(), now=NOW
        )
    assert restarted.used(envelope.contract.task_id) == 1


def test_denied_flow_does_not_consume_budget(tmp_path: Path) -> None:
    store, envelope, action, artifact, payload, destinations = setup(tmp_path)
    denied = store.reserve_outbound(
        envelope, action, artifact, b"changed", destinations, uuid4(), now=NOW
    )
    assert not denied.allowed
    assert store.used(envelope.contract.task_id) == 0


def test_expired_task_cannot_reserve_a_slot(tmp_path: Path) -> None:
    store, envelope, action, artifact, payload, destinations = setup(tmp_path)
    denied = store.reserve_outbound(
        envelope,
        action,
        artifact,
        payload,
        destinations,
        uuid4(),
        now=NOW + timedelta(hours=2),
    )
    assert denied.reason is DecisionReason.EXPIRED
    assert store.used(envelope.contract.task_id) == 0


def test_concurrent_reservations_never_exceed_signed_limit(tmp_path: Path) -> None:
    store, envelope, action, artifact, payload, destinations = setup(tmp_path, limit=3)

    def attempt(_: int) -> bool:
        try:
            return store.reserve_outbound(
                envelope, action, artifact, payload, destinations, uuid4(), now=NOW
            ).allowed
        except BudgetExhaustedError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(12)))
    assert results.count(True) == 3
    assert store.used(envelope.contract.task_id) == 3


def test_task_revocation_is_durable_and_blocks_new_reservations(tmp_path: Path) -> None:
    store, envelope, action, artifact, payload, destinations = setup(tmp_path)
    store.revoke_task(envelope.contract.task_id, now=NOW)
    restarted = ActionBudgetStore(
        tmp_path / "budget.sqlite3", ContractVerifier({"key-1": KEY}, "policy-v1")
    )
    with pytest.raises(RevokedTaskError):
        restarted.reserve_outbound(
            envelope, action, artifact, payload, destinations, uuid4(), now=NOW
        )
    assert restarted.used(envelope.contract.task_id) == 0


def test_one_revoked_invocation_does_not_block_other_invocations(tmp_path: Path) -> None:
    store, envelope, action, artifact, payload, destinations = setup(tmp_path)
    blocked_id = uuid4()
    store.revoke_invocation(envelope.contract.task_id, blocked_id, now=NOW)
    with pytest.raises(RevokedInvocationError):
        store.reserve_outbound(
            envelope, action, artifact, payload, destinations, blocked_id, now=NOW
        )
    allowed = store.reserve_outbound(
        envelope, action, artifact, payload, destinations, uuid4(), now=NOW
    )
    assert allowed.allowed
    assert store.used(envelope.contract.task_id) == 1


def test_forbidden_sequence_is_checked_with_reservation_and_survives_restart(
    tmp_path: Path,
) -> None:
    rule = ForbiddenSequence(
        prior_action="report.write",
        prior_destination="report:internal",
        next_action="report.write",
        next_destination="report:internal",
    )
    store, envelope, action, artifact, payload, destinations = setup(tmp_path, rules=(rule,))
    assert store.reserve_outbound(
        envelope, action, artifact, payload, destinations, uuid4(), now=NOW
    ).allowed
    restarted = ActionBudgetStore(
        tmp_path / "budget.sqlite3", ContractVerifier({"key-1": KEY}, "policy-v1"), (rule,)
    )
    denied = restarted.reserve_outbound(
        envelope, action, artifact, payload, destinations, uuid4(), now=NOW
    )
    assert denied.reason is DecisionReason.FORBIDDEN_SEQUENCE
    assert restarted.used(envelope.contract.task_id) == 1


def test_concurrent_forbidden_sequence_allows_only_first_reservation(tmp_path: Path) -> None:
    rule = ForbiddenSequence(prior_action="report.write", next_action="report.write")
    store, envelope, action, artifact, payload, destinations = setup(
        tmp_path, limit=20, rules=(rule,)
    )

    def attempt(_: int) -> bool:
        return store.reserve_outbound(
            envelope, action, artifact, payload, destinations, uuid4(), now=NOW
        ).allowed

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count(True) == 1
    assert store.used(envelope.contract.task_id) == 1
