from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ai_chakravyuh.contracts import ActionGrant, DataClassification
from ai_chakravyuh.delegation import (
    AgentAuthority,
    DelegationError,
    DelegationIssuer,
    DelegationVerifier,
)

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def setup_chain():
    root_key, child_key, leaf_key = [Ed25519PrivateKey.generate() for _ in range(3)]
    grant = ActionGrant(
        action="repo.read",
        resource="repo:project",
        destinations=("report:internal", "report:public"),
        max_data_classification=DataClassification.CONFIDENTIAL,
    )
    root = DelegationIssuer("agent-root", root_key).sign_root(
        AgentAuthority(
            tenant_id="tenant-a",
            task_id=uuid4(),
            user_id="user-a",
            agent_id="agent-root",
            grants=(grant,),
            max_actions=10,
            max_depth=2,
            issued_at=NOW - timedelta(minutes=1),
            expires_at=NOW + timedelta(hours=2),
        )
    )
    narrowed = ActionGrant(
        action="repo.read",
        resource="repo:project",
        destinations=("report:internal",),
        max_data_classification=DataClassification.INTERNAL,
    )
    child = DelegationIssuer("agent-root", root_key).delegate(
        root.authority,
        root,
        (),
        child_agent_id="agent-child",
        grants=(narrowed,),
        max_actions=5,
        now=NOW,
    )
    child_authority = AgentAuthority(
        tenant_id="tenant-a",
        task_id=root.authority.task_id,
        user_id="user-a",
        agent_id="agent-child",
        grants=(narrowed,),
        max_actions=5,
        max_depth=1,
        issued_at=NOW,
        expires_at=child.delegation.expires_at,
    )
    leaf = DelegationIssuer("agent-child", child_key).delegate(
        child_authority,
        root,
        (child,),
        child_agent_id="agent-leaf",
        grants=(narrowed,),
        max_actions=2,
        now=NOW,
    )
    verifier = DelegationVerifier(
        {"agent-root": root_key.public_key()},
        {"agent-root": root_key.public_key(), "agent-child": child_key.public_key()},
    )
    return root, child, leaf, verifier, grant, narrowed


def test_delegation_preserves_original_user_and_attenuates_privilege() -> None:
    root, child, leaf, verifier, _, narrowed = setup_chain()
    final = verifier.verify(root, (child, leaf), expected_agent_id="agent-leaf", now=NOW)
    assert final.user_id == root.authority.user_id
    assert final.task_id == root.authority.task_id
    assert final.max_actions == 2
    assert final.max_depth == 0
    assert final.grants == (narrowed,)


def test_tampering_replay_wrong_peer_and_revocation_fail_closed() -> None:
    root, child, leaf, verifier, _, _ = setup_chain()
    forged = child.model_copy(
        update={"delegation": child.delegation.model_copy(update={"max_actions": 9})}
    )
    with pytest.raises(DelegationError, match="signature"):
        verifier.verify(root, (forged,), expected_agent_id="agent-child", now=NOW)
    with pytest.raises(DelegationError, match="expected agent"):
        verifier.verify(root, (child,), expected_agent_id="agent-leaf", now=NOW)
    with pytest.raises(DelegationError, match="depth"):
        verifier.verify(root, (leaf,), expected_agent_id="agent-leaf", now=NOW)
    revoked = DelegationVerifier(
        {"agent-root": verifier._root_keys["agent-root"]},
        verifier._agent_keys,
        revoked_agents=frozenset({"agent-child"}),
    )
    with pytest.raises(DelegationError, match="active parent"):
        revoked.verify(root, (child, leaf), expected_agent_id="agent-leaf", now=NOW)


def test_delegation_cannot_expand_destinations_budget_or_depth() -> None:
    root, _, _, _, broad, _ = setup_chain()
    issuer = DelegationIssuer("agent-root", Ed25519PrivateKey.generate())
    with pytest.raises(DelegationError, match="budget"):
        issuer.delegate(
            root.authority,
            root,
            (),
            child_agent_id="agent-child",
            grants=(broad,),
            max_actions=11,
            now=NOW,
        )
    wider = ActionGrant(
        action="repo.read",
        resource="repo:project",
        destinations=("report:outside",),
        max_data_classification=DataClassification.PUBLIC,
    )
    with pytest.raises(DelegationError, match="destinations"):
        issuer.delegate(
            root.authority,
            root,
            (),
            child_agent_id="agent-child",
            grants=(wider,),
            max_actions=1,
            now=NOW,
        )
