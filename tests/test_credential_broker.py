from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from ai_chakravyuh.credential_broker import (
    CredentialLeaseError,
    LeaseClaims,
    SqliteCredentialBroker,
)

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def setup(tmp_path):
    broker = SqliteCredentialBroker(
        tmp_path / "vault.sqlite3", b"e" * 32, b"signing-key-material-at-least-32-bytes"
    )
    broker.initialize()
    broker.store("github-read", "tenant-a", "repo.fetch", "repo:allowed", b"secret-token")
    args = {
        "tenant_id": "tenant-a",
        "task_id": uuid4(),
        "invocation_id": uuid4(),
        "credential_id": "github-read",
        "action": "repo.fetch",
        "resource": "repo:allowed",
        "now": NOW,
    }
    return broker, args


def test_credential_is_encrypted_and_exact_scope_leases_redeem_once(tmp_path) -> None:
    broker, args = setup(tmp_path)
    lease = broker.issue_lease(**args)
    assert broker.redeem(lease, now=NOW) == b"secret-token"
    with pytest.raises(CredentialLeaseError, match="already used"):
        broker.redeem(lease, now=NOW)
    assert b"secret-token" not in (tmp_path / "vault.sqlite3").read_bytes()


def test_scope_mismatch_missing_credential_and_forgery_fail(tmp_path) -> None:
    broker, args = setup(tmp_path)
    with pytest.raises(CredentialLeaseError, match="exact scope"):
        broker.issue_lease(**{**args, "resource": "repo:other"})
    lease = broker.issue_lease(**args)
    claims = lease.claims.model_copy(update={"task_id": uuid4()})
    with pytest.raises(CredentialLeaseError, match="signature"):
        broker.redeem(lease.model_copy(update={"claims": claims}), now=NOW)


def test_lease_expiry_and_credential_revocation_fail(tmp_path) -> None:
    broker, args = setup(tmp_path)
    lease = broker.issue_lease(**args, lifetime=timedelta(seconds=10))
    with pytest.raises(CredentialLeaseError, match="expired"):
        broker.redeem(lease, now=NOW + timedelta(seconds=10))
    fresh = broker.issue_lease(**args)
    broker.revoke_credential("github-read")
    with pytest.raises(CredentialLeaseError, match="revoked"):
        broker.redeem(fresh, now=NOW)


def test_lease_ttl_cannot_be_extended() -> None:
    with pytest.raises(ValueError, match="five minutes"):
        LeaseClaims(
            lease_id=uuid4(),
            tenant_id="tenant-a",
            task_id=uuid4(),
            invocation_id=uuid4(),
            credential_id="github-read",
            action="repo.fetch",
            resource="repo:allowed",
            issued_at=NOW,
            expires_at=NOW + timedelta(minutes=6),
        )
