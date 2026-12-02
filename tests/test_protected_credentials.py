import hashlib
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from ai_chakravyuh.credential_admin import vault_status
from ai_chakravyuh.credential_broker import CredentialLeaseError
from ai_chakravyuh.protected_credentials import open_windows_broker

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Requires real Windows DPAPI")


def test_protected_broker_reopens_and_preserves_single_use_leases(tmp_path):
    state = tmp_path / "vault"
    broker = open_windows_broker(state, create=True)
    secret = b"credential-fixture-for-tests-only"
    broker.store("provider-read", "tenant-a", "repo.fetch", "repo:allowed", secret)
    now = datetime.now(timezone.utc)
    lease = broker.issue_lease(
        tenant_id="tenant-a",
        task_id=uuid4(),
        invocation_id=uuid4(),
        credential_id="provider-read",
        action="repo.fetch",
        resource="repo:allowed",
        now=now,
    )
    key_before = (state / "credential-master.dpapi").read_bytes()
    child = subprocess.run(
        [
            sys.executable,
            "-c",
            "import hashlib,sys; from pathlib import Path; "
            "from ai_chakravyuh.protected_credentials import open_windows_broker; "
            "from ai_chakravyuh.credential_broker import SignedCredentialLease; "
            "lease=SignedCredentialLease.model_validate_json(sys.stdin.read()); "
            "value=open_windows_broker(Path(sys.argv[1])).redeem(lease); "
            "print(hashlib.sha256(value).hexdigest())",
            str(state),
        ],
        input=lease.model_dump_json(),
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    assert child.stdout.strip() == hashlib.sha256(secret).hexdigest()
    with pytest.raises(CredentialLeaseError, match="already used"):
        open_windows_broker(state).redeem(lease, now=now)
    assert (state / "credential-master.dpapi").read_bytes() == key_before
    assert vault_status(state)["consumed_leases"] == 1
    for file in state.iterdir():
        if file.is_file():
            assert secret not in file.read_bytes()


def test_existing_vault_never_regenerates_missing_or_invalid_key(tmp_path):
    open_windows_broker(tmp_path, create=True)
    key = tmp_path / "credential-master.dpapi"
    key.unlink()
    with pytest.raises(FileNotFoundError):
        open_windows_broker(tmp_path, create=True)
    assert not key.exists()
    key.write_bytes(b"damaged-key")
    with pytest.raises(ValueError):
        open_windows_broker(tmp_path, create=True)
    assert key.read_bytes() == b"damaged-key"


def test_revocation_and_not_before_survive_reopening(tmp_path):
    broker = open_windows_broker(tmp_path, create=True)
    broker.store("provider-read", "tenant-a", "repo.fetch", "repo:allowed", b"test-secret")
    now = datetime.now(timezone.utc)
    lease = broker.issue_lease(
        tenant_id="tenant-a",
        task_id=uuid4(),
        invocation_id=uuid4(),
        credential_id="provider-read",
        action="repo.fetch",
        resource="repo:allowed",
        now=now,
    )
    with pytest.raises(CredentialLeaseError, match="not yet valid"):
        broker.redeem(lease, now=now - timedelta(seconds=1))
    open_windows_broker(tmp_path).revoke_credential("provider-read")
    with pytest.raises(CredentialLeaseError, match="revoked"):
        open_windows_broker(tmp_path).redeem(lease, now=now)
    assert vault_status(tmp_path)["active_credentials"] == 0


def test_open_missing_vault_has_no_side_effect(tmp_path):
    state = tmp_path / "absent"
    with pytest.raises(ValueError, match="not initialized"):
        open_windows_broker(state)
    assert not state.exists()


def test_stored_scope_is_validated_before_persistence(tmp_path):
    broker = open_windows_broker(tmp_path, create=True)
    with pytest.raises(ValueError):
        broker.store("bad\x00id", "tenant-a", "repo.fetch", "repo:allowed", b"test-secret")
    assert vault_status(tmp_path)["credentials"] == 0
