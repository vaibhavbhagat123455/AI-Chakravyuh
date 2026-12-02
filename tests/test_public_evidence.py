import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ai_chakravyuh.audit import AuditEvent, AuditIntegrityError, AuditLedger
from ai_chakravyuh.forensics import export_evidence
from ai_chakravyuh.public_evidence import attest, verify_public


def test_independent_key_verifies_bundle_and_rejects_replacement(tmp_path):
    audit = AuditLedger(tmp_path / "audit.sqlite3")
    audit.initialize()
    audit.append(
        AuditEvent(
            task_id=uuid4(),
            invocation_id=uuid4(),
            occurred_at=datetime.now(timezone.utc),
            kind="decision",
            reason="blocked",
            request_digest="a" * 64,
            policy_version="test-v1",
        )
    )
    bundle = export_evidence(audit, "local-hmac", b"a" * 32)
    seed = Ed25519PrivateKey.generate().private_bytes_raw()
    attestation, public_key = attest(bundle, seed)
    assert len(verify_public(bundle, attestation, public_key).records) == 1
    with pytest.raises(AuditIntegrityError):
        verify_public(
            bundle, attestation, Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        )
    changed = json.loads(bundle)
    changed["records"][0]["event"]["reason"] = "allowed"
    with pytest.raises(AuditIntegrityError):
        verify_public(json.dumps(changed).encode(), attestation, public_key)
    altered_attestation = json.loads(attestation)
    altered_attestation["signature"] = "A" + altered_attestation["signature"][1:]
    with pytest.raises(AuditIntegrityError):
        verify_public(bundle, json.dumps(altered_attestation).encode(), public_key)


def test_run_results_are_bound_to_evidence(tmp_path):
    audit = AuditLedger(tmp_path / "audit.sqlite3")
    audit.initialize()
    bundle = export_evidence(audit, "local-hmac", b"a" * 32)
    seed = Ed25519PrivateKey.generate().private_bytes_raw()
    result = b'{"all_passed":true}'
    attestation, key = attest(bundle, seed, result)
    assert verify_public(bundle, attestation, key, result).checkpoint.sequence == 0
    with pytest.raises(AuditIntegrityError, match="required"):
        verify_public(bundle, attestation, key)
    with pytest.raises(AuditIntegrityError, match="differ"):
        verify_public(bundle, attestation, key, b'{"all_passed":false}')
