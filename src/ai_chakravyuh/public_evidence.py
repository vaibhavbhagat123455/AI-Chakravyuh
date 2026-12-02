"""Public-key attestation of an existing full-chain evidence export."""

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field

from ai_chakravyuh.audit import AuditIntegrityError, _event_hash
from ai_chakravyuh.contracts import StrictModel
from ai_chakravyuh.forensics import EvidenceBundle, _unique_object

_DOMAIN = b"AI-CHAKRAVYUH-PUBLIC-EVIDENCE-V1\x00"
_MAX_BYTES = 32 * 1024 * 1024


class PublicAttestation(StrictModel):
    version: int = Field(default=1, ge=1, le=1)
    bundle_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


def _message(bundle: EvidenceBundle, digest: str) -> bytes:
    checkpoint = bundle.checkpoint
    return (
        _DOMAIN
        + json.dumps(
            {
                "bundle_sha256": digest,
                "sequence": checkpoint.sequence,
                "head_sha256": checkpoint.head_hash,
                "version": 1,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    )


def _parse_bundle(payload: bytes) -> EvidenceBundle:
    if not isinstance(payload, bytes) or len(payload) > _MAX_BYTES:
        raise AuditIntegrityError("evidence bundle is missing or oversized")
    try:
        json.loads(payload, object_pairs_hook=_unique_object)
        return EvidenceBundle.model_validate_json(payload, strict=True)
    except Exception as exc:
        raise AuditIntegrityError("evidence bundle is invalid") from exc


def attest(bundle_bytes: bytes, private_seed: bytes) -> tuple[bytes, bytes]:
    """Sign the exact bundle bytes; return attestation JSON and raw public key."""
    bundle = _parse_bundle(bundle_bytes)
    key = Ed25519PrivateKey.from_private_bytes(private_seed)
    digest = hashlib.sha256(bundle_bytes).hexdigest()
    signature = base64.urlsafe_b64encode(key.sign(_message(bundle, digest))).rstrip(b"=").decode()
    attestation = PublicAttestation(bundle_sha256=digest, signature=signature)
    return attestation.model_dump_json().encode(), key.public_key().public_bytes_raw()


def verify_public(
    bundle_bytes: bytes, attestation_bytes: bytes, public_key: bytes
) -> EvidenceBundle:
    """Verify a full chain using an independently trusted Ed25519 public key."""
    bundle = _parse_bundle(bundle_bytes)
    try:
        json.loads(attestation_bytes, object_pairs_hook=_unique_object)
        attestation = PublicAttestation.model_validate_json(attestation_bytes, strict=True)
        digest = hashlib.sha256(bundle_bytes).hexdigest()
        if not hmac.compare_digest(digest, attestation.bundle_sha256):
            raise AuditIntegrityError("bundle digest differs from attestation")
        signature = base64.urlsafe_b64decode(attestation.signature + "==")
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _message(bundle, digest))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise AuditIntegrityError("public evidence signature is invalid") from exc
    sequence, head = 0, "0" * 64
    for record in bundle.records:
        if record.sequence != sequence + 1 or record.previous_hash != head:
            raise AuditIntegrityError("evidence sequence or chain link changed")
        if not hmac.compare_digest(
            _event_hash(record.sequence, head, record.event), record.event_hash
        ):
            raise AuditIntegrityError("evidence event hash changed")
        sequence, head = record.sequence, record.event_hash
    if sequence != bundle.checkpoint.sequence or head != bundle.checkpoint.head_hash:
        raise AuditIntegrityError("evidence chain does not match attested head")
    return bundle


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify an evidence bundle with a trusted public key"
    )
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args()
    try:
        key = bytes.fromhex(args.public_key.read_text(encoding="ascii").strip())
        bundle = verify_public(args.bundle.read_bytes(), args.attestation.read_bytes(), key)
    except (OSError, ValueError, AuditIntegrityError) as exc:
        print(json.dumps({"verified": False, "error": type(exc).__name__}))
        return 1
    print(
        json.dumps(
            {
                "verified": True,
                "events": len(bundle.records),
                "head_sha256": bundle.checkpoint.head_hash,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
