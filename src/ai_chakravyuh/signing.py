"""Signing and verification that must run outside the untrusted agent process."""

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone

from pydantic import Field

from ai_chakravyuh.contracts import Identifier, StrictModel, TaskContract

_DOMAIN = b"AI-CHAKRAVYUH-TASK-CONTRACT-V1\x00"


class ContractVerificationError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class SignedTaskContract(StrictModel):
    contract: TaskContract
    key_id: Identifier
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


def _canonical_bytes(contract: TaskContract, key_id: str) -> bytes:
    payload = {
        "contract": contract.model_dump(mode="json"),
        "key_id": key_id,
    }
    return _DOMAIN + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _signature(contract: TaskContract, key_id: str, secret: bytes) -> str:
    digest = hmac.new(secret, _canonical_bytes(contract, key_id), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _utc_now(now: datetime | None) -> datetime:
    value = now or datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("clock must be UTC")
    return value


class TrustedContractSigner:
    """Keep this object and its key in the trusted issuer, never in an agent tool."""

    def __init__(self, key_id: str, secret: bytes) -> None:
        if not key_id or not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("a key ID and at least 32 secret bytes are required")
        self.key_id = key_id
        self._secret = secret

    def sign(self, contract: TaskContract) -> SignedTaskContract:
        # Pydantic's model_copy(update=...) bypasses validation, so do not trust
        # an instance merely because its type is TaskContract.
        contract = TaskContract.model_validate(contract.model_dump(mode="python", warnings="error"))
        return SignedTaskContract(
            contract=contract,
            key_id=self.key_id,
            signature=_signature(contract, self.key_id, self._secret),
        )


class ContractVerifier:
    """Verifies authenticity, policy version, and task lifetime."""

    def __init__(self, keys: Mapping[str, bytes], policy_version: str) -> None:
        if not keys or not policy_version:
            raise ValueError("verification keys and policy version are required")
        if any(not isinstance(key, bytes) or len(key) < 32 for key in keys.values()):
            raise ValueError("verification keys must contain at least 32 bytes")
        self._keys = dict(keys)
        self.policy_version = policy_version

    def verify(self, envelope: SignedTaskContract, *, now: datetime | None = None) -> TaskContract:
        checked_at = _utc_now(now)
        secret = self._keys.get(envelope.key_id)
        if secret is None:
            raise ContractVerificationError("unknown_key")
        expected = _signature(envelope.contract, envelope.key_id, secret)
        if not hmac.compare_digest(expected, envelope.signature):
            raise ContractVerificationError("invalid_signature")
        contract = envelope.contract
        if contract.policy_version != self.policy_version:
            raise ContractVerificationError("policy_version_mismatch")
        if checked_at < contract.issued_at:
            raise ContractVerificationError("not_yet_valid")
        if checked_at >= contract.expires_at:
            raise ContractVerificationError("expired")
        return contract
