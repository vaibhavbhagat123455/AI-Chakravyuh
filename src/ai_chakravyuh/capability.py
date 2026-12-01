"""Short-lived, request-bound capability for one gateway invocation."""

import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

from pydantic import Field, model_validator

from ai_chakravyuh.contracts import ActionName, Identifier, OpaqueId, StrictModel
from ai_chakravyuh.flow import DestinationRegistry, OutboundAction, evaluate_outbound_action
from ai_chakravyuh.provenance import LabeledArtifact
from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract

_DOMAIN = b"AI-CHAKRAVYUH-CAPABILITY-V1\x00"
_MAX_LIFETIME = timedelta(minutes=10)


class CapabilityError(Exception):
    pass


class CapabilityClaims(StrictModel):
    capability_version: int = Field(default=1, strict=True, ge=1, le=1)
    invocation_id: UUID
    task_id: UUID
    tenant_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    audience: Identifier
    action: ActionName
    resource: OpaqueId
    destination: OpaqueId
    artifact_id: UUID
    request_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: Identifier
    issued_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def bounded_lifetime(self) -> "CapabilityClaims":
        for value in (self.issued_at, self.expires_at):
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError("capability times must be UTC")
        if not self.issued_at < self.expires_at <= self.issued_at + _MAX_LIFETIME:
            raise ValueError("capability lifetime must be positive and at most ten minutes")
        return self


class SignedCapability(StrictModel):
    claims: CapabilityClaims
    key_id: Identifier
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


def _canonical_bytes(claims: CapabilityClaims, key_id: str) -> bytes:
    return _DOMAIN + json.dumps(
        {"claims": claims.model_dump(mode="json"), "key_id": key_id},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _signature(claims: CapabilityClaims, key_id: str, secret: bytes) -> str:
    digest = hmac.new(secret, _canonical_bytes(claims, key_id), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class TrustedCapabilityIssuer:
    """Only a trusted service with an approved contract may mint capabilities."""

    def __init__(
        self, key_id: str, secret: bytes, verifier: ContractVerifier, audience: str
    ) -> None:
        if not key_id or not audience or not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("key, gateway audience and at least 32 secret bytes are required")
        self._key_id = key_id
        self._secret = secret
        self._verifier = verifier
        self._audience = audience

    def issue_outbound(
        self,
        envelope: SignedTaskContract,
        action: OutboundAction,
        artifact: LabeledArtifact,
        payload: bytes,
        destinations: DestinationRegistry,
        invocation_id: UUID,
        *,
        now: datetime | None = None,
        lifetime: timedelta = timedelta(minutes=5),
    ) -> SignedCapability:
        checked_at = now or datetime.now(timezone.utc)
        if not timedelta(0) < lifetime <= _MAX_LIFETIME:
            raise ValueError("capability lifetime must be within ten minutes")
        decision = evaluate_outbound_action(
            envelope, action, artifact, payload, self._verifier, destinations, now=checked_at
        )
        if not decision.allowed:
            raise CapabilityError(f"action is not authorized: {decision.reason.value}")
        contract = self._verifier.verify(envelope, now=checked_at)
        expiry = min(checked_at + lifetime, contract.expires_at)
        claims = CapabilityClaims(
            invocation_id=invocation_id,
            task_id=contract.task_id,
            tenant_id=contract.tenant_id,
            user_id=contract.user_id,
            agent_id=contract.agent_id,
            audience=self._audience,
            action=action.action,
            resource=action.resource,
            destination=action.destination,
            artifact_id=artifact.artifact_id,
            request_digest=decision.request_digest,
            policy_version=contract.policy_version,
            issued_at=checked_at,
            expires_at=expiry,
        )
        return SignedCapability(
            claims=claims,
            key_id=self._key_id,
            signature=_signature(claims, self._key_id, self._secret),
        )


class CapabilityVerifier:
    """Check authenticity, audience, identity, exact request and expiry."""

    def __init__(self, keys: dict[str, bytes], audience: str, policy_version: str) -> None:
        if not keys or not audience or not policy_version:
            raise ValueError("keys, audience and policy version are required")
        if any(not isinstance(secret, bytes) or len(secret) < 32 for secret in keys.values()):
            raise ValueError("capability keys must have at least 32 bytes")
        self._keys = dict(keys)
        self._audience = audience
        self._policy_version = policy_version

    def verify_outbound(
        self,
        token: SignedCapability,
        action: OutboundAction,
        artifact: LabeledArtifact,
        request_digest: str,
        invocation_id: UUID,
        task_id: UUID,
        *,
        now: datetime | None = None,
    ) -> CapabilityClaims:
        checked_at = now or datetime.now(timezone.utc)
        if checked_at.tzinfo is None or checked_at.utcoffset() != timedelta(0):
            raise ValueError("clock must be UTC")
        try:
            token = SignedCapability.model_validate(
                token.model_dump(mode="python", warnings="error")
            )
        except Exception as exc:
            raise CapabilityError("invalid capability structure") from exc
        secret = self._keys.get(token.key_id)
        if secret is None or not hmac.compare_digest(
            token.signature, _signature(token.claims, token.key_id, secret)
        ):
            raise CapabilityError("invalid capability signature")
        claims = token.claims
        if claims.audience != self._audience or claims.policy_version != self._policy_version:
            raise CapabilityError("capability audience or policy mismatch")
        if not claims.issued_at <= checked_at < claims.expires_at:
            raise CapabilityError("capability is not currently valid")
        if (
            claims.invocation_id != invocation_id
            or claims.task_id != task_id
            or claims.tenant_id != action.tenant_id
            or claims.user_id != action.user_id
            or claims.agent_id != action.agent_id
            or claims.action != action.action
            or claims.resource != action.resource
            or claims.destination != action.destination
            or claims.artifact_id != artifact.artifact_id
            or not hmac.compare_digest(claims.request_digest, request_digest)
        ):
            raise CapabilityError("capability does not match this request")
        return claims
