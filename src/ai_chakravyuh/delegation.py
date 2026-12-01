"""Signed, attenuating agent delegation with original task identity preserved."""

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, model_validator

from ai_chakravyuh.contracts import CLASSIFICATION_RANK, ActionGrant, Identifier, StrictModel

_DOMAIN = b"AI-CHAKRAVYUH-AGENT-DELEGATION-V1\x00"
_MAX_DEPTH = 4


class DelegationError(Exception):
    pass


class AgentAuthority(StrictModel):
    tenant_id: Identifier
    task_id: UUID
    user_id: Identifier
    agent_id: Identifier
    grants: tuple[ActionGrant, ...] = Field(min_length=1, max_length=128)
    max_actions: int = Field(strict=True, ge=1, le=100_000)
    max_depth: int = Field(strict=True, ge=0, le=_MAX_DEPTH)
    issued_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def valid_times(self) -> "AgentAuthority":
        for value in (self.issued_at, self.expires_at):
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError("delegation times must be UTC")
        if not self.issued_at < self.expires_at <= self.issued_at + timedelta(hours=24):
            raise ValueError("delegation authority must expire within 24 hours")
        return self


class SignedAuthority(StrictModel):
    authority: AgentAuthority
    signer_id: Identifier
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


class AgentDelegation(StrictModel):
    tenant_id: Identifier
    task_id: UUID
    user_id: Identifier
    parent_agent_id: Identifier
    child_agent_id: Identifier
    parent_chain_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    grants: tuple[ActionGrant, ...] = Field(min_length=1, max_length=128)
    max_actions: int = Field(strict=True, ge=1, le=100_000)
    depth: int = Field(strict=True, ge=1, le=_MAX_DEPTH)
    issued_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def valid_times(self) -> "AgentDelegation":
        for value in (self.issued_at, self.expires_at):
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError("delegation times must be UTC")
        if not self.issued_at < self.expires_at <= self.issued_at + timedelta(hours=24):
            raise ValueError("delegation must expire within 24 hours")
        return self


class SignedDelegation(StrictModel):
    delegation: AgentDelegation
    signer_id: Identifier
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sign(domain: bytes, model: StrictModel, key: Ed25519PrivateKey) -> str:
    message = domain + _canonical(model.model_dump(mode="json"))
    return base64.urlsafe_b64encode(key.sign(message)).rstrip(b"=").decode()


def chain_digest(root: SignedAuthority, chain: tuple[SignedDelegation, ...]) -> str:
    encoded = _canonical(
        {
            "root": root.model_dump(mode="json"),
            "chain": [item.model_dump(mode="json") for item in chain],
        }
    )
    return hashlib.sha256(encoded).hexdigest()


class DelegationIssuer:
    """An agent may delegate only a strict subset of its verified authority."""

    def __init__(self, agent_id: str, private_key: Ed25519PrivateKey) -> None:
        if not agent_id or not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("agent identity and Ed25519 private key are required")
        self.agent_id = agent_id
        self._key = private_key

    def sign_root(self, authority: AgentAuthority) -> SignedAuthority:
        authority = AgentAuthority.model_validate(
            authority.model_dump(mode="python", warnings="error")
        )
        if authority.agent_id != self.agent_id:
            raise DelegationError("root authority agent must match signer")
        return SignedAuthority(
            authority=authority,
            signer_id=self.agent_id,
            signature=_sign(_DOMAIN + b"ROOT\x00", authority, self._key),
        )

    def delegate(
        self,
        parent: AgentAuthority,
        root: SignedAuthority,
        chain: tuple[SignedDelegation, ...],
        *,
        child_agent_id: str,
        grants: tuple[ActionGrant, ...],
        max_actions: int,
        now: datetime | None = None,
    ) -> SignedDelegation:
        checked_at = now or datetime.now(timezone.utc)
        if self.agent_id != parent.agent_id:
            raise DelegationError("delegator identity mismatch")
        if len(chain) >= root.authority.max_depth or len(chain) >= _MAX_DEPTH:
            raise DelegationError("delegation depth limit reached")
        if max_actions > parent.max_actions:
            raise DelegationError("delegated action budget exceeds parent")
        parent_scope = {(g.action, g.resource): g for g in parent.grants}
        for grant in grants:
            allowed = parent_scope.get((grant.action, grant.resource))
            if allowed is None:
                raise DelegationError("delegated action or resource exceeds parent")
            if not set(grant.destinations).issubset(allowed.destinations):
                raise DelegationError("delegated destinations exceed parent")
            if (
                CLASSIFICATION_RANK[grant.max_data_classification]
                > CLASSIFICATION_RANK[allowed.max_data_classification]
            ):
                raise DelegationError("delegated data clearance exceeds parent")
        if checked_at.tzinfo is None or checked_at.utcoffset() != timedelta(0):
            raise ValueError("delegation clock must be UTC")
        if not parent.issued_at <= checked_at < parent.expires_at:
            raise DelegationError("parent authority is not currently valid")
        delegation = AgentDelegation(
            tenant_id=parent.tenant_id,
            task_id=parent.task_id,
            user_id=parent.user_id,
            parent_agent_id=parent.agent_id,
            child_agent_id=child_agent_id,
            parent_chain_digest=chain_digest(root, chain),
            grants=grants,
            max_actions=max_actions,
            depth=len(chain) + 1,
            issued_at=checked_at,
            expires_at=min(parent.expires_at, checked_at + timedelta(hours=1)),
        )
        return SignedDelegation(
            delegation=delegation,
            signer_id=self.agent_id,
            signature=_sign(_DOMAIN + b"CHILD\x00", delegation, self._key),
        )


class DelegationVerifier:
    def __init__(
        self,
        root_keys: Mapping[str, Ed25519PublicKey],
        agent_keys: Mapping[str, Ed25519PublicKey],
        *,
        revoked_agents: frozenset[str] = frozenset(),
    ) -> None:
        self._root_keys = dict(root_keys)
        self._agent_keys = dict(agent_keys)
        self._revoked = revoked_agents

    @staticmethod
    def _verify_signature(domain: bytes, model: StrictModel, signature: str, key: Ed25519PublicKey):
        try:
            key.verify(
                base64.urlsafe_b64decode(signature + "=="),
                domain + _canonical(model.model_dump(mode="json")),
            )
        except (InvalidSignature, ValueError) as exc:
            raise DelegationError("delegation signature is invalid") from exc

    def verify(
        self,
        root: SignedAuthority,
        chain: tuple[SignedDelegation, ...],
        *,
        expected_agent_id: str,
        now: datetime | None = None,
    ) -> AgentAuthority:
        checked = now or datetime.now(timezone.utc)
        if checked.tzinfo is None or checked.utcoffset() != timedelta(0):
            raise ValueError("delegation clock must be UTC")
        root = SignedAuthority.model_validate(root.model_dump(mode="python", warnings="error"))
        root_key = self._root_keys.get(root.signer_id)
        if root_key is None or root.signer_id != root.authority.agent_id:
            raise DelegationError("root signer is not a trusted agent")
        self._verify_signature(_DOMAIN + b"ROOT\x00", root.authority, root.signature, root_key)
        if not root.authority.issued_at <= checked < root.authority.expires_at:
            raise DelegationError("root authority expired")
        current = root.authority
        prefix: tuple[SignedDelegation, ...] = ()
        for signed in chain:
            signed = SignedDelegation.model_validate(
                signed.model_dump(mode="python", warnings="error")
            )
            item = signed.delegation
            if len(prefix) >= _MAX_DEPTH or item.depth != len(prefix) + 1:
                raise DelegationError("delegation depth is invalid")
            if signed.signer_id != current.agent_id or signed.signer_id in self._revoked:
                raise DelegationError("delegation signer is not the current active parent")
            key = self._agent_keys.get(signed.signer_id)
            if key is None:
                raise DelegationError("delegation signer key is unknown")
            self._verify_signature(_DOMAIN + b"CHILD\x00", item, signed.signature, key)
            if item.parent_chain_digest != chain_digest(root, prefix):
                raise DelegationError("delegation chain binding mismatch")
            if (
                item.tenant_id != current.tenant_id
                or item.task_id != current.task_id
                or item.user_id != current.user_id
                or item.parent_agent_id != current.agent_id
                or item.max_actions > current.max_actions
                or item.expires_at > current.expires_at
            ):
                raise DelegationError("delegation expands identity, budget or lifetime")
            parent = {(g.action, g.resource): g for g in current.grants}
            for grant in item.grants:
                allowed = parent.get((grant.action, grant.resource))
                if allowed is None or not set(grant.destinations).issubset(allowed.destinations):
                    raise DelegationError("delegated grant exceeds parent")
                if (
                    CLASSIFICATION_RANK[grant.max_data_classification]
                    > CLASSIFICATION_RANK[allowed.max_data_classification]
                ):
                    raise DelegationError("delegated data clearance exceeds parent")
            if not item.issued_at <= checked < item.expires_at:
                raise DelegationError("delegation is expired or not yet valid")
            current = AgentAuthority(
                tenant_id=item.tenant_id,
                task_id=item.task_id,
                user_id=item.user_id,
                agent_id=item.child_agent_id,
                grants=item.grants,
                max_actions=item.max_actions,
                max_depth=max(0, root.authority.max_depth - item.depth),
                issued_at=item.issued_at,
                expires_at=item.expires_at,
            )
            prefix += (signed,)
        if current.agent_id != expected_agent_id:
            raise DelegationError("delegation chain does not end at expected agent")
        return current
