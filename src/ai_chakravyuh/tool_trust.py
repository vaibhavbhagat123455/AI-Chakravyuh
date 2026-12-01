"""Operator-signed, exact MCP tool descriptor approvals.

The descriptor is untrusted input. This verifier pins metadata; it does not
attest the server binary, its runtime behavior, or the host's other tools.
"""

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, model_validator

from ai_chakravyuh.contracts import Identifier, StrictModel

_DOMAIN = b"AI-CHAKRAVYUH-MCP-TOOL-MANIFEST-V1\x00"
_MAX_DESCRIPTOR_BYTES = 65_536


class ToolTrustError(Exception):
    pass


def _canonical_json(value: object) -> bytes:
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ToolTrustError("tool descriptor is not finite JSON") from exc
    if len(encoded) > _MAX_DESCRIPTOR_BYTES:
        raise ToolTrustError("tool descriptor is too large")
    return encoded


def descriptor_digest(descriptor: Mapping[str, Any]) -> str:
    """Pin every advertised field, including annotations and descriptions."""

    if not isinstance(descriptor, Mapping):
        raise ToolTrustError("tool descriptor must be an object")
    name = descriptor.get("name")
    schema = descriptor.get("inputSchema")
    if not isinstance(name, str) or not name or not isinstance(schema, dict):
        raise ToolTrustError("tool descriptor needs name and inputSchema")
    return hashlib.sha256(_canonical_json(dict(descriptor))).hexdigest()


class ToolManifest(StrictModel):
    manifest_version: int = Field(default=1, ge=1, le=1, strict=True)
    server_id: Identifier
    tool_name: Identifier
    release_id: Identifier
    descriptor_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def valid_window(self) -> "ToolManifest":
        for value in (self.approved_at, self.expires_at):
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError("tool manifest times must be UTC")
        if not self.approved_at < self.expires_at <= self.approved_at + timedelta(days=90):
            raise ValueError("tool manifest validity must be positive and at most 90 days")
        return self


class SignedToolManifest(StrictModel):
    manifest: ToolManifest
    key_id: Identifier
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


def _message(manifest: ToolManifest, key_id: str) -> bytes:
    return _DOMAIN + _canonical_json(
        {"key_id": key_id, "manifest": manifest.model_dump(mode="json")}
    )


class TrustedToolApprover:
    """Run only in an operator-controlled approval service."""

    def __init__(self, key_id: str, private_key: Ed25519PrivateKey) -> None:
        if not key_id or not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("key ID and Ed25519 private key are required")
        self._key_id = key_id
        self._private_key = private_key

    def sign(self, manifest: ToolManifest) -> SignedToolManifest:
        manifest = ToolManifest.model_validate(manifest.model_dump(mode="python", warnings="error"))
        raw = self._private_key.sign(_message(manifest, self._key_id))
        return SignedToolManifest(
            manifest=manifest,
            key_id=self._key_id,
            signature=base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
        )


class ToolTrustVerifier:
    """Verify an approved release and the exact descriptor seen at runtime."""

    def __init__(
        self,
        public_keys: Mapping[str, Ed25519PublicKey],
        active_releases: Mapping[tuple[str, str], str],
        *,
        revoked_signing_keys: frozenset[str] = frozenset(),
    ) -> None:
        if not public_keys or not active_releases:
            raise ValueError("trusted public keys and active tool releases are required")
        if any(not isinstance(key, Ed25519PublicKey) for key in public_keys.values()):
            raise ValueError("tool verification keys must be Ed25519 public keys")
        self._keys = dict(public_keys)
        self._active = dict(active_releases)
        self._revoked_keys = revoked_signing_keys

    def verify(
        self,
        signed: SignedToolManifest,
        *,
        server_id: str,
        descriptor: Mapping[str, Any],
        now: datetime | None = None,
    ) -> ToolManifest:
        checked_at = now or datetime.now(timezone.utc)
        if checked_at.tzinfo is None or checked_at.utcoffset() != timedelta(0):
            raise ValueError("clock must be UTC")
        try:
            signed = SignedToolManifest.model_validate(
                signed.model_dump(mode="python", warnings="error")
            )
        except Exception as exc:
            raise ToolTrustError("invalid tool manifest structure") from exc
        key = self._keys.get(signed.key_id)
        if key is None or signed.key_id in self._revoked_keys:
            raise ToolTrustError("tool signing key is unknown or revoked")
        try:
            raw_signature = base64.urlsafe_b64decode(signed.signature + "==")
            key.verify(raw_signature, _message(signed.manifest, signed.key_id))
        except (InvalidSignature, ValueError) as exc:
            raise ToolTrustError("invalid tool manifest signature") from exc
        manifest = signed.manifest
        if manifest.server_id != server_id or descriptor.get("name") != manifest.tool_name:
            raise ToolTrustError("tool identity does not match approval")
        if self._active.get((server_id, manifest.tool_name)) != manifest.release_id:
            raise ToolTrustError("tool release is not active")
        if not manifest.approved_at <= checked_at < manifest.expires_at:
            raise ToolTrustError("tool approval is not currently valid")
        if descriptor_digest(descriptor) != manifest.descriptor_sha256:
            raise ToolTrustError("tool descriptor drifted from approval")
        return manifest
