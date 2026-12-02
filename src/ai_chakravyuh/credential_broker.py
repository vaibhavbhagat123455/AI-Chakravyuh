"""Encrypted credential storage with one-invocation, short-lived leases."""

import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import Field, model_validator

from ai_chakravyuh.contracts import Identifier, OpaqueId, StrictModel

_DOMAIN = b"AI-CHAKRAVYUH-CREDENTIAL-LEASE-V1\x00"
_MAX_LEASE = timedelta(minutes=5)


class CredentialLeaseError(Exception):
    pass


class CredentialScope(StrictModel):
    credential_id: Identifier
    tenant_id: Identifier
    action: Identifier
    resource: OpaqueId


class LeaseClaims(StrictModel):
    lease_id: UUID
    tenant_id: Identifier
    task_id: UUID
    invocation_id: UUID
    credential_id: Identifier
    action: Identifier
    resource: OpaqueId
    issued_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def bounded_expiry(self) -> "LeaseClaims":
        for value in (self.issued_at, self.expires_at):
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError("lease times must be UTC")
        if not self.issued_at < self.expires_at <= self.issued_at + _MAX_LEASE:
            raise ValueError("credential lease must expire within five minutes")
        return self


class SignedCredentialLease(StrictModel):
    claims: LeaseClaims
    mac: str = Field(pattern=r"^[0-9a-f]{64}$")


def _claims_mac(claims: LeaseClaims, key: bytes) -> str:
    payload = json.dumps(
        claims.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
    ).encode()
    return hmac.new(key, _DOMAIN + payload, hashlib.sha256).hexdigest()


class SqliteCredentialBroker:
    """The lease secret is returned only to a trusted adapter process, never an agent."""

    def __init__(self, path: Path, encryption_key: bytes, signing_key: bytes) -> None:
        if not path.parent.is_dir():
            raise ValueError("credential database parent must already exist")
        if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
            raise ValueError("credential encryption key must contain 32 bytes")
        if not isinstance(signing_key, bytes) or len(signing_key) < 32:
            raise ValueError("credential lease signing key must contain at least 32 bytes")
        self._path = path
        self._cipher = AESGCM(encryption_key)
        self._signing_key = signing_key

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=5, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS credentials (
                    credential_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS leases (
                    lease_id TEXT PRIMARY KEY,
                    credential_id TEXT NOT NULL,
                    invocation_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def store(
        self,
        credential_id: Identifier,
        tenant_id: Identifier,
        action: Identifier,
        resource: OpaqueId,
        secret: bytes,
    ) -> None:
        CredentialScope(
            credential_id=credential_id, tenant_id=tenant_id, action=action, resource=resource
        )
        if not isinstance(secret, bytes) or not 1 <= len(secret) <= 16_384:
            raise ValueError("credential must be 1 to 16384 bytes")
        nonce = secrets.token_bytes(12)
        aad = f"{credential_id}\0{tenant_id}\0{action}\0{resource}".encode()
        ciphertext = self._cipher.encrypt(nonce, secret, aad)
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO credentials "
                "(credential_id, tenant_id, action, resource, nonce, ciphertext) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (credential_id, tenant_id, action, resource, nonce, ciphertext),
            )

    def issue_lease(
        self,
        *,
        tenant_id: Identifier,
        task_id: UUID,
        invocation_id: UUID,
        credential_id: Identifier,
        action: Identifier,
        resource: OpaqueId,
        lifetime: timedelta = timedelta(minutes=1),
        now: datetime | None = None,
    ) -> SignedCredentialLease:
        issued = now or datetime.now(timezone.utc)
        if issued.tzinfo is None or issued.utcoffset() != timedelta(0):
            raise ValueError("lease clock must be UTC")
        if not timedelta(0) < lifetime <= _MAX_LEASE:
            raise ValueError("credential lease must be positive and at most five minutes")
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT 1 FROM credentials WHERE credential_id = ? AND tenant_id = ? "
                "AND action = ? AND resource = ? AND revoked = 0",
                (credential_id, tenant_id, action, resource),
            ).fetchone()
        if row is None:
            raise CredentialLeaseError("no active credential matches this exact scope")
        claims = LeaseClaims(
            lease_id=UUID(bytes=secrets.token_bytes(16)),
            tenant_id=tenant_id,
            task_id=task_id,
            invocation_id=invocation_id,
            credential_id=credential_id,
            action=action,
            resource=resource,
            issued_at=issued,
            expires_at=issued + lifetime,
        )
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO leases (lease_id, credential_id, invocation_id, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    str(claims.lease_id),
                    credential_id,
                    str(invocation_id),
                    claims.expires_at.isoformat(),
                ),
            )
        return SignedCredentialLease(claims=claims, mac=_claims_mac(claims, self._signing_key))

    def redeem(self, lease: SignedCredentialLease, *, now: datetime | None = None) -> bytes:
        """Atomically redeem once; caller must be the trusted fixed-scope adapter."""

        lease = SignedCredentialLease.model_validate(
            lease.model_dump(mode="python", warnings="error")
        )
        claims = lease.claims
        if not hmac.compare_digest(lease.mac, _claims_mac(claims, self._signing_key)):
            raise CredentialLeaseError("credential lease signature is invalid")
        checked = now or datetime.now(timezone.utc)
        if checked.tzinfo is None or checked.utcoffset() != timedelta(0):
            raise ValueError("lease clock must be UTC")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT c.tenant_id, c.action, c.resource, c.nonce, c.ciphertext, "
                    "c.revoked, l.consumed, l.revoked, l.expires_at "
                    "FROM leases l JOIN credentials c USING (credential_id) "
                    "WHERE l.lease_id = ? AND l.invocation_id = ?",
                    (str(claims.lease_id), str(claims.invocation_id)),
                ).fetchone()
                if row is None:
                    raise CredentialLeaseError("credential lease does not exist")
                (
                    tenant,
                    action,
                    resource,
                    nonce,
                    ciphertext,
                    c_revoked,
                    consumed,
                    l_revoked,
                    expiry,
                ) = row
                if (tenant, action, resource) != (
                    claims.tenant_id,
                    claims.action,
                    claims.resource,
                ):
                    raise CredentialLeaseError("credential lease scope mismatch")
                if checked < claims.issued_at:
                    raise CredentialLeaseError("credential lease is not yet valid")
                if c_revoked or l_revoked or consumed or checked >= claims.expires_at:
                    raise CredentialLeaseError("credential lease expired, revoked or already used")
                if expiry != claims.expires_at.isoformat():
                    raise CredentialLeaseError("credential lease metadata changed")
                connection.execute(
                    "UPDATE leases SET consumed = 1 WHERE lease_id = ?", (str(claims.lease_id),)
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        aad = (
            f"{claims.credential_id}\0{claims.tenant_id}\0{claims.action}\0{claims.resource}"
        ).encode()
        try:
            return self._cipher.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise CredentialLeaseError("stored credential authentication failed") from exc

    def revoke_credential(self, credential_id: Identifier) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "UPDATE credentials SET revoked = 1 WHERE credential_id = ?", (credential_id,)
            )
            connection.execute(
                "UPDATE leases SET revoked = 1 WHERE credential_id = ?", (credential_id,)
            )
            connection.commit()
