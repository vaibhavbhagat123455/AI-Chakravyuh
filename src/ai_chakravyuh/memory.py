"""Task-scoped, encrypted context records that remain labeled as data."""

import hashlib
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import Field, model_validator

from ai_chakravyuh.contracts import Identifier, StrictModel
from ai_chakravyuh.provenance import LabeledArtifact, verify_payload

_DOMAIN = b"AI-CHAKRAVYUH-MEMORY-V1\x00"


class MemoryIntegrityError(Exception):
    pass


class MemoryEntry(StrictModel):
    artifact: LabeledArtifact
    role: Literal["data"] = "data"
    created_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def valid_lifetime(self) -> "MemoryEntry":
        for value in (self.created_at, self.expires_at):
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError("memory times must be UTC")
        if not self.created_at < self.expires_at <= self.created_at + timedelta(days=30):
            raise ValueError("memory lifetime must be positive and at most 30 days")
        return self


class MemoryValue(StrictModel):
    entry: MemoryEntry
    payload: bytes = Field(max_length=1_000_000)


def _aad(entry: MemoryEntry) -> bytes:
    return _DOMAIN + json.dumps(
        entry.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


class SqliteMemoryStore:
    """Keep the 256-bit encryption key outside the database and agent tools."""

    def __init__(self, path: Path, key: bytes) -> None:
        if not path.parent.is_dir():
            raise ValueError("memory database parent directory must already exist")
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("memory encryption requires a 32-byte key")
        self._path = path
        self._cipher = AESGCM(key)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=5, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_entries (
                    tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    entry_json TEXT NOT NULL,
                    nonce BLOB NOT NULL UNIQUE,
                    ciphertext BLOB NOT NULL,
                    PRIMARY KEY (tenant_id, task_id, artifact_id)
                )
                """
            )

    def purge_expired(self, *, now: datetime | None = None) -> int:
        """Remove expired ciphertext after authenticating each row; fail on corruption."""
        checked_at = now or datetime.now(timezone.utc)
        if checked_at.tzinfo is None or checked_at.utcoffset() != timedelta(0):
            raise ValueError("clock must be UTC")
        removed = 0
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                rows = connection.execute(
                    "SELECT tenant_id, task_id, artifact_id, entry_json, nonce, ciphertext "
                    "FROM memory_entries"
                ).fetchall()
                for tenant_id, task_id, artifact_id, raw_entry, nonce, ciphertext in rows:
                    try:
                        entry = MemoryEntry.model_validate_json(raw_entry)
                        if (
                            entry.artifact.tenant_id != tenant_id
                            or str(entry.artifact.task_id) != task_id
                            or str(entry.artifact.artifact_id) != artifact_id
                        ):
                            raise ValueError("memory row scope differs from authenticated metadata")
                        if checked_at < entry.expires_at:
                            continue
                        payload = self._cipher.decrypt(nonce, ciphertext, _aad(entry))
                        if not verify_payload(entry.artifact, payload):
                            raise ValueError("memory payload digest changed")
                    except (InvalidTag, ValueError, TypeError) as exc:
                        raise MemoryIntegrityError(
                            "memory authentication failed during purge"
                        ) from exc
                    connection.execute(
                        "DELETE FROM memory_entries WHERE tenant_id = ? AND task_id = ? "
                        "AND artifact_id = ?",
                        (tenant_id, task_id, artifact_id),
                    )
                    removed += 1
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return removed

    def save(
        self,
        artifact: LabeledArtifact,
        payload: bytes,
        expires_at: datetime,
        *,
        now: datetime | None = None,
    ) -> MemoryEntry:
        """Trusted ingestion only. Unknown provenance cannot persist."""

        checked_at = now or datetime.now(timezone.utc)
        artifact = LabeledArtifact.model_validate(
            artifact.model_dump(mode="python", warnings="error")
        )
        if artifact.label.has_unknown_source:
            raise MemoryIntegrityError("unknown provenance cannot enter persistent memory")
        if not isinstance(payload, bytes) or len(payload) > 1_000_000:
            raise ValueError("memory payload must be bytes of at most 1 MB")
        if not verify_payload(artifact, payload):
            raise MemoryIntegrityError("memory payload does not match its provenance")
        entry = MemoryEntry(artifact=artifact, created_at=checked_at, expires_at=expires_at)
        nonce = secrets.token_bytes(12)
        ciphertext = self._cipher.encrypt(nonce, payload, _aad(entry))
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO memory_entries "
                "(tenant_id, task_id, artifact_id, entry_json, nonce, ciphertext) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    artifact.tenant_id,
                    str(artifact.task_id),
                    str(artifact.artifact_id),
                    entry.model_dump_json(),
                    nonce,
                    ciphertext,
                ),
            )
        return entry

    def get(
        self,
        tenant_id: Identifier,
        task_id: UUID,
        artifact_id: UUID,
        *,
        now: datetime | None = None,
    ) -> MemoryValue | None:
        checked_at = now or datetime.now(timezone.utc)
        if checked_at.tzinfo is None or checked_at.utcoffset() != timedelta(0):
            raise ValueError("clock must be UTC")
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT entry_json, nonce, ciphertext FROM memory_entries "
                "WHERE tenant_id = ? AND task_id = ? AND artifact_id = ?",
                (tenant_id, str(task_id), str(artifact_id)),
            ).fetchone()
        if row is None:
            return None
        try:
            entry = MemoryEntry.model_validate_json(row[0])
            if (
                entry.artifact.tenant_id != tenant_id
                or entry.artifact.task_id != task_id
                or entry.artifact.artifact_id != artifact_id
            ):
                raise MemoryIntegrityError("memory scope metadata changed")
            payload = self._cipher.decrypt(row[1], row[2], _aad(entry))
        except (InvalidTag, ValueError) as exc:
            raise MemoryIntegrityError("memory authentication failed") from exc
        if not hashlib.sha256(payload).hexdigest() == entry.artifact.content_sha256:
            raise MemoryIntegrityError("memory payload digest changed")
        if checked_at >= entry.expires_at:
            return None
        return MemoryValue(entry=entry, payload=payload)
