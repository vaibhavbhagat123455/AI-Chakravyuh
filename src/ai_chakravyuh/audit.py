"""Append-only local audit chain and independently verifiable checkpoints."""

import base64
import hashlib
import hmac
import json
import sqlite3
from collections import deque
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from ai_chakravyuh.contracts import Identifier, StrictModel

_GENESIS = "0" * 64
_EVENT_DOMAIN = b"AI-CHAKRAVYUH-AUDIT-EVENT-V1\x00"
_CHECKPOINT_DOMAIN = b"AI-CHAKRAVYUH-AUDIT-CHECKPOINT-V1\x00"


class AuditIntegrityError(Exception):
    pass


class AuditEvent(StrictModel):
    event_id: UUID = Field(default_factory=uuid4)
    task_id: UUID
    invocation_id: UUID
    occurred_at: datetime
    kind: Literal["decision", "execution_started", "outcome", "error", "incident"]
    reason: Identifier
    request_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: Identifier

    @model_validator(mode="after")
    def utc_time(self) -> "AuditEvent":
        if self.occurred_at.tzinfo is None or self.occurred_at.utcoffset() != timedelta(0):
            raise ValueError("audit event time must be UTC")
        return self


class AuditRecord(StrictModel):
    sequence: int = Field(strict=True, ge=1)
    previous_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    event_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    event: AuditEvent


class AuditCheckpoint(StrictModel):
    sequence: int = Field(strict=True, ge=0)
    head_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    created_at: datetime
    key_id: Identifier
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


def _canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _event_hash(sequence: int, previous_hash: str, event: AuditEvent) -> str:
    return hashlib.sha256(
        _EVENT_DOMAIN
        + _canonical(
            {
                "sequence": sequence,
                "previous_hash": previous_hash,
                "event": event.model_dump(mode="json"),
            }
        )
    ).hexdigest()


def _checkpoint_signature(
    sequence: int, head_hash: str, created_at: datetime, key_id: str, secret: bytes
) -> str:
    payload = _canonical(
        {
            "sequence": sequence,
            "head_hash": head_hash,
            "created_at": created_at.isoformat(),
            "key_id": key_id,
        }
    )
    digest = hmac.new(secret, _CHECKPOINT_DOMAIN + payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class AuditLedger:
    """Local event store. Export signed checkpoints to a separate trusted location."""

    def __init__(self, path: Path) -> None:
        if not path.parent.is_dir():
            raise ValueError("audit database parent directory must already exist")
        self._path = path

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=5, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                )
                """
            )

    def append(self, event: AuditEvent) -> AuditRecord:
        checked = AuditEvent.model_validate(event.model_dump(mode="python", warnings="error"))
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                last = connection.execute(
                    "SELECT sequence, event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                sequence = 1 if last is None else last[0] + 1
                previous_hash = _GENESIS if last is None else last[1]
                digest = _event_hash(sequence, previous_hash, checked)
                connection.execute(
                    "INSERT INTO audit_events "
                    "(sequence, event_json, previous_hash, event_hash) VALUES (?, ?, ?, ?)",
                    (sequence, checked.model_dump_json(), previous_hash, digest),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return AuditRecord(
            sequence=sequence, previous_hash=previous_hash, event_hash=digest, event=checked
        )

    def verify(self, *, through_sequence: int | None = None) -> tuple[int, str]:
        sequence = 0
        head = _GENESIS
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT sequence, event_json, previous_hash, event_hash "
                "FROM audit_events ORDER BY sequence"
            )
            for row in rows:
                if through_sequence is not None and sequence >= through_sequence:
                    break
                stored_sequence, event_json, previous_hash, event_hash = row
                if stored_sequence != sequence + 1 or previous_hash != head:
                    raise AuditIntegrityError("audit sequence or chain link changed")
                try:
                    event = AuditEvent.model_validate_json(event_json)
                except Exception as exc:
                    raise AuditIntegrityError("audit event is invalid") from exc
                if not hmac.compare_digest(_event_hash(stored_sequence, head, event), event_hash):
                    raise AuditIntegrityError("audit event hash changed")
                sequence = stored_sequence
                head = event_hash
        if through_sequence is not None and sequence != through_sequence:
            raise AuditIntegrityError("audit history is shorter than checkpoint")
        return sequence, head

    def create_checkpoint(
        self, key_id: str, secret: bytes, *, now: datetime | None = None
    ) -> AuditCheckpoint:
        if not key_id or not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("checkpoint key and at least 32 secret bytes are required")
        checked_at = now or datetime.now(timezone.utc)
        if checked_at.tzinfo is None or checked_at.utcoffset() != timedelta(0):
            raise ValueError("checkpoint time must be UTC")
        sequence, head = self.verify()
        return AuditCheckpoint(
            sequence=sequence,
            head_hash=head,
            created_at=checked_at,
            key_id=key_id,
            signature=_checkpoint_signature(sequence, head, checked_at, key_id, secret),
        )

    def recent_events(self, limit: int = 100) -> list[AuditEvent]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        recent: deque[AuditEvent] = deque(maxlen=limit)
        sequence = 0
        head = _GENESIS
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            rows = connection.execute(
                "SELECT sequence, event_json, previous_hash, event_hash "
                "FROM audit_events ORDER BY sequence"
            )
            for stored_sequence, event_json, previous_hash, event_hash in rows:
                if stored_sequence != sequence + 1 or previous_hash != head:
                    raise AuditIntegrityError("audit sequence or chain link changed")
                try:
                    event = AuditEvent.model_validate_json(event_json)
                except Exception as exc:
                    raise AuditIntegrityError("audit event is invalid") from exc
                if not hmac.compare_digest(_event_hash(stored_sequence, head, event), event_hash):
                    raise AuditIntegrityError("audit event hash changed")
                recent.append(event)
                sequence, head = stored_sequence, event_hash
            connection.rollback()
        return list(reversed(recent))

    def verify_checkpoint(self, checkpoint: AuditCheckpoint, keys: dict[str, bytes]) -> None:
        checked = AuditCheckpoint.model_validate(
            checkpoint.model_dump(mode="python", warnings="error")
        )
        secret = keys.get(checked.key_id)
        if secret is None or not hmac.compare_digest(
            checked.signature,
            _checkpoint_signature(
                checked.sequence, checked.head_hash, checked.created_at, checked.key_id, secret
            ),
        ):
            raise AuditIntegrityError("checkpoint signature is invalid")
        sequence, head = self.verify(through_sequence=checked.sequence)
        if sequence != checked.sequence or head != checked.head_hash:
            raise AuditIntegrityError("audit history does not match checkpoint")
