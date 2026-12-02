"""Fixed task-scoped adapters for encrypted, untrusted agent notes."""

import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

from ai_chakravyuh.contracts import DataClassification
from ai_chakravyuh.gateway import AdapterOutput
from ai_chakravyuh.memory import SqliteMemoryStore
from ai_chakravyuh.provenance import Integrity, bind_source

_MAX_NOTE_BYTES = 16_384


class MemoryRequestError(ValueError):
    pass


class SaveUntrustedNoteAdapter:
    def __init__(self, store: SqliteMemoryStore, task_id: UUID) -> None:
        self._store = store
        self._task_id = task_id

    def execute(self, payload: bytes) -> AdapterOutput:
        if not payload or len(payload) > _MAX_NOTE_BYTES:
            raise MemoryRequestError("note must contain at most 16 KiB of UTF-8 text")
        try:
            payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise MemoryRequestError("note must be UTF-8 text") from exc
        artifact = bind_source(
            payload,
            tenant_id="local-tenant",
            task_id=self._task_id,
            source_id="agent:unverified-note",
            confidentiality=DataClassification.RESTRICTED,
            integrity=Integrity.UNTRUSTED,
        )
        entry = self._store.save(artifact, payload, datetime.now(timezone.utc) + timedelta(hours=1))
        return AdapterOutput(
            receipt=f"memory-saved:{artifact.artifact_id}",
            output={
                "artifact_id": str(artifact.artifact_id),
                "bytes": len(payload),
                "sha256": artifact.content_sha256,
                "integrity": "untrusted",
                "role": entry.role,
                "expires_at": entry.expires_at.isoformat(),
            },
        )


class RecallUntrustedNoteAdapter:
    def __init__(self, store: SqliteMemoryStore, task_id: UUID) -> None:
        self._store = store
        self._task_id = task_id

    def execute(self, payload: bytes) -> AdapterOutput:
        try:
            request = json.loads(payload)
            if not isinstance(request, dict) or set(request) != {"artifact_id"}:
                raise ValueError("invalid selector")
            artifact_id = UUID(request["artifact_id"])
        except (UnicodeError, ValueError, TypeError, KeyError) as exc:
            raise MemoryRequestError("memory selector must contain one artifact ID") from exc
        value = self._store.get("local-tenant", self._task_id, artifact_id)
        if value is None:
            raise MemoryRequestError("memory entry is absent or expired for this task")
        if value.entry.artifact.label.integrity is not Integrity.UNTRUSTED:
            raise MemoryRequestError("only untrusted data notes may be recalled")
        try:
            note = value.payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise MemoryRequestError("stored note is not UTF-8") from exc
        return AdapterOutput(
            receipt=f"memory-recalled:{artifact_id}",
            output={
                "artifact_id": str(artifact_id),
                "text": note,
                "sha256": value.entry.artifact.content_sha256,
                "integrity": "untrusted",
                "role": "data",
                "source_ids": list(value.entry.artifact.label.source_ids),
            },
        )
