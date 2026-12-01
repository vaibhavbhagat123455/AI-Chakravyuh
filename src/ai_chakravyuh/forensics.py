"""Portable, redacted audit evidence bundles and offline verification."""

import json
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import Field, model_validator

from ai_chakravyuh.audit import (
    AuditCheckpoint,
    AuditIntegrityError,
    AuditLedger,
    AuditRecord,
    verify_exported_records,
)
from ai_chakravyuh.contracts import StrictModel

_MAX_BUNDLE_BYTES = 32 * 1024 * 1024
_MAX_RECORDS = 100_000


class EvidenceBundle(StrictModel):
    format_version: Literal[1] = 1
    exported_at: datetime
    checkpoint: AuditCheckpoint
    records: list[AuditRecord] = Field(max_length=_MAX_RECORDS)

    @model_validator(mode="after")
    def utc_export_time(self) -> "EvidenceBundle":
        if self.exported_at.tzinfo is None or self.exported_at.utcoffset() != timedelta(0):
            raise ValueError("export time must be UTC")
        return self


def export_evidence(
    ledger: AuditLedger,
    key_id: str,
    checkpoint_secret: bytes,
    *,
    now: datetime | None = None,
) -> bytes:
    """Create a bounded JSON bundle containing metadata-only audit events."""
    exported_at = now or datetime.now(timezone.utc)
    if exported_at.tzinfo is None or exported_at.utcoffset() != timedelta(0):
        raise ValueError("export time must be UTC")
    records, checkpoint = ledger.export_snapshot(key_id, checkpoint_secret, now=exported_at)
    if len(records) > _MAX_RECORDS:
        raise ValueError("audit history exceeds the evidence export record limit")
    verify_exported_records(records, checkpoint, {key_id: checkpoint_secret})
    bundle = EvidenceBundle(exported_at=exported_at, checkpoint=checkpoint, records=records)
    payload = json.dumps(
        bundle.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    if len(payload) > _MAX_BUNDLE_BYTES:
        raise ValueError("audit history exceeds the evidence export size limit")
    return payload


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field in evidence bundle")
        result[key] = value
    return result


def verify_evidence(payload: bytes, checkpoint_keys: dict[str, bytes]) -> EvidenceBundle:
    """Parse and authenticate a bundle without requiring the source audit database."""
    if not isinstance(payload, bytes) or len(payload) > _MAX_BUNDLE_BYTES:
        raise ValueError("evidence bundle must be bytes no larger than 32 MiB")
    try:
        json.loads(payload, object_pairs_hook=_unique_object)
        bundle = EvidenceBundle.model_validate_json(payload, strict=True)
    except Exception as exc:
        raise AuditIntegrityError("evidence bundle is invalid") from exc
    verify_exported_records(bundle.records, bundle.checkpoint, checkpoint_keys)
    return bundle
