import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ai_chakravyuh.audit import AuditEvent, AuditIntegrityError, AuditLedger
from ai_chakravyuh.forensics import export_evidence, verify_evidence

NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
KEY = b"forensic-checkpoint-key-with-at-least-32-bytes"


def _event(reason: str) -> AuditEvent:
    from uuid import uuid4

    return AuditEvent(
        task_id=uuid4(),
        invocation_id=uuid4(),
        occurred_at=NOW,
        kind="decision",
        reason=reason,
        request_digest="a" * 64,
        policy_version="policy-v1",
    )


def test_evidence_roundtrip_verifies_without_database(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "audit.sqlite3")
    ledger.initialize()
    ledger.append(_event("allowed"))
    ledger.append(_event("destination_out_of_scope"))

    payload = export_evidence(ledger, "anchor-key", KEY, now=NOW)
    bundle = verify_evidence(payload, {"anchor-key": KEY})

    assert [record.sequence for record in bundle.records] == [1, 2]
    assert b"payload" not in payload.lower()


@pytest.mark.parametrize("mutation", ["event", "remove_record", "checkpoint"])
def test_evidence_tampering_is_rejected(tmp_path: Path, mutation: str) -> None:
    ledger = AuditLedger(tmp_path / "audit.sqlite3")
    ledger.initialize()
    ledger.append(_event("allowed"))
    payload = export_evidence(ledger, "anchor-key", KEY, now=NOW)
    altered = json.loads(payload)
    if mutation == "event":
        altered["records"][0]["event"]["reason"] = "denied"
    elif mutation == "remove_record":
        altered["records"] = []
    else:
        altered["checkpoint"]["head_hash"] = "f" * 64

    with pytest.raises(AuditIntegrityError):
        verify_evidence(json.dumps(altered).encode(), {"anchor-key": KEY})


def test_evidence_rejects_duplicate_fields_and_wrong_key(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "audit.sqlite3")
    ledger.initialize()
    payload = export_evidence(ledger, "anchor-key", KEY, now=NOW)

    with pytest.raises(AuditIntegrityError, match="invalid"):
        verify_evidence(payload[:-1] + b',"format_version":1}', {"anchor-key": KEY})
    with pytest.raises(AuditIntegrityError, match="signature"):
        verify_evidence(payload, {"anchor-key": b"wrong-key-with-at-least-32-bytes-long"})


def test_evidence_enforces_bundle_size_limit() -> None:
    with pytest.raises(ValueError, match="32 MiB"):
        verify_evidence(b" " * (32 * 1024 * 1024 + 1), {})
