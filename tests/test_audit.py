import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from ai_chakravyuh.audit import AuditEvent, AuditIntegrityError, AuditLedger

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
KEY = b"independent-test-checkpoint-key-at-least-32-bytes"


def event(reason: str = "allowed") -> AuditEvent:
    return AuditEvent(
        task_id=uuid4(),
        invocation_id=uuid4(),
        occurred_at=NOW,
        kind="decision",
        reason=reason,
        request_digest="a" * 64,
        policy_version="policy-v1",
    )


def test_audit_chain_survives_reopen_and_checkpoint_verifies(tmp_path: Path) -> None:
    path = tmp_path / "audit.sqlite3"
    ledger = AuditLedger(path)
    ledger.initialize()
    first = ledger.append(event())
    second = ledger.append(event("destination_out_of_scope"))
    assert first.sequence == 1
    assert second.previous_hash == first.event_hash
    assert AuditLedger(path).verify() == (2, second.event_hash)

    checkpoint = ledger.create_checkpoint("anchor-key", KEY, now=NOW)
    AuditLedger(path).verify_checkpoint(checkpoint, {"anchor-key": KEY})
    later = ledger.append(event("allowed"))
    assert later.sequence == 3
    ledger.verify_checkpoint(checkpoint, {"anchor-key": KEY})


def test_modified_event_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.sqlite3"
    ledger = AuditLedger(path)
    ledger.initialize()
    ledger.append(event())
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE audit_events SET event_json = ? WHERE sequence = 1",
            (event("invalid_signature").model_dump_json(),),
        )
    with pytest.raises(AuditIntegrityError, match="hash changed"):
        ledger.verify()
    with pytest.raises(AuditIntegrityError, match="hash changed"):
        ledger.append(event("allowed"))
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 1


def test_signed_checkpoint_detects_truncated_history(tmp_path: Path) -> None:
    path = tmp_path / "audit.sqlite3"
    ledger = AuditLedger(path)
    ledger.initialize()
    ledger.append(event())
    ledger.append(event())
    checkpoint = ledger.create_checkpoint("anchor-key", KEY, now=NOW)
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM audit_events WHERE sequence = 2")
    assert ledger.verify()[0] == 1
    with pytest.raises(AuditIntegrityError, match="shorter"):
        ledger.verify_checkpoint(checkpoint, {"anchor-key": KEY})


def test_checkpoint_signature_tampering_is_detected(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "audit.sqlite3")
    ledger.initialize()
    checkpoint = ledger.create_checkpoint("anchor-key", KEY, now=NOW)
    tampered = checkpoint.model_copy(update={"head_hash": "f" * 64})
    with pytest.raises(AuditIntegrityError, match="signature"):
        ledger.verify_checkpoint(tampered, {"anchor-key": KEY})


def test_filtered_snapshot_verifies_other_tasks_too(tmp_path):
    path = tmp_path / "audit.sqlite3"
    ledger = AuditLedger(path)
    ledger.initialize()
    selected = event()
    ledger.append(selected)
    other = ledger.append(event("destination_out_of_scope"))
    sequence, head, events = ledger.recent_snapshot(1, task_id=selected.task_id)
    assert (sequence, head) == (2, other.event_hash)
    assert events == [selected]
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE audit_events SET event_hash = ? WHERE sequence = 2", ("f" * 64,))
    with pytest.raises(AuditIntegrityError):
        ledger.recent_snapshot(1, task_id=selected.task_id)
