from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

from ai_chakravyuh.anomaly import detect_denial_burst
from ai_chakravyuh.audit import AuditEvent, AuditLedger
from ai_chakravyuh.budget import ActionBudgetStore
from ai_chakravyuh.incident import OperatorIncidentService
from ai_chakravyuh.signing import ContractVerifier

NOW = datetime(2026, 12, 2, 10, tzinfo=timezone.utc)
KEY = b"synthetic-test-key-longer-than-thirty-two-bytes"


def denial(task_id: UUID, invocation_id: UUID, when: datetime) -> AuditEvent:
    return AuditEvent(
        task_id=task_id,
        invocation_id=invocation_id,
        occurred_at=when,
        kind="decision",
        reason="destination_clearance_exceeded",
        request_digest="a" * 64,
        policy_version="policy-v1",
    )


def test_distinct_recent_denials_trigger_operator_containment(tmp_path: Path) -> None:
    audit = AuditLedger(tmp_path / "audit.sqlite3")
    audit.initialize()
    budget = ActionBudgetStore(
        tmp_path / "budget.sqlite3", ContractVerifier({"key-1": KEY}, "policy-v1")
    )
    budget.initialize()
    task_id = uuid4()
    for minute in range(3):
        audit.append(denial(task_id, uuid4(), NOW - timedelta(minutes=minute)))
    audit.append(denial(uuid4(), uuid4(), NOW))
    service = OperatorIncidentService(audit, budget, "policy-v1")
    finding = service.review_and_revoke(task_id, now=NOW)
    assert finding is not None
    assert len(finding.invocation_ids) == 3
    assert budget.is_task_revoked(task_id)
    assert service.review_and_revoke(task_id, now=NOW) is None
    incident_reasons = [event.reason for event in audit.recent_events() if event.kind == "incident"]
    assert incident_reasons == ["task_revoked", "denial_burst_detected"]


def test_duplicate_old_and_other_task_denials_do_not_trigger(tmp_path: Path) -> None:
    task_id = uuid4()
    repeated_id = uuid4()
    events = [
        denial(task_id, repeated_id, NOW),
        denial(task_id, repeated_id, NOW),
        denial(task_id, uuid4(), NOW - timedelta(minutes=6)),
        denial(uuid4(), uuid4(), NOW),
    ]
    assert detect_denial_burst(events, task_id, now=NOW) is None
