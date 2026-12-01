"""Deterministic denial-burst signal for task-scoped incident response."""

from collections.abc import Iterable
from datetime import datetime, timedelta
from uuid import UUID

from pydantic import Field

from ai_chakravyuh.audit import AuditEvent
from ai_chakravyuh.contracts import StrictModel


class DenialBurst(StrictModel):
    task_id: UUID
    invocation_ids: tuple[UUID, ...] = Field(min_length=3)
    window_seconds: int = Field(strict=True, ge=1)


def detect_denial_burst(
    events: Iterable[AuditEvent],
    task_id: UUID,
    *,
    now: datetime,
    threshold: int = 3,
    window: timedelta = timedelta(minutes=5),
) -> DenialBurst | None:
    """Count distinct denied invocations, not duplicate stage events."""

    if threshold < 3 or window <= timedelta(0):
        raise ValueError("threshold must be at least three and window must be positive")
    if now.tzinfo is None or now.utcoffset() != timedelta(0):
        raise ValueError("clock must be UTC")
    unique = {
        event.invocation_id
        for event in events
        if event.task_id == task_id
        and event.kind == "decision"
        and event.reason != "allowed"
        and now - window <= event.occurred_at <= now
    }
    if len(unique) < threshold:
        return None
    return DenialBurst(
        task_id=task_id,
        invocation_ids=tuple(sorted(unique)),
        window_seconds=int(window.total_seconds()),
    )
