"""Trusted-operator incident review and task containment."""

import hashlib
from datetime import datetime, timezone
from uuid import UUID

from ai_chakravyuh.anomaly import DenialBurst, detect_denial_burst
from ai_chakravyuh.audit import AuditEvent, AuditLedger
from ai_chakravyuh.budget import ActionBudgetStore
from ai_chakravyuh.contracts import Identifier


class OperatorIncidentService:
    """Keep this outside agent-facing MCP tools until caller identity is authenticated."""

    def __init__(
        self, audit: AuditLedger, budget: ActionBudgetStore, policy_version: Identifier
    ) -> None:
        self._audit = audit
        self._budget = budget
        self._policy_version = policy_version

    def review_and_revoke(
        self, task_id: UUID, *, now: datetime | None = None
    ) -> DenialBurst | None:
        checked_at = now or datetime.now(timezone.utc)
        if self._budget.is_task_revoked(task_id):
            return None
        finding = detect_denial_burst(self._audit.recent_events(1000), task_id, now=checked_at)
        if finding is None:
            return None
        digest = hashlib.sha256(
            "".join(str(item) for item in finding.invocation_ids).encode("ascii")
        ).hexdigest()
        common = {
            "task_id": task_id,
            "invocation_id": finding.invocation_ids[-1],
            "occurred_at": checked_at,
            "request_digest": digest,
            "policy_version": self._policy_version,
            "kind": "incident",
        }
        self._audit.append(AuditEvent(**common, reason="denial_burst_detected"))
        self._budget.revoke_task(task_id, now=checked_at)
        self._audit.append(AuditEvent(**common, reason="task_revoked"))
        return finding
