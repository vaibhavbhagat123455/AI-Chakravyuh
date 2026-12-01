"""Durable, atomic reservation of a signed task's action budget."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from ai_chakravyuh.authorization import Decision, DecisionReason
from ai_chakravyuh.contracts import ActionName, OpaqueId, StrictModel
from ai_chakravyuh.flow import DestinationRegistry, OutboundAction, evaluate_outbound_action
from ai_chakravyuh.provenance import LabeledArtifact
from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract


class BudgetExhaustedError(Exception):
    pass


class DuplicateInvocationError(Exception):
    pass


class RevokedTaskError(Exception):
    pass


class RevokedInvocationError(Exception):
    pass


class ForbiddenSequence(StrictModel):
    """After a matching reserved action, deny a matching next action in this task."""

    prior_action: ActionName
    prior_resource: OpaqueId | None = None
    prior_destination: OpaqueId | None = None
    next_action: ActionName
    next_resource: OpaqueId | None = None
    next_destination: OpaqueId | None = None


class ActionBudgetStore:
    """Single-node ledger. The trusted gateway calls this after every policy gate allows."""

    def __init__(
        self,
        path: Path,
        verifier: ContractVerifier,
        temporal_rules: tuple[ForbiddenSequence, ...] = (),
    ) -> None:
        if not path.parent.is_dir():
            raise ValueError("database parent directory must already exist")
        self._path = path
        self._verifier = verifier
        self._temporal_rules = tuple(
            ForbiddenSequence.model_validate(rule.model_dump(mode="python", warnings="error"))
            for rule in temporal_rules
        )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=5, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS action_reservations (
                        task_id TEXT NOT NULL,
                        invocation_id TEXT NOT NULL,
                        request_digest TEXT NOT NULL,
                        reserved_at TEXT NOT NULL,
                        PRIMARY KEY (task_id, invocation_id)
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS task_revocations (
                        task_id TEXT PRIMARY KEY,
                        revoked_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS invocation_revocations (
                        task_id TEXT NOT NULL,
                        invocation_id TEXT NOT NULL,
                        revoked_at TEXT NOT NULL,
                        PRIMARY KEY (task_id, invocation_id)
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS reserved_action_facts (
                        task_id TEXT NOT NULL,
                        invocation_id TEXT NOT NULL,
                        action TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        destination TEXT NOT NULL,
                        PRIMARY KEY (task_id, invocation_id),
                        FOREIGN KEY (task_id, invocation_id)
                            REFERENCES action_reservations (task_id, invocation_id)
                    )
                    """
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS reserved_action_facts_lookup "
                    "ON reserved_action_facts (task_id, action, resource, destination)"
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def reserve_outbound(
        self,
        envelope: SignedTaskContract,
        action: OutboundAction,
        artifact: LabeledArtifact,
        payload: bytes,
        destinations: DestinationRegistry,
        invocation_id: UUID,
        *,
        now: datetime | None = None,
    ) -> Decision:
        """Evaluate every gate, then consume one action before execution."""

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                checked_at = now or datetime.now(timezone.utc)
                decision = evaluate_outbound_action(
                    envelope,
                    action,
                    artifact,
                    payload,
                    self._verifier,
                    destinations,
                    now=checked_at,
                )
                if not decision.allowed:
                    connection.rollback()
                    return decision
                contract = self._verifier.verify(envelope, now=checked_at)
                revoked_task = connection.execute(
                    "SELECT 1 FROM task_revocations WHERE task_id = ?",
                    (str(contract.task_id),),
                ).fetchone()
                if revoked_task is not None:
                    raise RevokedTaskError("task was revoked")
                revoked_invocation = connection.execute(
                    "SELECT 1 FROM invocation_revocations WHERE task_id = ? AND invocation_id = ?",
                    (str(contract.task_id), str(invocation_id)),
                ).fetchone()
                if revoked_invocation is not None:
                    raise RevokedInvocationError("invocation was revoked")
                existing = connection.execute(
                    "SELECT 1 FROM action_reservations WHERE task_id = ? AND invocation_id = ?",
                    (str(contract.task_id), str(invocation_id)),
                ).fetchone()
                if existing is not None:
                    raise DuplicateInvocationError("invocation was already reserved")
                for rule in self._temporal_rules:
                    if rule.next_action != action.action:
                        continue
                    if rule.next_resource is not None and rule.next_resource != action.resource:
                        continue
                    if (
                        rule.next_destination is not None
                        and rule.next_destination != action.destination
                    ):
                        continue
                    prior = connection.execute(
                        "SELECT 1 FROM reserved_action_facts WHERE task_id = ? AND action = ? "
                        "AND (? IS NULL OR resource = ?) "
                        "AND (? IS NULL OR destination = ?) LIMIT 1",
                        (
                            str(contract.task_id),
                            rule.prior_action,
                            rule.prior_resource,
                            rule.prior_resource,
                            rule.prior_destination,
                            rule.prior_destination,
                        ),
                    ).fetchone()
                    if prior is not None:
                        connection.rollback()
                        return Decision(
                            allowed=False,
                            reason=DecisionReason.FORBIDDEN_SEQUENCE,
                            task_id=contract.task_id,
                            request_digest=decision.request_digest,
                        )
                used = connection.execute(
                    "SELECT COUNT(*) FROM action_reservations WHERE task_id = ?",
                    (str(contract.task_id),),
                ).fetchone()[0]
                if used >= contract.max_actions:
                    raise BudgetExhaustedError("signed action budget exhausted")
                connection.execute(
                    "INSERT INTO action_reservations "
                    "(task_id, invocation_id, request_digest, reserved_at) VALUES (?, ?, ?, ?)",
                    (
                        str(contract.task_id),
                        str(invocation_id),
                        decision.request_digest,
                        checked_at.isoformat(),
                    ),
                )
                connection.execute(
                    "INSERT INTO reserved_action_facts "
                    "(task_id, invocation_id, action, resource, destination) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        str(contract.task_id),
                        str(invocation_id),
                        action.action,
                        action.resource,
                        action.destination,
                    ),
                )
                connection.commit()
                return decision
            except Exception:
                connection.rollback()
                raise

    def revoke_task(self, task_id: UUID, *, now: datetime | None = None) -> None:
        """Operator-only operation; the agent-facing gateway must not expose this."""

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT OR IGNORE INTO task_revocations (task_id, revoked_at) VALUES (?, ?)",
                    (str(task_id), (now or datetime.now(timezone.utc)).isoformat()),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def revoke_invocation(
        self, task_id: UUID, invocation_id: UUID, *, now: datetime | None = None
    ) -> None:
        """Block one token's invocation ID before it reserves a slot."""

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT OR IGNORE INTO invocation_revocations "
                    "(task_id, invocation_id, revoked_at) VALUES (?, ?, ?)",
                    (
                        str(task_id),
                        str(invocation_id),
                        (now or datetime.now(timezone.utc)).isoformat(),
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def used(self, task_id: UUID) -> int:
        with closing(self._connect()) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM action_reservations WHERE task_id = ?", (str(task_id),)
            ).fetchone()[0]

    def is_task_revoked(self, task_id: UUID) -> bool:
        with closing(self._connect()) as connection:
            return (
                connection.execute(
                    "SELECT 1 FROM task_revocations WHERE task_id = ?", (str(task_id),)
                ).fetchone()
                is not None
            )
