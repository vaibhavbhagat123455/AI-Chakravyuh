"""Durable, atomic reservation of a signed task's action budget."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from ai_chakravyuh.authorization import Decision
from ai_chakravyuh.flow import DestinationRegistry, OutboundAction, evaluate_outbound_action
from ai_chakravyuh.provenance import LabeledArtifact
from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract


class BudgetExhaustedError(Exception):
    pass


class DuplicateInvocationError(Exception):
    pass


class ActionBudgetStore:
    """Single-node ledger. The trusted gateway calls this after every policy gate allows."""

    def __init__(self, path: Path, verifier: ContractVerifier) -> None:
        if not path.parent.is_dir():
            raise ValueError("database parent directory must already exist")
        self._path = path
        self._verifier = verifier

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
                existing = connection.execute(
                    "SELECT 1 FROM action_reservations WHERE task_id = ? AND invocation_id = ?",
                    (str(contract.task_id), str(invocation_id)),
                ).fetchone()
                if existing is not None:
                    raise DuplicateInvocationError("invocation was already reserved")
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
                connection.commit()
                return decision
            except Exception:
                connection.rollback()
                raise

    def used(self, task_id: UUID) -> int:
        with closing(self._connect()) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM action_reservations WHERE task_id = ?", (str(task_id),)
            ).fetchone()[0]
