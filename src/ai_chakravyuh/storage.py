"""Single-node, append-only SQLite storage for signed task contracts."""

import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from uuid import UUID

from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract


class DuplicateTaskError(Exception):
    pass


class UnsupportedSchemaError(Exception):
    pass


class SqliteContractRepository:
    """Local durable store. PostgreSQL support is a later deployment adapter."""

    def __init__(self, path: Path, verifier: ContractVerifier) -> None:
        if not path.parent.is_dir():
            raise ValueError("database parent directory must already exist")
        self._path = path
        self._verifier = verifier

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("BEGIN IMMEDIATE")
            try:
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version not in (0, 1):
                    raise UnsupportedSchemaError(f"unsupported contract schema: {version}")
                if version == 0:
                    connection.execute(
                        """
                        CREATE TABLE task_contracts (
                            task_id TEXT PRIMARY KEY,
                            tenant_id TEXT NOT NULL,
                            envelope_json TEXT NOT NULL
                        )
                        """
                    )
                    connection.execute("PRAGMA user_version = 1")
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def save(self, envelope: SignedTaskContract, *, now: datetime | None = None) -> None:
        contract = self._verifier.verify(envelope, now=now)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT INTO task_contracts "
                    "(task_id, tenant_id, envelope_json) VALUES (?, ?, ?)",
                    (str(contract.task_id), contract.tenant_id, envelope.model_dump_json()),
                )
                connection.commit()
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise DuplicateTaskError("task ID already exists") from exc
            except Exception:
                connection.rollback()
                raise

    def load_verified(
        self, task_id: UUID, tenant_id: str, *, now: datetime | None = None
    ) -> SignedTaskContract | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT envelope_json FROM task_contracts WHERE task_id = ? AND tenant_id = ?",
                (str(task_id), tenant_id),
            ).fetchone()
        if row is None:
            return None
        envelope = SignedTaskContract.model_validate_json(row["envelope_json"])
        contract = self._verifier.verify(envelope, now=now)
        if contract.task_id != task_id or contract.tenant_id != tenant_id:
            raise ValueError("stored contract identity mismatch")
        return envelope
