"""Durable metadata store for artifacts labeled by trusted adapters."""

import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import UUID

from ai_chakravyuh.provenance import LabeledArtifact, verify_payload


class DuplicateArtifactError(Exception):
    pass


class ArtifactIntegrityError(Exception):
    pass


class SqliteArtifactRepository:
    """Stores labels and payload digests, never raw artifact bytes."""

    def __init__(self, path: Path) -> None:
        if not path.parent.is_dir():
            raise ValueError("artifact database parent directory must already exist")
        self._path = path

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=5, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS artifacts (
                    artifact_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    artifact_json TEXT NOT NULL
                )
                """
            )

    def register(self, artifact: LabeledArtifact, payload: bytes) -> None:
        checked = LabeledArtifact.model_validate(
            artifact.model_dump(mode="python", warnings="error")
        )
        if not verify_payload(checked, payload):
            raise ArtifactIntegrityError("artifact payload digest mismatch")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT INTO artifacts "
                    "(artifact_id, tenant_id, task_id, artifact_json) VALUES (?, ?, ?, ?)",
                    (
                        str(checked.artifact_id),
                        checked.tenant_id,
                        str(checked.task_id),
                        checked.model_dump_json(),
                    ),
                )
                connection.commit()
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise DuplicateArtifactError("artifact ID already registered") from exc
            except Exception:
                connection.rollback()
                raise

    def get(self, artifact_id: UUID) -> LabeledArtifact | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT tenant_id, task_id, artifact_json FROM artifacts WHERE artifact_id = ?",
                (str(artifact_id),),
            ).fetchone()
        if row is None:
            return None
        try:
            checked = LabeledArtifact.model_validate_json(row[2])
        except Exception as exc:
            raise ArtifactIntegrityError("stored artifact metadata is invalid") from exc
        if (
            checked.artifact_id != artifact_id
            or checked.tenant_id != row[0]
            or str(checked.task_id) != row[1]
        ):
            raise ArtifactIntegrityError("stored artifact identity mismatch")
        return checked
