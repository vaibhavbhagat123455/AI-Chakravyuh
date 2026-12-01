"""Task-scoped temporal execution and data-lineage graph on SQLite."""

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal
from uuid import UUID

from ai_chakravyuh.contracts import Identifier, OpaqueId, StrictModel
from ai_chakravyuh.provenance import LabeledArtifact

NodeKind = Literal["task", "agent", "action", "artifact", "resource", "destination"]


class GraphIntegrityError(Exception):
    pass


class GraphAction(StrictModel):
    tenant_id: Identifier
    task_id: UUID
    agent_id: Identifier
    invocation_id: UUID
    artifact_id: UUID
    resource: OpaqueId
    destination: OpaqueId
    outcome: Literal["allowed", "denied", "failed"]
    previous_invocation_id: UUID | None = None


class SqliteExecutionGraph:
    """Trusted graph writer with exact tenant/task isolation."""

    def __init__(self, path: Path) -> None:
        if not path.parent.is_dir():
            raise ValueError("graph database parent directory must already exist")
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
                CREATE TABLE IF NOT EXISTS graph_nodes (
                    tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, task_id, kind, value)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS graph_edges (
                    tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    source_value TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    target_kind TEXT NOT NULL,
                    target_value TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, task_id, source_kind, source_value,
                        relation, target_kind, target_value
                    )
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS graph_edges_source ON graph_edges "
                "(tenant_id, task_id, source_kind, source_value)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS graph_actions (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    invocation_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    UNIQUE (tenant_id, task_id, invocation_id)
                )
                """
            )

    @staticmethod
    def _node(
        connection: sqlite3.Connection, tenant: str, task: str, kind: str, value: str
    ) -> None:
        connection.execute(
            "INSERT OR IGNORE INTO graph_nodes (tenant_id, task_id, kind, value) "
            "VALUES (?, ?, ?, ?)",
            (tenant, task, kind, value),
        )

    @staticmethod
    def _edge(
        connection: sqlite3.Connection,
        tenant: str,
        task: str,
        source_kind: str,
        source_value: str,
        relation: str,
        target_kind: str,
        target_value: str,
    ) -> None:
        connection.execute(
            "INSERT INTO graph_edges "
            "(tenant_id, task_id, source_kind, source_value, relation, target_kind, target_value) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (tenant, task, source_kind, source_value, relation, target_kind, target_value),
        )

    def record_action(self, action: GraphAction) -> None:
        checked = GraphAction.model_validate(action.model_dump(mode="python", warnings="error"))
        tenant, task = checked.tenant_id, str(checked.task_id)
        invocation = str(checked.invocation_id)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                exists = connection.execute(
                    "SELECT 1 FROM graph_nodes WHERE tenant_id = ? AND task_id = ? "
                    "AND kind = 'action' AND value = ?",
                    (tenant, task, invocation),
                ).fetchone()
                if exists is not None:
                    raise GraphIntegrityError("action invocation already recorded")
                previous_invocation_id = checked.previous_invocation_id
                if previous_invocation_id is None:
                    latest = connection.execute(
                        "SELECT invocation_id FROM graph_actions "
                        "WHERE tenant_id = ? AND task_id = ? ORDER BY sequence DESC LIMIT 1",
                        (tenant, task),
                    ).fetchone()
                    if latest is not None:
                        previous_invocation_id = UUID(latest[0])
                if previous_invocation_id is not None:
                    previous = connection.execute(
                        "SELECT 1 FROM graph_nodes WHERE tenant_id = ? AND task_id = ? "
                        "AND kind = 'action' AND value = ?",
                        (tenant, task, str(previous_invocation_id)),
                    ).fetchone()
                    if previous is None:
                        raise GraphIntegrityError("previous action is not in this task")
                connection.execute(
                    "INSERT INTO graph_actions (tenant_id, task_id, invocation_id, outcome) "
                    "VALUES (?, ?, ?, ?)",
                    (tenant, task, invocation, checked.outcome),
                )
                nodes = (
                    ("task", task),
                    ("agent", checked.agent_id),
                    ("action", invocation),
                    ("artifact", str(checked.artifact_id)),
                    ("resource", checked.resource),
                    ("destination", checked.destination),
                )
                for kind, value in nodes:
                    self._node(connection, tenant, task, kind, value)
                edges = (
                    ("task", task, "authorizes", "action", invocation),
                    ("agent", checked.agent_id, "invokes", "action", invocation),
                    ("artifact", str(checked.artifact_id), "read_by", "action", invocation),
                    ("action", invocation, "targets", "resource", checked.resource),
                    ("action", invocation, "routes_to", "destination", checked.destination),
                )
                for source_kind, source_value, relation, target_kind, target_value in edges:
                    self._edge(
                        connection,
                        tenant,
                        task,
                        source_kind,
                        source_value,
                        relation,
                        target_kind,
                        target_value,
                    )
                if previous_invocation_id is not None:
                    self._edge(
                        connection,
                        tenant,
                        task,
                        "action",
                        str(previous_invocation_id),
                        "precedes",
                        "action",
                        invocation,
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def record_derivation(self, source: LabeledArtifact, result: LabeledArtifact) -> None:
        if source.tenant_id != result.tenant_id or source.task_id != result.task_id:
            raise GraphIntegrityError("data lineage cannot cross tenant or task")
        if source.artifact_id == result.artifact_id:
            raise GraphIntegrityError("artifact cannot derive from itself")
        tenant, task = source.tenant_id, str(source.task_id)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cycle = connection.execute(
                    """
                    WITH RECURSIVE lineage(value) AS (
                        SELECT ?
                        UNION
                        SELECT e.target_value FROM graph_edges e
                        JOIN lineage l ON e.source_value = l.value
                        WHERE e.tenant_id = ? AND e.task_id = ?
                          AND e.source_kind = 'artifact' AND e.target_kind = 'artifact'
                          AND e.relation = 'derives'
                    )
                    SELECT 1 FROM lineage WHERE value = ? LIMIT 1
                    """,
                    (str(result.artifact_id), tenant, task, str(source.artifact_id)),
                ).fetchone()
                if cycle is not None:
                    raise GraphIntegrityError("artifact derivation would create a cycle")
                for artifact in (source, result):
                    self._node(connection, tenant, task, "artifact", str(artifact.artifact_id))
                self._edge(
                    connection,
                    tenant,
                    task,
                    "artifact",
                    str(source.artifact_id),
                    "derives",
                    "artifact",
                    str(result.artifact_id),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def has_path(
        self,
        tenant_id: str,
        task_id: UUID,
        source_kind: NodeKind,
        source_value: str,
        target_kind: NodeKind,
        target_value: str,
    ) -> bool:
        with closing(self._connect()) as connection:
            present = connection.execute(
                "SELECT 1 FROM graph_nodes WHERE tenant_id = ? AND task_id = ? "
                "AND kind = ? AND value = ?",
                (tenant_id, str(task_id), source_kind, source_value),
            ).fetchone()
            if present is None:
                return False
            reached = connection.execute(
                """
                WITH RECURSIVE reachable(kind, value) AS (
                    SELECT ?, ?
                    UNION
                    SELECT e.target_kind, e.target_value
                    FROM graph_edges e
                    JOIN reachable r ON e.source_kind = r.kind AND e.source_value = r.value
                    WHERE e.tenant_id = ? AND e.task_id = ?
                )
                SELECT 1 FROM reachable WHERE kind = ? AND value = ? LIMIT 1
                """,
                (
                    source_kind,
                    source_value,
                    tenant_id,
                    str(task_id),
                    target_kind,
                    target_value,
                ),
            ).fetchone()
        return reached is not None

    def recent_outcomes(self, tenant_id: str, task_id: UUID, limit: int = 20) -> list[str]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT outcome FROM graph_actions WHERE tenant_id = ? AND task_id = ? "
                "ORDER BY sequence DESC LIMIT ?",
                (tenant_id, str(task_id), limit),
            ).fetchall()
        return [row[0] for row in rows]
