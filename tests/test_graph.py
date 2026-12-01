from pathlib import Path
from uuid import uuid4

import pytest

from ai_chakravyuh.contracts import DataClassification
from ai_chakravyuh.graph import GraphAction, GraphIntegrityError, SqliteExecutionGraph
from ai_chakravyuh.provenance import Integrity, bind_source, derive_model_output


def test_task_scoped_action_history_and_reachability(tmp_path: Path) -> None:
    graph = SqliteExecutionGraph(tmp_path / "graph.sqlite3")
    graph.initialize()
    task_id = uuid4()
    first_id, second_id, artifact_id = uuid4(), uuid4(), uuid4()
    first = GraphAction(
        tenant_id="tenant-a",
        task_id=task_id,
        agent_id="agent-a",
        invocation_id=first_id,
        artifact_id=artifact_id,
        resource="repo:synthetic",
        destination="report:internal",
        outcome="allowed",
    )
    second = first.model_copy(
        update={
            "invocation_id": second_id,
            "previous_invocation_id": first_id,
            "outcome": "denied",
        }
    )
    graph.record_action(first)
    graph.record_action(second)
    reopened = SqliteExecutionGraph(tmp_path / "graph.sqlite3")
    assert reopened.recent_outcomes("tenant-a", task_id) == ["denied", "allowed"]
    assert reopened.has_path(
        "tenant-a", task_id, "agent", "agent-a", "destination", "report:internal"
    )
    assert reopened.has_path("tenant-a", task_id, "action", str(first_id), "action", str(second_id))
    assert not reopened.has_path(
        "tenant-b", task_id, "agent", "agent-a", "destination", "report:internal"
    )
    assert not reopened.has_path(
        "tenant-a", uuid4(), "agent", "agent-a", "destination", "report:internal"
    )
    with pytest.raises(GraphIntegrityError, match="already recorded"):
        reopened.record_action(first)


def test_dependency_must_be_in_same_task(tmp_path: Path) -> None:
    graph = SqliteExecutionGraph(tmp_path / "graph.sqlite3")
    graph.initialize()
    action = GraphAction(
        tenant_id="tenant-a",
        task_id=uuid4(),
        agent_id="agent-a",
        invocation_id=uuid4(),
        artifact_id=uuid4(),
        resource="report:internal",
        destination="report:internal",
        outcome="allowed",
        previous_invocation_id=uuid4(),
    )
    with pytest.raises(GraphIntegrityError, match="previous action"):
        graph.record_action(action)
    assert graph.recent_outcomes("tenant-a", action.task_id) == []


def test_artifact_lineage_is_task_scoped(tmp_path: Path) -> None:
    graph = SqliteExecutionGraph(tmp_path / "graph.sqlite3")
    graph.initialize()
    task_id = uuid4()
    source = bind_source(
        b"source bytes",
        tenant_id="tenant-a",
        task_id=task_id,
        source_id="repo:synthetic",
        confidentiality=DataClassification.CONFIDENTIAL,
        integrity=Integrity.UNTRUSTED,
    )
    derived = derive_model_output(
        b"analysis", (source,), tenant_id="tenant-a", task_id=task_id, complete_context=True
    )
    graph.record_derivation(source, derived)
    assert graph.has_path(
        "tenant-a",
        task_id,
        "artifact",
        str(source.artifact_id),
        "artifact",
        str(derived.artifact_id),
    )
    other_task = derived.model_copy(update={"task_id": uuid4()})
    with pytest.raises(GraphIntegrityError, match="cannot cross"):
        graph.record_derivation(source, other_task)
    with pytest.raises(GraphIntegrityError, match="cycle"):
        graph.record_derivation(derived, source)
