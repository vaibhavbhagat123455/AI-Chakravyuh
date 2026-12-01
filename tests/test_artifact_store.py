import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest

from ai_chakravyuh.artifact_store import (
    ArtifactIntegrityError,
    DuplicateArtifactError,
    SqliteArtifactRepository,
)
from ai_chakravyuh.contracts import DataClassification
from ai_chakravyuh.provenance import Integrity, bind_source


def test_artifact_metadata_survives_restart_without_storing_payload(tmp_path: Path) -> None:
    path = tmp_path / "artifacts.sqlite3"
    repository = SqliteArtifactRepository(path)
    repository.initialize()
    payload = b"synthetic private bytes"
    artifact = bind_source(
        payload,
        tenant_id="tenant-a",
        task_id=uuid4(),
        source_id="github:synthetic",
        confidentiality=DataClassification.CONFIDENTIAL,
        integrity=Integrity.UNTRUSTED,
    )
    repository.register(artifact, payload)
    assert SqliteArtifactRepository(path).get(artifact.artifact_id) == artifact
    assert payload not in path.read_bytes()
    with pytest.raises(DuplicateArtifactError):
        repository.register(artifact, payload)


def test_changed_bytes_and_stored_identity_tampering_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "artifacts.sqlite3"
    repository = SqliteArtifactRepository(path)
    repository.initialize()
    artifact = bind_source(
        b"expected bytes",
        tenant_id="tenant-a",
        task_id=uuid4(),
        source_id="user:input",
        confidentiality=DataClassification.INTERNAL,
        integrity=Integrity.TRUSTED,
    )
    with pytest.raises(ArtifactIntegrityError, match="digest mismatch"):
        repository.register(artifact, b"changed bytes")
    repository.register(artifact, b"expected bytes")
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE artifacts SET task_id = ? WHERE artifact_id = ?",
            (str(uuid4()), str(artifact.artifact_id)),
        )
    with pytest.raises(ArtifactIntegrityError, match="identity mismatch"):
        repository.get(artifact.artifact_id)
