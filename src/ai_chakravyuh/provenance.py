"""Conservative confidentiality and integrity labels for controlled agent data."""

import hashlib
import hmac
from collections.abc import Iterable
from enum import Enum
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from ai_chakravyuh.contracts import (
    CLASSIFICATION_RANK,
    DataClassification,
    Identifier,
    OpaqueId,
    StrictModel,
)

UNKNOWN_SOURCE = "unknown:dependency"
MAX_SOURCES = 128


class Integrity(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class DataLabel(StrictModel):
    confidentiality: DataClassification
    integrity: Integrity
    source_ids: tuple[OpaqueId, ...] = Field(min_length=1, max_length=MAX_SOURCES)

    @model_validator(mode="after")
    def canonical_sources(self) -> "DataLabel":
        if len(set(self.source_ids)) != len(self.source_ids):
            raise ValueError("source IDs must be unique")
        if tuple(sorted(self.source_ids)) != self.source_ids:
            raise ValueError("source IDs must be sorted")
        return self

    @property
    def has_unknown_source(self) -> bool:
        return UNKNOWN_SOURCE in self.source_ids


class LabeledArtifact(StrictModel):
    """Metadata bound to exact payload bytes; raw data is not stored here."""

    artifact_id: UUID
    tenant_id: Identifier
    task_id: UUID
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    label: DataLabel


def unknown_label() -> DataLabel:
    return DataLabel(
        confidentiality=DataClassification.RESTRICTED,
        integrity=Integrity.UNTRUSTED,
        source_ids=(UNKNOWN_SOURCE,),
    )


def join_labels(labels: Iterable[DataLabel], *, complete_dependencies: bool) -> DataLabel:
    """Never lower confidentiality or raise integrity during derivation."""

    inputs = tuple(labels)
    if not complete_dependencies or not inputs:
        return unknown_label()

    sources = sorted({source for label in inputs for source in label.source_ids})
    if len(sources) > MAX_SOURCES:
        return unknown_label()

    confidentiality = max(
        (label.confidentiality for label in inputs), key=CLASSIFICATION_RANK.__getitem__
    )
    integrity = (
        Integrity.UNTRUSTED
        if any(label.integrity is Integrity.UNTRUSTED for label in inputs)
        else Integrity.TRUSTED
    )
    return DataLabel(
        confidentiality=confidentiality,
        integrity=integrity,
        source_ids=tuple(sources),
    )


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def bind_source(
    payload: bytes,
    *,
    tenant_id: str,
    task_id: UUID,
    source_id: str,
    confidentiality: DataClassification,
    integrity: Integrity,
) -> LabeledArtifact:
    """Trusted adapters must assign source labels; never expose this as an agent tool."""

    return LabeledArtifact(
        artifact_id=uuid4(),
        tenant_id=tenant_id,
        task_id=task_id,
        content_sha256=_digest(payload),
        label=DataLabel(
            confidentiality=confidentiality,
            integrity=integrity,
            source_ids=(source_id,),
        ),
    )


def derive_model_output(
    payload: bytes,
    inputs: Iterable[LabeledArtifact],
    *,
    tenant_id: str,
    task_id: UUID,
    complete_context: bool,
) -> LabeledArtifact:
    """A model's output is untrusted and inherits all context dependencies."""

    artifacts = tuple(inputs)
    if any(
        artifact.tenant_id != tenant_id or artifact.task_id != task_id for artifact in artifacts
    ):
        raise ValueError("cross-tenant or cross-task derivation is forbidden")
    labels = (artifact.label for artifact in artifacts)
    combined = join_labels(labels, complete_dependencies=complete_context)
    label = DataLabel(
        confidentiality=combined.confidentiality,
        integrity=Integrity.UNTRUSTED,
        source_ids=combined.source_ids,
    )
    return LabeledArtifact(
        artifact_id=uuid4(),
        tenant_id=tenant_id,
        task_id=task_id,
        content_sha256=_digest(payload),
        label=label,
    )


def verify_payload(artifact: LabeledArtifact, payload: bytes) -> bool:
    """Reject changed bytes instead of applying an old label to a new payload."""

    return hmac.compare_digest(artifact.content_sha256, _digest(payload))
