from itertools import product

import pytest
from pydantic import ValidationError

from ai_chakravyuh.contracts import CLASSIFICATION_RANK, DataClassification
from ai_chakravyuh.provenance import (
    MAX_SOURCES,
    UNKNOWN_SOURCE,
    DataLabel,
    Integrity,
    bind_source,
    derive_model_output,
    join_labels,
    verify_payload,
)


def label(
    classification: DataClassification,
    integrity: Integrity,
    source: str,
) -> DataLabel:
    return DataLabel(
        confidentiality=classification,
        integrity=integrity,
        source_ids=(source,),
    )


def test_join_preserves_all_sources_and_most_restrictive_labels() -> None:
    public = label(DataClassification.PUBLIC, Integrity.TRUSTED, "user:prompt")
    private = label(DataClassification.CONFIDENTIAL, Integrity.UNTRUSTED, "github:team/repo-a")
    derived = join_labels((public, private), complete_dependencies=True)
    assert derived.confidentiality is DataClassification.CONFIDENTIAL
    assert derived.integrity is Integrity.UNTRUSTED
    assert derived.source_ids == ("github:team/repo-a", "user:prompt")


def test_unknown_or_incomplete_dependencies_fail_closed() -> None:
    known = label(DataClassification.PUBLIC, Integrity.TRUSTED, "user:prompt")
    for inputs, complete in (((), True), ((known,), False)):
        derived = join_labels(inputs, complete_dependencies=complete)
        assert derived.confidentiality is DataClassification.RESTRICTED
        assert derived.integrity is Integrity.UNTRUSTED
        assert derived.source_ids == (UNKNOWN_SOURCE,)
        assert derived.has_unknown_source


def test_source_overflow_becomes_unknown_instead_of_silently_dropping_provenance() -> None:
    inputs = [
        label(DataClassification.PUBLIC, Integrity.TRUSTED, f"source:item-{i}")
        for i in range(MAX_SOURCES + 1)
    ]
    derived = join_labels(inputs, complete_dependencies=True)
    assert derived.has_unknown_source
    assert derived.confidentiality is DataClassification.RESTRICTED


def test_model_output_is_untrusted_and_bound_to_its_bytes() -> None:
    source = bind_source(
        b"private repository contents",
        source_id="github:team/repo-a",
        confidentiality=DataClassification.CONFIDENTIAL,
        integrity=Integrity.TRUSTED,
    )
    output = derive_model_output(b"analysis", (source,), complete_context=True)
    assert output.label.confidentiality is DataClassification.CONFIDENTIAL
    assert output.label.integrity is Integrity.UNTRUSTED
    assert output.label.source_ids == ("github:team/repo-a",)
    assert verify_payload(output, b"analysis")
    assert not verify_payload(output, b"different analysis")


def test_model_output_with_incomplete_context_is_restricted() -> None:
    source = bind_source(
        b"public data",
        source_id="web:example",
        confidentiality=DataClassification.PUBLIC,
        integrity=Integrity.TRUSTED,
    )
    output = derive_model_output(b"answer", (source,), complete_context=False)
    assert output.label.has_unknown_source
    assert output.label.integrity is Integrity.UNTRUSTED


def test_join_never_reduces_confidentiality_for_any_pair() -> None:
    levels = tuple(DataClassification)
    for first, second in product(levels, repeat=2):
        result = join_labels(
            (
                label(first, Integrity.TRUSTED, "source:first"),
                label(second, Integrity.TRUSTED, "source:second"),
            ),
            complete_dependencies=True,
        )
        assert CLASSIFICATION_RANK[result.confidentiality] >= CLASSIFICATION_RANK[first]
        assert CLASSIFICATION_RANK[result.confidentiality] >= CLASSIFICATION_RANK[second]


def test_invalid_and_duplicate_sources_are_rejected() -> None:
    with pytest.raises(ValidationError):
        label(DataClassification.PUBLIC, Integrity.TRUSTED, "not a canonical ID")
    with pytest.raises(ValidationError):
        DataLabel(
            confidentiality=DataClassification.PUBLIC,
            integrity=Integrity.TRUSTED,
            source_ids=("source:a", "source:a"),
        )
