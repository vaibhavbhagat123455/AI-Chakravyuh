import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from ai_chakravyuh.authorization import ActionContext, evaluate_action
from ai_chakravyuh.contracts import ActionGrant, DataClassification, TaskContractRequest
from ai_chakravyuh.issuance import ApproverIdentity, ContractIssuer
from ai_chakravyuh.signing import (
    ContractVerificationError,
    ContractVerifier,
    TrustedContractSigner,
)
from ai_chakravyuh.storage import (
    DuplicateTaskError,
    SqliteContractRepository,
    UnsupportedSchemaError,
)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
KEY = b"test-only-secret-key-with-more-than-32-bytes"


def setup_issuer(path: Path) -> tuple[ContractIssuer, SqliteContractRepository, ContractVerifier]:
    verifier = ContractVerifier({"key-1": KEY}, "policy-v1")
    repository = SqliteContractRepository(path, verifier)
    repository.initialize()
    issuer = ContractIssuer(TrustedContractSigner("key-1", KEY), verifier, repository)
    return issuer, repository, verifier


def request() -> TaskContractRequest:
    return TaskContractRequest(
        tenant_id="tenant-a",
        user_id="user-a",
        agent_id="codex-a",
        purpose="Write an internal report from a scoped repository",
        duration_minutes=60,
        max_actions=10,
        grants=(
            ActionGrant(
                action="github.repo.read",
                resource="github:team/repo-a",
                max_data_classification=DataClassification.CONFIDENTIAL,
            ),
        ),
    )


def approver(**changes: object) -> ApproverIdentity:
    values = {
        "tenant_id": "tenant-a",
        "subject_id": "user-a",
        "scopes": frozenset({"task:approve"}),
    }
    values.update(changes)
    return ApproverIdentity(**values)


def test_trusted_issuance_persists_contract_and_connects_to_decision(tmp_path: Path) -> None:
    path = tmp_path / "contracts.sqlite3"
    issuer, _, verifier = setup_issuer(path)
    signed = issuer.issue(request(), approver(), now=NOW)

    reopened = SqliteContractRepository(path, verifier)
    stored = reopened.load_verified(signed.contract.task_id, "tenant-a", now=NOW)
    assert stored == signed
    assert signed.contract.approved_by == "user-a"
    assert signed.contract.policy_version == "policy-v1"
    assert signed.contract.issued_at == NOW

    decision = evaluate_action(
        stored,
        ActionContext(
            tenant_id="tenant-a",
            user_id="user-a",
            agent_id="codex-a",
            action="github.repo.read",
            resource="github:team/repo-a",
            data_classification=DataClassification.CONFIDENTIAL,
        ),
        verifier,
        now=NOW,
    )
    assert decision.allowed is True
    assert reopened.load_verified(signed.contract.task_id, "tenant-b", now=NOW) is None


@pytest.mark.parametrize(
    "untrusted_field", ["approved_by", "policy_version", "issued_at", "task_id"]
)
def test_proposal_cannot_set_trusted_fields(untrusted_field: str) -> None:
    payload = request().model_dump(mode="python")
    payload[untrusted_field] = "agent-chosen"
    with pytest.raises(ValidationError):
        TaskContractRequest.model_validate(payload)


@pytest.mark.parametrize(
    "identity",
    [
        approver(scopes=frozenset()),
        approver(tenant_id="tenant-b"),
        approver(subject_id="agent-a"),
    ],
)
def test_untrusted_or_wrong_approver_cannot_issue(
    tmp_path: Path, identity: ApproverIdentity
) -> None:
    path = tmp_path / "contracts.sqlite3"
    issuer, _, _ = setup_issuer(path)
    with pytest.raises(PermissionError):
        issuer.issue(request(), identity, now=NOW)
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM task_contracts").fetchone()[0] == 0


def test_repository_rejects_duplicate_task_id(tmp_path: Path) -> None:
    issuer, repository, _ = setup_issuer(tmp_path / "contracts.sqlite3")
    signed = issuer.issue(request(), approver(), now=NOW)
    with pytest.raises(DuplicateTaskError):
        repository.save(signed, now=NOW)


def test_database_tampering_is_detected_before_load(tmp_path: Path) -> None:
    path = tmp_path / "contracts.sqlite3"
    issuer, repository, _ = setup_issuer(path)
    signed = issuer.issue(request(), approver(), now=NOW)
    with sqlite3.connect(path) as connection:
        row = connection.execute("SELECT envelope_json FROM task_contracts").fetchone()[0]
        forged = row.replace("github:team/repo-a", "github:team/repo-b")
        connection.execute(
            "UPDATE task_contracts SET envelope_json = ? WHERE task_id = ?",
            (forged, str(signed.contract.task_id)),
        )
    with pytest.raises(ContractVerificationError, match="invalid_signature"):
        repository.load_verified(signed.contract.task_id, "tenant-a", now=NOW)


def test_expired_contract_is_not_loaded_as_valid(tmp_path: Path) -> None:
    issuer, repository, _ = setup_issuer(tmp_path / "contracts.sqlite3")
    signed = issuer.issue(request(), approver(), now=NOW)
    with pytest.raises(ContractVerificationError, match="expired"):
        repository.load_verified(
            signed.contract.task_id,
            "tenant-a",
            now=signed.contract.expires_at,
        )


def test_unknown_database_schema_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "unknown.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA user_version = 2")
    repository = SqliteContractRepository(path, ContractVerifier({"key-1": KEY}, "policy-v1"))
    with pytest.raises(UnsupportedSchemaError):
        repository.initialize()


def test_issuer_revalidates_copied_input_models(tmp_path: Path) -> None:
    issuer, _, _ = setup_issuer(tmp_path / "contracts.sqlite3")
    forged_request = request().model_copy(update={"duration_minutes": "1440"})
    with pytest.raises((ValidationError, PydanticSerializationError)):
        issuer.issue(forged_request, approver(), now=NOW)

    forged_approver = approver().model_copy(update={"scopes": ("task:approve",)})
    with pytest.raises((ValidationError, PydanticSerializationError)):
        issuer.issue(request(), forged_approver, now=NOW)
