"""Strict, immutable scope for one approved agent task."""

from datetime import datetime, timedelta
from enum import Enum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Identifier = Annotated[
    str,
    StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"),
]
ActionName = Annotated[
    str,
    StringConstraints(min_length=3, max_length=80, pattern=r"^[a-z][a-z0-9_.]*$"),
]
OpaqueId = Annotated[
    str,
    StringConstraints(
        min_length=3,
        max_length=256,
        pattern=r"^[a-z][a-z0-9+.-]*:[A-Za-z0-9][A-Za-z0-9._:/-]*$",
    ),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


CLASSIFICATION_RANK = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
}


class ActionGrant(StrictModel):
    """An exact action/resource pair with explicitly permitted destinations."""

    action: ActionName
    resource: OpaqueId
    destinations: tuple[OpaqueId, ...] = ()
    max_data_classification: DataClassification

    @model_validator(mode="after")
    def unique_destinations(self) -> "ActionGrant":
        if len(set(self.destinations)) != len(self.destinations):
            raise ValueError("destinations must be unique")
        if tuple(sorted(self.destinations)) != self.destinations:
            raise ValueError("destinations must be sorted for canonical encoding")
        return self


class TaskContract(StrictModel):
    """An approver-reviewed scope. Purpose text never grants permission."""

    contract_version: Literal[1] = 1
    task_id: UUID
    tenant_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    approved_by: Identifier
    purpose: Annotated[str, StringConstraints(min_length=3, max_length=500)]
    policy_version: Identifier
    issued_at: datetime
    expires_at: datetime
    max_actions: int = Field(strict=True, ge=1, le=100_000)
    grants: tuple[ActionGrant, ...] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def validate_scope(self) -> "TaskContract":
        for name in ("issued_at", "expires_at"):
            value = getattr(self, name)
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError(f"{name} must be UTC")
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        if self.expires_at - self.issued_at > timedelta(hours=24):
            raise ValueError("task contracts must expire within 24 hours")
        pairs = [(grant.action, grant.resource) for grant in self.grants]
        if len(set(pairs)) != len(pairs):
            raise ValueError("action/resource grants must be unique")
        return self


class TaskContractRequest(StrictModel):
    """Untrusted proposal; it cannot set approver, policy version, or issue time."""

    tenant_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    purpose: Annotated[str, StringConstraints(min_length=3, max_length=500)]
    duration_minutes: int = Field(strict=True, ge=1, le=1440)
    max_actions: int = Field(strict=True, ge=1, le=100_000)
    grants: tuple[ActionGrant, ...] = Field(min_length=1, max_length=128)
