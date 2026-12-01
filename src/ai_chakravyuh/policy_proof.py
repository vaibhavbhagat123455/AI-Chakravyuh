"""Offline Z3 check for operator-defined forbidden routes in a policy bundle.

This proves a property of the finite grant/destination abstraction, not the
Python implementation, arbitrary tool behavior, or a live desktop host.
"""

from datetime import datetime

from pydantic import Field
from z3 import Bool, BoolVal, Int, Or, Solver, is_true, sat, unsat

from ai_chakravyuh.contracts import (
    CLASSIFICATION_RANK,
    ActionName,
    DataClassification,
    OpaqueId,
    StrictModel,
)
from ai_chakravyuh.flow import DestinationRegistry
from ai_chakravyuh.provenance import Integrity
from ai_chakravyuh.signing import ContractVerifier, SignedTaskContract


class PolicyProofError(Exception):
    pass


class ForbiddenRoute(StrictModel):
    """An operator invariant: this route must never carry matching data."""

    action: ActionName
    resource: OpaqueId
    destination: OpaqueId
    minimum_classification: DataClassification = DataClassification.PUBLIC
    integrity: Integrity | None = None


class RouteWitness(StrictModel):
    action: ActionName
    resource: OpaqueId
    destination: OpaqueId
    classification: DataClassification
    integrity: Integrity


class PolicyProofResult(StrictModel):
    checked_invariants: int = Field(strict=True, ge=0)
    counterexamples: tuple[RouteWitness, ...]

    @property
    def proven(self) -> bool:
        return not self.counterexamples


def verify_forbidden_routes(
    envelope: SignedTaskContract,
    verifier: ContractVerifier,
    destinations: DestinationRegistry,
    invariants: tuple[ForbiddenRoute, ...],
    *,
    now: datetime | None = None,
) -> PolicyProofResult:
    """Find a satisfying allowed route for each forbidden invariant, if one exists."""

    contract = verifier.verify(envelope, now=now)
    if destinations.policy_version != contract.policy_version:
        raise PolicyProofError("destination policy version does not match the contract")
    checked = tuple(
        ForbiddenRoute.model_validate(rule.model_dump(mode="python", warnings="error"))
        for rule in invariants
    )
    counterexamples: list[RouteWitness] = []
    by_rank = {rank: classification for classification, rank in CLASSIFICATION_RANK.items()}
    for index, rule in enumerate(checked):
        destination = destinations.get(rule.destination)
        grants = [
            grant
            for grant in contract.grants
            if grant.action == rule.action
            and grant.resource == rule.resource
            and rule.destination in grant.destinations
        ]
        if destination is None or not grants:
            continue
        classification = Int(f"classification_{index}")
        untrusted = Bool(f"untrusted_{index}")
        solver = Solver()
        solver.set("timeout", 5000)
        solver.add(
            classification >= 0,
            classification <= 3,
            classification >= CLASSIFICATION_RANK[rule.minimum_classification],
            classification <= CLASSIFICATION_RANK[destination.max_data_classification],
            Or(
                *[
                    classification <= CLASSIFICATION_RANK[grant.max_data_classification]
                    for grant in grants
                ]
            ),
            Or(BoolVal(destination.accepts_untrusted), ~untrusted),
        )
        if rule.integrity is not None:
            solver.add(untrusted == (rule.integrity is Integrity.UNTRUSTED))
        outcome = solver.check()
        if outcome == sat:
            model = solver.model()
            counterexamples.append(
                RouteWitness(
                    action=rule.action,
                    resource=rule.resource,
                    destination=rule.destination,
                    classification=by_rank[model.eval(classification).as_long()],
                    integrity=(
                        Integrity.UNTRUSTED
                        if is_true(model.eval(untrusted, model_completion=True))
                        else Integrity.TRUSTED
                    ),
                )
            )
        elif outcome != unsat:
            raise PolicyProofError(f"solver could not prove invariant {index}")
    return PolicyProofResult(
        checked_invariants=len(checked), counterexamples=tuple(counterexamples)
    )
