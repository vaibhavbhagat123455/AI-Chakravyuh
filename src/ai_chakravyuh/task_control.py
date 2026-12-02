"""Local operator inspection and irreversible revocation of existing gateway tasks."""

import argparse
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from ai_chakravyuh.anomaly import detect_denial_burst
from ai_chakravyuh.audit import AuditEvent, AuditIntegrityError, AuditLedger
from ai_chakravyuh.contracts import TaskContract
from ai_chakravyuh.signing import SignedTaskContract


def list_tasks(state_dir: Path) -> list[dict]:
    """Stored metadata only; ephemeral signing keys cannot be checked by this process."""
    contracts = (state_dir / "contracts.sqlite3").resolve().as_uri() + "?mode=ro"
    budget = (state_dir / "budget.sqlite3").resolve().as_uri() + "?mode=ro"
    now = datetime.now(timezone.utc)
    with (
        closing(sqlite3.connect(contracts, uri=True)) as tasks,
        closing(sqlite3.connect(budget, uri=True)) as actions,
    ):
        rows = tasks.execute(
            "SELECT task_id, envelope_json FROM task_contracts ORDER BY rowid DESC LIMIT 100"
        ).fetchall()
        result = []
        for task_id, raw in rows:
            envelope = SignedTaskContract.model_validate_json(raw)
            contract = envelope.contract
            if str(contract.task_id) != task_id:
                raise ValueError("stored task identity mismatch")
            used = actions.execute(
                "SELECT COUNT(*) FROM action_reservations WHERE task_id = ?", (task_id,)
            ).fetchone()[0]
            revoked = (
                actions.execute(
                    "SELECT 1 FROM task_revocations WHERE task_id = ?", (task_id,)
                ).fetchone()
                is not None
            )
            result.append(
                {
                    "task_id": task_id,
                    "expires_at": contract.expires_at.isoformat(),
                    "expired": now >= contract.expires_at,
                    "revoked": revoked,
                    "used_actions": used,
                    "max_actions": contract.max_actions,
                    "signature_verified": False,
                }
            )
    return result


def _load_contract(state_dir: Path, task_id: UUID) -> TaskContract:
    task_id = UUID(str(task_id))
    uri = (state_dir / "contracts.sqlite3").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        row = connection.execute(
            "SELECT envelope_json FROM task_contracts WHERE task_id = ?", (str(task_id),)
        ).fetchone()
    if row is None:
        raise ValueError("task does not exist in this state directory")
    contract = SignedTaskContract.model_validate_json(row[0]).contract
    if contract.task_id != task_id:
        raise ValueError("stored task identity mismatch")
    return contract


def revoke_task(
    state_dir: Path,
    task_id: UUID,
    *,
    reason: Literal["operator_task_revoked", "operator_denial_burst_contained"] = (
        "operator_task_revoked"
    ),
) -> dict:
    """Deny future reservations even if later audit recording fails. No restore operation."""
    contract = _load_contract(state_dir, task_id)
    task_id = contract.task_id
    now = datetime.now(timezone.utc)
    budget_uri = (state_dir / "budget.sqlite3").resolve().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(budget_uri, uri=True, timeout=5)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "INSERT OR IGNORE INTO task_revocations (task_id, revoked_at) VALUES (?, ?)",
            (str(task_id), now.isoformat()),
        )
        connection.commit()
    audit_result = "recorded"
    try:
        AuditLedger(state_dir / "audit.sqlite3").append(
            AuditEvent(
                task_id=task_id,
                invocation_id=uuid4(),
                occurred_at=now,
                kind="incident",
                reason=reason,
                policy_version=contract.policy_version,
                request_digest=hashlib.sha256(
                    f"operator:revoke:{reason}:{task_id}".encode()
                ).hexdigest(),
            )
        )
    except Exception:
        audit_result = "failed; revocation remains enforced"
    return {
        "task_id": str(task_id),
        "revoked": True,
        "audit": audit_result,
        "reason": reason,
        "effect": "Future reservations blocked; already reserved work may finish",
    }


def contain_denial_burst(state_dir: Path, task_id: UUID, *, now: datetime | None = None) -> dict:
    """Operator-only review of verified task history before a conditional revocation."""
    contract = _load_contract(state_dir, task_id)
    checked_at = now or datetime.now(timezone.utc)
    sequence, head, events = AuditLedger(
        state_dir / "audit.sqlite3", read_only=True
    ).recent_snapshot(1000, task_id=contract.task_id)
    finding = detect_denial_burst(events, contract.task_id, now=checked_at)
    result = {
        "task_id": str(contract.task_id),
        "audit_integrity": "verified",
        "reviewed_event_count": sequence,
        "reviewed_head_sha256": head,
        "burst_detected": finding is not None,
        "distinct_denials": len(finding.invocation_ids) if finding else 0,
        "window_seconds": 300,
    }
    budget_uri = (state_dir / "budget.sqlite3").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(budget_uri, uri=True)) as connection:
        already_revoked = (
            connection.execute(
                "SELECT 1 FROM task_revocations WHERE task_id = ?",
                (str(contract.task_id),),
            ).fetchone()
            is not None
        )
    if already_revoked:
        return {**result, "revoked": True, "effect": "Task was already revoked"}
    if finding is None:
        return {**result, "revoked": False, "effect": "No task change"}
    revoked = revoke_task(state_dir, contract.task_id, reason="operator_denial_burst_contained")
    return {**result, **revoked}


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect or contain local gateway tasks")
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path(os.environ.get("LOCALAPPDATA", Path.home()))
        / "AI-Chakravyuh"
        / "workspace-state",
    )
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("list")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("--task-id", type=UUID, required=True)
    contain = commands.add_parser("contain")
    contain.add_argument("--task-id", type=UUID, required=True)
    args = parser.parse_args()
    try:
        if args.operation == "list":
            result = list_tasks(args.state_dir)
        elif args.operation == "revoke":
            result = revoke_task(args.state_dir, args.task_id)
        else:
            result = contain_denial_burst(args.state_dir, args.task_id)
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, sqlite3.Error, AuditIntegrityError):
        print("Task control failed. Check the state directory, database integrity and task ID.")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
