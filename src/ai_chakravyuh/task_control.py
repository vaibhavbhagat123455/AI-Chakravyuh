"""Local operator inspection and irreversible revocation of existing gateway tasks."""

import argparse
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from ai_chakravyuh.audit import AuditEvent, AuditLedger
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


def revoke_task(state_dir: Path, task_id: UUID) -> dict:
    """Deny future reservations even if later audit recording fails. No restore operation."""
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
                reason="operator_task_revoked",
                policy_version=contract.policy_version,
                request_digest=hashlib.sha256(f"operator:revoke:{task_id}".encode()).hexdigest(),
            )
        )
    except Exception:
        audit_result = "failed; revocation remains enforced"
    return {
        "task_id": str(task_id),
        "revoked": True,
        "audit": audit_result,
        "effect": "Future reservations blocked; already reserved work may finish",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect or revoke local gateway tasks")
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
    args = parser.parse_args()
    try:
        result = (
            list_tasks(args.state_dir)
            if args.operation == "list"
            else revoke_task(args.state_dir, args.task_id)
        )
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, sqlite3.Error):
        print("Task control failed. Check the state directory, database integrity and task ID.")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
