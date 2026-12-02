"""Local operator provisioning; secrets never travel through MCP or command arguments."""

import argparse
import getpass
import json
import os
import sqlite3
import sys
import warnings
from contextlib import closing
from pathlib import Path

from ai_chakravyuh.credential_broker import CredentialScope
from ai_chakravyuh.protected_credentials import open_windows_broker


def vault_status(state_dir: Path) -> dict:
    # Load the DPAPI key to establish that this user's vault can be opened.
    open_windows_broker(state_dir)
    uri = (state_dir / "credentials.sqlite3").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        total, active = connection.execute(
            "SELECT COUNT(*), COALESCE(SUM(revoked = 0), 0) FROM credentials"
        ).fetchone()
        leases, consumed = connection.execute(
            "SELECT COUNT(*), COALESCE(SUM(consumed = 1), 0) FROM leases"
        ).fetchone()
    return {
        "key_protection": "windows-current-user-dpapi",
        "credentials": total,
        "active_credentials": active,
        "leases": leases,
        "consumed_leases": consumed,
        "provider_connection": "not configured",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage local protected credential storage")
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path(os.environ.get("LOCALAPPDATA", Path.home()))
        / "AI-Chakravyuh"
        / "credential-vault",
    )
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("init")
    commands.add_parser("status")
    provision = commands.add_parser("store")
    for name in ("credential-id", "tenant-id", "action", "resource"):
        provision.add_argument("--" + name, required=True)
    revoke = commands.add_parser("revoke")
    revoke.add_argument("--credential-id", required=True)
    args = parser.parse_args()
    try:
        if args.operation == "init":
            open_windows_broker(args.state_dir, create=True)
            result = vault_status(args.state_dir)
        elif args.operation == "status":
            result = vault_status(args.state_dir)
        elif args.operation == "store":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise ValueError("Provisioning requires your interactive terminal.")
            scope = CredentialScope(
                credential_id=args.credential_id,
                tenant_id=args.tenant_id,
                action=args.action,
                resource=args.resource,
            )
            broker = open_windows_broker(args.state_dir)
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                secret = getpass.getpass("Credential (hidden; never paste into chat): ").encode(
                    "utf-8"
                )
            broker.store(**scope.model_dump(), secret=secret)
            result = {"stored": True, "secret_returned": False}
        else:
            broker = open_windows_broker(args.state_dir)
            broker.revoke_credential(args.credential_id)
            result = {"local_revocation_applied": True, "provider_revocation": "not performed"}
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, sqlite3.Error, getpass.GetPassWarning):
        # Do not echo exceptions that could include a credential or account identifier.
        print(
            "Credential operation failed. Check initialization, scope, duplicate IDs "
            "and key access."
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
