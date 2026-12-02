"""Open a persistent credential broker with Windows current-user protected keys."""

import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ai_chakravyuh.credential_broker import SqliteCredentialBroker
from ai_chakravyuh.windows_key_protection import WindowsDpapiKeyStore


def open_windows_broker(state_dir: Path, *, create: bool = False) -> SqliteCredentialBroker:
    """Never replace a missing key for an existing vault. No plaintext key files."""
    if os.name != "nt":
        raise OSError("Protected credential storage requires Windows DPAPI.")
    state_dir = state_dir.resolve()
    if create:
        state_dir.mkdir(parents=True, exist_ok=True)
    elif not state_dir.is_dir():
        raise ValueError("Credential vault is not initialized.")
    database = state_dir / "credentials.sqlite3"
    key_file = state_dir / "credential-master.dpapi"
    store = WindowsDpapiKeyStore(key_file, "credential-broker-master-v1")
    # Existing data must never be silently paired with a newly generated key.
    if database.exists() or not create:
        if not database.is_file():
            raise ValueError("Credential vault database is missing or not a file.")
        master = store.load_existing()
    else:
        master = store.load_or_create()
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=None,
        info=b"AI-CHAKRAVYUH-CREDENTIAL-BROKER-KEYS-V1",
    ).derive(master)
    broker = SqliteCredentialBroker(database, material[:32], material[32:])
    if create:
        broker.initialize()
    return broker
