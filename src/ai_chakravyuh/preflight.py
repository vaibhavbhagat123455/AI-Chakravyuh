"""Bounded, single-use preflight for the create-only workspace adapter."""

import hashlib
import threading
import time
from dataclasses import dataclass

from ai_chakravyuh.workspace import LocalWorkspaceFileAdapter, WorkspaceWriteError


@dataclass(frozen=True)
class FilePreflight:
    state_sha256: str
    expires_at: float


class PreflightFileAdapter:
    """Keep approval state in the trusted server; never accept an agent-supplied state."""

    def __init__(self, adapter: LocalWorkspaceFileAdapter, *, ttl_seconds: int = 120):
        if not 1 <= ttl_seconds <= 120:
            raise ValueError("preflight lifetime must be 1 to 120 seconds")
        self._adapter = adapter
        self._ttl = ttl_seconds
        self._pending: dict[str, FilePreflight] = {}
        self._lock = threading.RLock()

    def stage(self, payload: bytes) -> FilePreflight:
        """Capture a proposal once; a duplicate cannot replace its pending state."""
        with self._lock:
            now = time.monotonic()
            key = hashlib.sha256(payload).hexdigest()
            if key in self._pending:
                # Modern MCP reruns resolvers when resuming an encrypted continuation.
                # Reuse the original state and expiry; never refresh either on resume.
                return self._pending[key]
            self._pending = {k: v for k, v in self._pending.items() if v.expires_at > now}
            if len(self._pending) >= 100:
                raise WorkspaceWriteError("pending preflight limit reached")
            proposal = FilePreflight(self._adapter.preflight_state(payload), now + self._ttl)
            self._pending[key] = proposal
            return proposal

    def discard(self, payload: bytes) -> None:
        with self._lock:
            self._pending.pop(hashlib.sha256(payload).hexdigest(), None)

    def execute(self, payload: bytes) -> str:
        with self._lock:
            proposal = self._pending.pop(hashlib.sha256(payload).hexdigest(), None)
            if proposal is None or time.monotonic() >= proposal.expires_at:
                raise WorkspaceWriteError("preflight missing, expired or already consumed")
            if self._adapter.preflight_state(payload) != proposal.state_sha256:
                raise WorkspaceWriteError("preflight state changed; request a fresh approval")
            # The adapter repeats path checks and uses exclusive creation. This does not
            # eliminate ancestor-swap races against a malicious same-user host process.
            return self._adapter.execute(payload)
