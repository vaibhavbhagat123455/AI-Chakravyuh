"""Bounded adapter for creating new files inside an operator-selected workspace."""

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from ai_chakravyuh.gateway import GatewayConfigurationError


class WorkspaceWriteError(ValueError):
    """A workspace file request is malformed or outside the configured scope."""


class LocalWorkspaceFileAdapter:
    """Create one new UTF-8 file under a fixed directory; never replace a file."""

    def __init__(self, root: Path, *, max_bytes: int = 262_144) -> None:
        try:
            resolved = root.resolve(strict=True)
        except OSError as exc:
            raise GatewayConfigurationError("workspace root must already exist") from exc
        if not resolved.is_dir():
            raise GatewayConfigurationError("workspace root must be a directory")
        if not 1 <= max_bytes <= 1_000_000:
            raise GatewayConfigurationError("workspace file limit must be between 1 byte and 1 MiB")
        self._root = resolved
        self._root_identity = (resolved.stat().st_dev, resolved.stat().st_ino)
        self._max_bytes = max_bytes

    def prepare(self, payload: bytes) -> tuple[Path, bytes]:
        """Validate without writing; execution repeats validation after approval."""

        try:
            request: Any = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WorkspaceWriteError("payload must be valid UTF-8 JSON") from exc
        if not isinstance(request, dict) or set(request) != {"relative_path", "content"}:
            raise WorkspaceWriteError("payload must contain only relative_path and content")
        relative_path = request["relative_path"]
        content = request["content"]
        if not isinstance(relative_path, str) or not isinstance(content, str):
            raise WorkspaceWriteError("relative_path and content must be strings")
        if not relative_path or relative_path.startswith(("/", "\\")) or "\\" in relative_path:
            raise WorkspaceWriteError("path must be a non-empty relative POSIX path")
        parts = relative_path.split("/")
        reserved = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
        reserved.update(
            f"{prefix}{number}" for prefix in ("COM", "LPT") for number in "123456789¹²³"
        )
        if any(
            part in {"", ".", ".."}
            or any(ord(char) < 32 or char in ':<>"|?*' for char in part)
            or part.endswith((".", " "))
            or part.split(".")[0].upper() in reserved
            for part in parts
        ):
            raise WorkspaceWriteError("path contains an invalid component")

        target = self._root.joinpath(*parts)
        cursor = self._root
        root_stat = cursor.lstat()
        if (root_stat.st_dev, root_stat.st_ino) != self._root_identity:
            raise WorkspaceWriteError("workspace root changed since configuration")
        if self._is_link(cursor):
            raise WorkspaceWriteError("symbolic-link paths are not allowed")
        for part in parts[:-1]:
            cursor = cursor / part
            if self._is_link(cursor):
                raise WorkspaceWriteError("symbolic-link paths are not allowed")
            if not cursor.is_dir():
                raise WorkspaceWriteError("parent directories must already exist")
        if self._is_link(target):
            raise WorkspaceWriteError("symbolic-link paths are not allowed")
        try:
            target.resolve(strict=False).relative_to(self._root)
        except (OSError, ValueError) as exc:
            raise WorkspaceWriteError("path resolves outside the configured workspace") from exc

        try:
            encoded = content.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise WorkspaceWriteError("content must be valid UTF-8 text") from exc
        if len(encoded) > self._max_bytes:
            raise WorkspaceWriteError("content exceeds the configured file size limit")

        if target.exists():
            raise WorkspaceWriteError("target already exists; overwrite is disabled")
        return target, encoded

    def execute(self, payload: bytes) -> str:
        """Create a new file and return path, size and SHA-256 metadata."""

        target, encoded = self.prepare(payload)
        relative_path = target.relative_to(self._root).as_posix()

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        try:
            file_descriptor = os.open(target, flags, 0o600)
        except FileExistsError as exc:
            raise WorkspaceWriteError("target already exists; overwrite is disabled") from exc
        except OSError as exc:
            raise WorkspaceWriteError("workspace file could not be created") from exc
        try:
            with os.fdopen(file_descriptor, "wb") as output:
                output.write(encoded)
                output.flush()
                os.fsync(output.fileno())
        except OSError as exc:
            raise WorkspaceWriteError(
                "workspace file write failed; a partial file may remain"
            ) from exc

        digest = hashlib.sha256(encoded).hexdigest()
        return f"created:{relative_path}:bytes={len(encoded)}:sha256={digest}"

    def preflight_state(self, payload: bytes) -> str:
        """Fingerprint the exact proposal and existing parent identities without a write."""
        target, _ = self.prepare(payload)
        parents = []
        cursor = target.parent
        while True:
            metadata = cursor.lstat()
            parents.append((metadata.st_dev, metadata.st_ino, metadata.st_mode))
            if cursor == self._root:
                break
            cursor = cursor.parent
        state = json.dumps(
            {"payload_sha256": hashlib.sha256(payload).hexdigest(), "parents": parents},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return hashlib.sha256(state).hexdigest()

    @staticmethod
    def _is_link(path: Path) -> bool:
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            return False
        return stat.S_ISLNK(metadata.st_mode) or bool(
            getattr(metadata, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
