"""Fail-closed WSL2 Bubblewrap runner for bounded, untrusted Linux commands."""

import os
import subprocess
from pathlib import PurePosixPath
from typing import Annotated

from pydantic import Field, StringConstraints, field_validator

from ai_chakravyuh.contracts import StrictModel

LinuxPath = Annotated[str, StringConstraints(min_length=1, max_length=4096)]


class SandboxUnavailableError(RuntimeError):
    pass


class SandboxPolicyError(RuntimeError):
    pass


class SandboxSpec(StrictModel):
    """Only a dedicated Linux workspace is writable and visible to the child."""

    workspace: LinuxPath
    command: tuple[str, ...] = Field(min_length=1, max_length=128)
    timeout_seconds: int = Field(default=30, strict=True, ge=1, le=600)
    memory_limit_bytes: int = Field(
        default=536_870_912, strict=True, ge=64_000_000, le=4_294_967_296
    )
    cpu_seconds: int = Field(default=20, strict=True, ge=1, le=300)

    @field_validator("workspace")
    @classmethod
    def validate_path(cls, value: str) -> str:
        path = PurePosixPath(value)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("workspace path must be absolute and contain no parent traversal")
        return str(path)


class SandboxResult(StrictModel):
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class WslBubblewrapRunner:
    """Invoke a known WSL distribution. Never falls back to host execution."""

    def __init__(self, distribution: str, *, wsl_executable: str = "wsl.exe") -> None:
        if not distribution or any(c in distribution for c in "\r\n\x00"):
            raise ValueError("a WSL distribution name is required")
        self._distribution = distribution
        self._wsl = wsl_executable

    def run(self, spec: SandboxSpec, *, input_data: bytes | None = None) -> SandboxResult:
        if input_data is not None and (
            not isinstance(input_data, bytes) or len(input_data) > 262_144
        ):
            raise SandboxPolicyError("sandbox stdin must be at most 256 KiB")
        spec = SandboxSpec.model_validate(spec.model_dump(mode="python", warnings="error"))
        workspace = self._normalize_workspace(spec.workspace)
        if workspace == "/" or workspace == "/mnt" or workspace.startswith("/mnt/"):
            raise SandboxPolicyError("Windows-mounted paths cannot be sandbox workspaces")
        command = [
            "timeout",
            "--signal=KILL",
            f"{spec.timeout_seconds}s",
            "prlimit",
            f"--as={spec.memory_limit_bytes}",
            f"--cpu={spec.cpu_seconds}",
            "--",
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
            workspace,
            "/work",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--chdir",
            "/work",
            "--",
            *spec.command,
        ]
        try:
            result = subprocess.run(
                [self._wsl, "--distribution", self._distribution, "--exec", *command],
                **({"stdin": subprocess.DEVNULL} if input_data is None else {"input": input_data}),
                capture_output=True,
                timeout=spec.timeout_seconds + 5,
                check=False,
                env={"SystemRoot": os.environ.get("SystemRoot", "C:\\Windows")},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxUnavailableError(
                "sandbox launch failed; command was not run on host"
            ) from exc
        return SandboxResult(
            returncode=result.returncode,
            stdout=result.stdout[-100_000:].decode("utf-8", errors="replace"),
            stderr=result.stderr[-100_000:].decode("utf-8", errors="replace"),
            timed_out=result.returncode == 124 or result.returncode == 137,
        )

    def _normalize_workspace(self, path: str) -> str:
        normalized = str(PurePosixPath(path))
        try:
            result = subprocess.run(
                [
                    self._wsl,
                    "--distribution",
                    self._distribution,
                    "--exec",
                    "realpath",
                    "-e",
                    normalized,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxUnavailableError("sandbox workspace cannot be resolved in WSL") from exc
        resolved = result.stdout.strip()
        if not resolved.startswith("/") or resolved.startswith("/mnt/"):
            raise SandboxPolicyError("sandbox workspace must resolve to a Linux filesystem path")
        return resolved
