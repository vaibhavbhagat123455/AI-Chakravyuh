"""Inspect bounded real text with a fixed program inside the WSL sandbox."""

import hashlib
import json

from ai_chakravyuh.gateway import AdapterOutput
from ai_chakravyuh.sandbox import SandboxPolicyError, SandboxSpec, WslBubblewrapRunner

# No input interpolation into code or command arguments. Text enters only on stdin.
INSPECT_PROGRAM = """
import hashlib, json, os, sys
data = sys.stdin.buffer.read(262145)
if len(data) > 262144:
    raise ValueError('input too large')
text = data.decode('utf-8', errors='strict')
print(json.dumps({'bytes': len(data), 'characters': len(text),
                  'lines': len(text.splitlines()), 'words': len(text.split()),
                  'sha256': hashlib.sha256(data).hexdigest(),
                  'windows_mount_visible': os.path.exists('/mnt/c')}))
"""


class DocumentInspectionAdapter:
    def __init__(self, distribution: str, linux_workspace: str):
        self._runner = WslBubblewrapRunner(distribution)
        self._spec = SandboxSpec(
            workspace=linux_workspace,
            command=("/usr/bin/python3", "-I", "-c", INSPECT_PROGRAM),
            timeout_seconds=15,
            cpu_seconds=5,
        )

    def execute(self, payload: bytes) -> AdapterOutput:
        if len(payload) > 262_144:
            raise SandboxPolicyError("document exceeds 256 KiB")
        payload.decode("utf-8", errors="strict")
        result = self._runner.run(self._spec, input_data=payload)
        if result.returncode != 0 or result.timed_out:
            raise SandboxPolicyError("sandbox inspection failed; no host fallback")
        try:
            data = json.loads(result.stdout)
            expected = {"bytes", "characters", "lines", "words", "sha256", "windows_mount_visible"}
            if set(data) != expected:
                raise ValueError("unexpected output")
            if (
                data["sha256"] != hashlib.sha256(payload).hexdigest()
                or data["bytes"] != len(payload)
                or data["windows_mount_visible"] is not False
                or any(
                    type(data[k]) is not int or data[k] < 0
                    for k in ("bytes", "characters", "lines", "words")
                )
            ):
                raise ValueError("invalid output")
        except (ValueError, TypeError, KeyError) as exc:
            raise SandboxPolicyError("sandbox inspection output rejected") from exc
        return AdapterOutput(
            receipt=f"inspected:sha256={data['sha256']}",
            output={
                **data,
                "execution": "wsl-bubblewrap-fixed-program",
                "network": "separate network namespace",
                "raw_content_returned": False,
            },
        )
