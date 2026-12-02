"""Default-deny Codex PreToolUse policy hook with redacted, hash-chained audit."""

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import NAMESPACE_URL, uuid4, uuid5

from pydantic import Field, field_validator, model_validator

from ai_chakravyuh.audit import AuditEvent, AuditLedger
from ai_chakravyuh.contracts import StrictModel

_MAX_HOOK_BYTES = 1024 * 1024
_MAX_POLICY_BYTES = 64 * 1024
_TOOL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$")


class CodexToolPolicy(StrictModel):
    """Exact Codex tool names approved by the local operator."""

    schema_version: Literal[1] = 1
    policy_version: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    gateway_tool_prefix: str = Field(pattern=r"^mcp__[A-Za-z0-9_.-]+__$")
    allowed_tool_names: tuple[str, ...] = Field(max_length=256)

    @field_validator("allowed_tool_names")
    @classmethod
    def exact_unique_tool_names(cls, names: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(names)) != len(names) or any(not _TOOL_NAME.fullmatch(n) for n in names):
            raise ValueError("allowed tool names must be unique exact names")
        return names

    @model_validator(mode="after")
    def only_allow_gateway_tools(self) -> "CodexToolPolicy":
        prefix = self.gateway_tool_prefix
        outside_gateway = [name for name in self.allowed_tool_names if not name.startswith(prefix)]
        if outside_gateway:
            raise ValueError(
                "only exact MCP tools from the configured Chakravyuh gateway are allowed"
            )
        return self


class CodexPreToolUse(StrictModel):
    """Documented local hook envelope; metadata never grants tool permissions."""

    hook_event_name: Literal["PreToolUse"]
    session_id: str = Field(min_length=1, max_length=256)
    transcript_path: str | None = Field(default=None, max_length=32768)
    cwd: str | None = Field(default=None, max_length=32768)
    model: str | None = Field(default=None, max_length=256)
    turn_id: str | None = Field(default=None, max_length=256)
    permission_mode: (
        Literal["default", "acceptEdits", "plan", "dontAsk", "bypassPermissions"] | None
    ) = None
    tool_use_id: str | None = Field(default=None, max_length=256)
    tool_name: str = Field(min_length=1, max_length=256, pattern=_TOOL_NAME.pattern)
    tool_input: Any = Field(...)


def default_state_dir() -> Path:
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "AI-Chakravyuh"
    if os.environ.get("XDG_STATE_HOME"):
        return Path(os.environ["XDG_STATE_HOME"]) / "ai-chakravyuh"
    return Path.home() / ".local" / "state" / "ai-chakravyuh"


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _load_policy(path: Path) -> CodexToolPolicy:
    info = path.lstat()
    if not path.is_file() or path.is_symlink() or info.st_size > _MAX_POLICY_BYTES:
        raise ValueError("policy must be a regular file no larger than 64 KiB")
    payload = path.read_bytes()
    json.loads(payload, object_pairs_hook=_strict_json_object)
    return CodexToolPolicy.model_validate_json(payload, strict=True)


def _decision(reason: str) -> dict[str, object]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _append_audit(
    audit_path: Path,
    request: CodexPreToolUse | None,
    raw_payload: bytes,
    reason: str,
    policy_version: str,
) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    ledger = AuditLedger(audit_path)
    ledger.initialize()
    session = request.session_id if request else "invalid-hook-session"
    task_id = uuid5(NAMESPACE_URL, f"ai-chakravyuh:codex-session:{session}")
    invocation = request.tool_use_id if request and request.tool_use_id else str(uuid4())
    invocation_id = uuid5(task_id, invocation)
    if request:
        digest_source = json.dumps(
            {"tool_name": request.tool_name, "tool_input": request.tool_input},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    else:
        digest_source = raw_payload
    ledger.append(
        AuditEvent(
            task_id=task_id,
            invocation_id=invocation_id,
            occurred_at=datetime.now(timezone.utc),
            kind="decision",
            reason=reason,
            request_digest=hashlib.sha256(digest_source).hexdigest(),
            policy_version=policy_version,
        )
    )


def evaluate_pre_tool_use(
    payload: bytes, *, policy_path: Path, audit_path: Path
) -> dict[str, object] | None:
    """Return a Codex denial object, or None to let an exact allowed tool proceed."""
    if not isinstance(payload, bytes) or not payload or len(payload) > _MAX_HOOK_BYTES:
        return _decision("AI Chakravyuh denied the call: invalid or oversized hook input.")

    request: CodexPreToolUse | None = None
    policy_version = "codex-v1"
    reason = "codex_hook_payload_invalid"
    denial = _decision("AI Chakravyuh denied the call: invalid hook input.")
    try:
        json.loads(payload, object_pairs_hook=_strict_json_object)
        request = CodexPreToolUse.model_validate_json(payload, strict=True)
    except Exception:
        pass
    else:
        try:
            policy = _load_policy(policy_path)
        except Exception:
            reason = "codex_hook_policy_invalid"
            denial = _decision(
                "AI Chakravyuh denied the call: the policy file is missing or invalid."
            )
        else:
            policy_version = policy.policy_version
            allowed = request.tool_name in policy.allowed_tool_names
            verdict = "allowed" if allowed else "blocked"
            reason = f"codex_tool_{verdict}_{request.tool_name}"[:128]
            denial = (
                None
                if allowed
                else _decision(f"AI Chakravyuh policy blocked tool '{request.tool_name}'.")
            )

    try:
        _append_audit(audit_path, request, payload, reason, policy_version)
    except Exception:
        return _decision("AI Chakravyuh denied the call: the policy audit could not be recorded.")
    return denial


def main() -> int:
    """Codex hook command entry point; emit protocol JSON and never log raw input."""
    try:
        payload = sys.stdin.buffer.read(_MAX_HOOK_BYTES + 1)
        state_dir = default_state_dir()
        policy_path = Path(
            os.environ.get("AI_CHAKRAVYUH_CODEX_POLICY", state_dir / "codex-tool-policy.json")
        )
        audit_path = Path(
            os.environ.get("AI_CHAKRAVYUH_CODEX_AUDIT", state_dir / "codex-tool-audit.sqlite3")
        )
        response = evaluate_pre_tool_use(payload, policy_path=policy_path, audit_path=audit_path)
    except Exception:
        response = _decision("AI Chakravyuh denied the call: the policy hook failed closed.")
    if response is not None:
        reason = response["hookSpecificOutput"]["permissionDecisionReason"]
        try:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
        except OSError:
            pass
        try:
            sys.stderr.write(reason + "\n")
        except OSError:
            pass
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
