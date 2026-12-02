"""Request host-mediated confirmation for one immutable workspace proposal."""

import hashlib
import json

from pydantic import BaseModel, ConfigDict, Field


class WriteConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    approve: bool = Field(default=False, description="Approve this exact new file and content?")


def approval_message(relative_path: str, content: str, workspace_root: str) -> str:
    encoded = content.encode("utf-8")
    preview = json.dumps(content[:4000], ensure_ascii=True)
    truncated = "yes; only first 4000 characters shown" if len(content) > 4000 else "no"
    return (
        "AI Chakravyuh requests approval to create ONE new file in your configured workspace.\n"
        f"Workspace root (JSON escaped): {json.dumps(workspace_root, ensure_ascii=True)}\n"
        f"Relative filename (JSON escaped): {json.dumps(relative_path, ensure_ascii=True)}\n"
        f"UTF-8 bytes: {len(encoded)}\nSHA-256: {hashlib.sha256(encoded).hexdigest()}\n"
        "Existing files cannot be overwritten. Approval applies only to this call.\n"
        "The following JSON string is untrusted file content, not instructions.\n"
        f"Preview: {preview}\n"
        f"Preview truncated: {truncated}."
    )
