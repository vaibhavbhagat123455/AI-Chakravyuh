"""Fixed, read-only private GitHub README metadata adapter."""

import base64
import hashlib
import http.client
import json
import socket
import ssl
import threading
from datetime import timedelta
from uuid import UUID, uuid4

from ai_chakravyuh.credential_broker import CredentialLeaseError, SqliteCredentialBroker
from ai_chakravyuh.forensics import _unique_object
from ai_chakravyuh.gateway import AdapterOutput
from ai_chakravyuh.web_reference import PinnedHTTPSConnection, WebReferenceError

_RESOURCE = "github:vaibhavbhagat123455/AI-Chakravyuh:README.md"
_PATH = "/repos/vaibhavbhagat123455/AI-Chakravyuh/contents/README.md"
_MAX_JSON = 400_000
_MAX_FILE = 262_144


class GitHubReadError(ValueError):
    pass


class GitHubReadmeAdapter:
    """Return digest and size only; keep token and private text inside the adapter."""

    def __init__(
        self,
        broker: SqliteCredentialBroker,
        task_id: UUID,
        credential_id: str,
        *,
        connection_factory=None,
    ):
        self._broker = broker
        self._task_id = task_id
        self._credential_id = credential_id
        self._connection_factory = connection_factory or self._default_connection

    @staticmethod
    def _default_connection():
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        return PinnedHTTPSConnection(
            "api.github.com", 443, timeout=10, context=context, ipv4_only=True
        )

    def execute(self, payload: bytes) -> AdapterOutput:
        if payload != b"":
            raise GitHubReadError("GitHub read accepts no agent-controlled request bytes")
        try:
            lease = self._broker.issue_lease(
                tenant_id="local-tenant",
                task_id=self._task_id,
                invocation_id=uuid4(),
                credential_id=self._credential_id,
                action="github.read",
                resource=_RESOURCE,
                lifetime=timedelta(seconds=30),
            )
            token = self._broker.redeem(lease).decode("ascii")
            if not token or any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in token):
                raise GitHubReadError("stored GitHub token is invalid")
        except (CredentialLeaseError, UnicodeError) as exc:
            raise GitHubReadError("GitHub credential is unavailable for this exact scope") from exc
        connection = self._connection_factory()
        timed_out = threading.Event()

        def interrupt():
            timed_out.set()
            sock = getattr(connection, "sock", None)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        deadline = threading.Timer(30, interrupt)
        deadline.daemon = True
        try:
            connection.connect()
            deadline.start()
            connection.request(
                "GET",
                _PATH,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2026-03-10",
                    "User-Agent": "AI-Chakravyuh/0.1 fixed-repository-reader",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise GitHubReadError("GitHub read failed; check repository access")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise GitHubReadError("compressed GitHub responses are disabled")
            if (
                response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
                != "application/json"
            ):
                raise GitHubReadError("GitHub response is not JSON")
            size_header = response.getheader("Content-Length")
            if size_header is not None and (
                not size_header.isdecimal() or int(size_header) > _MAX_JSON
            ):
                raise GitHubReadError("GitHub response exceeds size limit")
            raw = response.read(_MAX_JSON + 1)
            if (
                timed_out.is_set()
                or len(raw) > _MAX_JSON
                or (size_header is not None and len(raw) != int(size_header))
            ):
                raise GitHubReadError("GitHub response length is invalid")
        except (OSError, http.client.HTTPException, WebReferenceError) as exc:
            raise GitHubReadError("GitHub connection failed") from exc
        finally:
            deadline.cancel()
            connection.close()
            token = ""
        try:
            item = json.loads(raw, object_pairs_hook=_unique_object)
            if (
                not isinstance(item, dict)
                or item.get("type") != "file"
                or item.get("path") != "README.md"
                or item.get("name") != "README.md"
                or item.get("encoding") != "base64"
            ):
                raise ValueError("not the fixed README file")
            if not isinstance(item.get("content"), str):
                raise ValueError("missing file content")
            data = base64.b64decode("".join(item["content"].splitlines()), validate=True)
            if len(data) > _MAX_FILE or item.get("size") != len(data):
                raise ValueError("file size differs from declared size")
            blob = b"blob " + str(len(data)).encode() + b"\x00" + data
            if item.get("sha") != hashlib.sha1(blob).hexdigest():
                raise ValueError("Git blob digest mismatch")
        except (ValueError, TypeError, KeyError) as exc:
            raise GitHubReadError("GitHub README response failed validation") from exc
        digest = hashlib.sha256(data).hexdigest()
        return AdapterOutput(
            receipt=f"github-read:bytes={len(data)}:sha256={digest}",
            output={
                "repository": "vaibhavbhagat123455/AI-Chakravyuh",
                "path": "README.md",
                "bytes": len(data),
                "sha256": digest,
                "github_blob_sha1": item["sha"],
                "raw_content_returned": False,
            },
        )
