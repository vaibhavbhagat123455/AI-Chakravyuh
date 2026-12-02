"""Fixed-host, credential-brokered chat request for a free OpenRouter model."""

import http.client
import json
import ssl
from datetime import timedelta
from uuid import UUID, uuid4

from ai_chakravyuh.credential_broker import CredentialLeaseError, SqliteCredentialBroker
from ai_chakravyuh.web_reference import PinnedHTTPSConnection

_HOST = "openrouter.ai"
_PATH = "/api/v1/chat/completions"
_MAX_REQUEST = 64_000
_MAX_RESPONSE = 256_000
_RESOURCE = "model:openrouter:chat-completions"


class ModelRequestError(ValueError):
    """A model request failed without disclosing credentials or prompt text."""


class OpenRouterChatClient:
    """Use one DPAPI-backed credential lease per request; never return the key."""

    def __init__(
        self,
        broker: SqliteCredentialBroker,
        *,
        task_id: UUID,
        model: str = "nvidia/nemotron-3-ultra-550b-a55b:free",
        connection_factory=None,
    ) -> None:
        valid_chars = "abcdefghijklmnopqrstuvwxyz0123456789-./_:"
        if (
            not model
            or len(model) > 100
            or any(c not in valid_chars for c in model)
            or not model.endswith(":free")
        ):
            raise ValueError("model ID must select an explicit :free variant")
        self._broker = broker
        self._task_id = task_id
        self.model = model
        self._connection_factory = connection_factory or self._connection

    @staticmethod
    def _connection():
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        return PinnedHTTPSConnection(_HOST, 443, timeout=30, context=context, ipv4_only=True)

    def complete(self, messages: list[dict], tools: list[dict]) -> dict:
        body = json.dumps(
            {
                "model": self.model,
                "messages": messages,
                "tools": tools,
                "tool_choice": "auto",
                "max_tokens": 2048,
                "reasoning": {"enabled": True},
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(body) > _MAX_REQUEST:
            raise ModelRequestError("model request exceeds size limit")
        try:
            lease = self._broker.issue_lease(
                tenant_id="local-tenant",
                task_id=self._task_id,
                invocation_id=uuid4(),
                credential_id="openrouter-inference",
                action="model.infer",
                resource=_RESOURCE,
                lifetime=timedelta(seconds=45),
            )
            key = self._broker.redeem(lease).decode("ascii")
            if not key or any(ord(c) < 33 or ord(c) > 126 for c in key):
                raise ModelRequestError("stored model credential is invalid")
        except (CredentialLeaseError, UnicodeError, ValueError) as exc:
            raise ModelRequestError("model credential is unavailable") from exc
        connection = self._connection_factory()
        try:
            connection.request(
                "POST",
                _PATH,
                body=body,
                headers={
                    "Authorization": f"Bearer {key}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                    "User-Agent": "AI-Chakravyuh/0.1 controlled-agent",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise ModelRequestError(f"model provider returned HTTP {response.status}")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise ModelRequestError("compressed model response is disabled")
            media_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                raise ModelRequestError("model response is not JSON")
            size = response.getheader("Content-Length")
            if size is not None and (not size.isdecimal() or int(size) > _MAX_RESPONSE):
                raise ModelRequestError("model response exceeds size limit")
            data = response.read(_MAX_RESPONSE + 1)
            if len(data) > _MAX_RESPONSE or (size is not None and len(data) != int(size)):
                raise ModelRequestError("model response length is invalid")
        except (OSError, http.client.HTTPException) as exc:
            raise ModelRequestError("model provider connection failed") from exc
        finally:
            key = ""
            connection.close()
        try:
            payload = json.loads(data)
            message = payload["choices"][0]["message"]
            if not isinstance(message, dict) or not isinstance(
                message.get("content"), (str, type(None))
            ):
                raise ValueError("invalid message")
            if "tool_calls" in message and not isinstance(message["tool_calls"], list):
                raise ValueError("invalid tool calls")
            return message
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ModelRequestError("model response schema is invalid") from exc
