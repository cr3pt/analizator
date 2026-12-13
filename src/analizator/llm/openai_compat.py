# FILE: src/analizator/llm/openai_compat.py
"""OpenAI-compatible chat client (Ollama, llama.cpp llama-server, LM Studio, vLLM) on stdlib.

http.client is used directly: no system proxy, no redirects, no cookies. Responses are capped
and parsed as strict JSON. The model gets no tools; the request asks for json_schema output.
"""
import hashlib
import http.client
import json
import socket
import ssl
from typing import Any

from analizator.llm.endpoint import Endpoint, check_endpoint
from analizator.llm.types import LlmError, LlmReply, Message

MAX_RESPONSE = 4 << 20
USER_AGENT = "analizator-llm"


def _no_constants(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def _loads(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_no_constants)
    except (UnicodeDecodeError, ValueError) as e:
        raise LlmError("bad_response", f"response is not JSON: {e}") from None


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to the resolved address while verifying the certificate for the named host."""

    def __init__(self, ep: Endpoint, timeout: float) -> None:
        super().__init__(ep.host, ep.port, timeout=timeout, context=ssl.create_default_context())
        self._address = ep.address

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)  # type: ignore[attr-defined]


class OpenAICompat:
    name = "openai-compatible"

    def __init__(self, endpoint: str, model: str, api_key: str | None = None,
                 reasoning_effort: str = "") -> None:
        self._ep = check_endpoint(endpoint)
        self.endpoint = self._ep.url
        self.model = model
        self._api_key = api_key
        self.reasoning_effort = reasoning_effort

    def _connection(self, timeout: float) -> http.client.HTTPConnection:
        if self._ep.scheme == "https":
            return _PinnedHTTPS(self._ep, timeout)
        return http.client.HTTPConnection(self._ep.address, self._ep.port, timeout=timeout)

    def _request(self, method: str, path: str, body: Any, timeout: float) -> tuple[int, bytes]:
        headers = {"Host": self._ep.netloc, "User-Agent": USER_AGENT,
                   "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        conn = self._connection(timeout)
        try:
            conn.request(method, self._ep.base_path + path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE + 1)
        except TimeoutError:
            raise LlmError("timeout", f"no answer from {self.endpoint} in {timeout:g} s") from None
        except (OSError, http.client.HTTPException) as e:
            raise LlmError("unreachable", f"cannot talk to {self.endpoint}: {e}") from None
        finally:
            conn.close()
        if len(raw) > MAX_RESPONSE:
            raise LlmError("too_large", f"response larger than {MAX_RESPONSE} bytes")
        return resp.status, raw

    def _check_status(self, status: int, raw: bytes) -> None:
        if 200 <= status < 300:
            return
        detail = raw[:300].decode("utf-8", "replace")
        if status == 404 and "model" in detail.lower():
            raise LlmError("model_missing", f"model {self.model!r} not available: {detail}")
        if 300 <= status < 400:
            raise LlmError("bad_response", f"HTTP {status}: redirects are not followed")
        raise LlmError("bad_response", f"HTTP {status}: {detail}")

    def models(self) -> list[str]:
        status, raw = self._request("GET", "/models", None, 30)
        self._check_status(status, raw)
        doc = _loads(raw)
        items = doc.get("data") if isinstance(doc, dict) else None
        if not isinstance(items, list):
            raise LlmError("bad_response", "/models: no 'data' list")
        return sorted(str(m["id"]) for m in items if isinstance(m, dict) and "id" in m)

    def complete(
        self,
        messages: list[Message],
        schema: dict[str, Any],
        max_tokens: int = 2048,
        timeout_s: float = 300,
    ) -> LlmReply:
        if not self.model:
            raise LlmError("model_missing", "no model set (--llm-model or llm.json)")
        body = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": 0,
            "seed": 0,
            "max_tokens": max_tokens,
            "stream": False,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "answer", "strict": True, "schema": schema},
            },
        }
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort  # Splash, vLLM, LM Studio; others ignore
        status, raw = self._request("POST", "/chat/completions", body, timeout_s)
        self._check_status(status, raw)
        return _reply(_loads(raw), raw, self.model)


def _reply(doc: Any, raw: bytes, model: str) -> LlmReply:
    try:
        choice = doc["choices"][0]
        text = choice["message"]["content"]
        if not isinstance(text, str):
            raise TypeError("content is not a string")
    except (KeyError, IndexError, TypeError) as e:
        raise LlmError("bad_response", f"unexpected completion shape: {e}") from None
    usage = doc.get("usage") if isinstance(doc.get("usage"), dict) else {}

    def _int(key: str) -> int | None:
        v = usage.get(key)
        return v if isinstance(v, int) and not isinstance(v, bool) else None

    return LlmReply(
        text=text,
        model=str(doc.get("model") or model),
        finish_reason=str(choice.get("finish_reason") or ""),
        prompt_tokens=_int("prompt_tokens"),
        completion_tokens=_int("completion_tokens"),
        raw_sha256=hashlib.sha256(raw).hexdigest(),
    )
