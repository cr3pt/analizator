# FILE: tests/test_llm_client.py
"""T-045a: loopback-only OpenAI-compatible client against a local fake server."""
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from analizator.llm import config, endpoint
from analizator.llm.openai_compat import MAX_RESPONSE, OpenAICompat
from analizator.llm.provider import LlmProvider
from analizator.llm.types import LlmError, Message

SCHEMA = {"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"]}


class Fake(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, bytes, dict[str, str]]] = {}
    seen: list[dict[str, Any]] = []

    def _send(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        Fake.seen.append({"path": self.path, "headers": dict(self.headers),
                          "body": json.loads(body) if body else None})
        status, payload, headers = Fake.routes.get(self.path, (404, b'{"error":"nope"}', {}))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _send

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    Fake.routes, Fake.seen = {}, []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://localhost:{srv.server_address[1]}/v1"
    srv.shutdown()
    srv.server_close()


def completion(content: str, model: str = "m1") -> bytes:
    return json.dumps({"model": model, "choices": [{"message": {"content": content},
                       "finish_reason": "stop"}],
                       "usage": {"prompt_tokens": 7, "completion_tokens": 3}}).encode()


def test_complete_sends_schema_no_tools(server: str) -> None:
    Fake.routes["/v1/chat/completions"] = (200, completion('{"answer":"ok"}'), {})
    p = OpenAICompat(server, "m1")
    assert isinstance(p, LlmProvider)
    r = p.complete([Message("system", "s"), Message("user", "u")], SCHEMA, max_tokens=64)
    assert (r.text, r.model, r.finish_reason, r.prompt_tokens) == ('{"answer":"ok"}', "m1", "stop", 7)
    req = Fake.seen[0]["body"]
    assert req["temperature"] == 0 and req["stream"] is False and "tools" not in req
    assert req["response_format"]["json_schema"]["schema"] == SCHEMA
    assert Fake.seen[0]["headers"]["Host"].startswith("localhost:")


def test_models(server: str) -> None:
    Fake.routes["/v1/models"] = (200, b'{"data":[{"id":"b"},{"id":"a"},{"x":1}]}', {})
    assert OpenAICompat(server, "").models() == ["a", "b"]


def test_ignores_system_proxy(server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(var, "http://203.0.113.1:9")
    Fake.routes["/v1/models"] = (200, b'{"data":[]}', {})
    assert OpenAICompat(server, "").models() == []


@pytest.mark.parametrize(("status", "body", "headers", "kind"), [
    (302, b"", {"Location": "http://203.0.113.5/v1/models"}, "bad_response"),
    (404, b'{"error":"model \\"x\\" not found"}', {}, "model_missing"),
    (200, b"not json", {}, "bad_response"),
    (200, b'{"choices":[]}', {}, "bad_response"),
    (200, b'{"choices":[{"message":{"content":NaN}}]}', {}, "bad_response"),
    (500, b"boom", {}, "bad_response"),
])
def test_errors(server: str, status: int, body: bytes, headers: dict[str, str], kind: str) -> None:
    Fake.routes["/v1/chat/completions"] = (status, body, headers)
    with pytest.raises(LlmError) as e:
        OpenAICompat(server, "x").complete([Message("user", "q")], SCHEMA)
    assert e.value.kind == kind
    assert len(Fake.seen) == 1  # redirect not followed


def test_too_large(server: str) -> None:
    Fake.routes["/v1/chat/completions"] = (200, b" " * (MAX_RESPONSE + 10), {})
    with pytest.raises(LlmError) as e:
        OpenAICompat(server, "x").complete([Message("user", "q")], SCHEMA)
    assert e.value.kind == "too_large"


def test_unreachable() -> None:
    with pytest.raises(LlmError) as e:
        OpenAICompat("http://127.0.0.1:1/v1", "x").models()
    assert e.value.kind == "unreachable"


def test_no_model() -> None:
    with pytest.raises(LlmError) as e:
        OpenAICompat("http://127.0.0.1:1/v1", "").complete([], SCHEMA)
    assert e.value.kind == "model_missing"


@pytest.mark.parametrize("url", [
    "http://10.0.0.5:11434/v1", "http://192.168.1.2/v1", "https://8.8.8.8/v1",
    "ftp://127.0.0.1/v1", "file:///etc/passwd", "http://user:pw@127.0.0.1/v1",
    "http://127.0.0.1/v1?x=1", "http:///v1", "http://127.0.0.1:99999/v1",
])
def test_refused_endpoints(url: str) -> None:
    with pytest.raises(LlmError) as e:
        endpoint.check_endpoint(url)
    assert e.value.kind == "refused_endpoint"


def test_name_resolving_off_host_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(endpoint, "_resolve", lambda h, p: ["127.0.0.1", "93.184.216.34"])
    with pytest.raises(LlmError, match="not loopback"):
        endpoint.check_endpoint("http://llm.example/v1")


def test_connects_to_checked_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(endpoint, "_resolve", lambda h, p: ["::1", "127.0.0.2"])
    ep = endpoint.check_endpoint("http://my-llm.local:8080/v1/")
    assert (ep.address, ep.port, ep.base_path, ep.url) == (
        "127.0.0.2", 8080, "/v1", "http://my-llm.local:8080/v1")


def test_ipv6_loopback() -> None:
    ep = endpoint.check_endpoint("http://[::1]:8080/v1")
    assert ep.address == "::1" and ep.netloc == "[::1]:8080"


def test_config_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert config.load(base=tmp_path) == config.LlmConfig()
    config.save(config.LlmConfig(endpoint="http://127.0.0.1:8080/v1", model="file"), tmp_path)
    assert config.load(base=tmp_path).model == "file"
    monkeypatch.setenv(config.ENV_MODEL, "env")
    assert config.load(base=tmp_path).model == "env"
    cfg = config.load(model="flag", endpoint="http://[::1]:1/v1", base=tmp_path)
    assert (cfg.model, cfg.endpoint) == ("flag", "http://[::1]:1/v1")


@pytest.mark.parametrize("doc", ['[]', '{"model": 5}', '{"context_chars": 1}', "{bad"])
def test_config_rejects_bad_file(tmp_path: Path, doc: str) -> None:
    (tmp_path / config.FILE).write_text(doc)
    with pytest.raises(ValueError):
        config.load(base=tmp_path)


def test_config_save_leaves_legacy_temp_untouched(tmp_path):
    import os
    import stat

    legacy = tmp_path / "llm.tmp"
    legacy.write_text("existing scratch file", encoding="utf-8")
    if os.name == "posix":
        legacy.chmod(0o644)
    cfg = config.LlmConfig(api_key="fixture-key")
    path = config.save(cfg, tmp_path)
    assert config.load_file(tmp_path).api_key == "fixture-key"
    assert legacy.read_text(encoding="utf-8") == "existing scratch file"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["llm.json", "llm.tmp"]
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
