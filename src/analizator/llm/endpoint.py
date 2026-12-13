# FILE: src/analizator/llm/endpoint.py
"""Loopback-only endpoint check (SPEC §7.3).

The host name is resolved once; every address must be loopback, and the connection is then
made to that resolved address (no second lookup, so no DNS rebinding between check and use).
"""
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from analizator.llm.types import LlmError


@dataclass(frozen=True)
class Endpoint:
    scheme: str  # http | https
    host: str  # as written (Host header, TLS server name)
    address: str  # resolved loopback address that is actually connected to
    port: int
    base_path: str  # e.g. "/v1", no trailing slash

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.netloc}{self.base_path}"


def _resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        raise LlmError("refused_endpoint", f"cannot resolve {host!r}: {e}") from None
    # IPv4 first: Ollama and llama-server listen on 127.0.0.1 by default, not ::1.
    return sorted({str(info[4][0]) for info in infos}, key=lambda a: (":" in a, a))


def check_endpoint(url: str) -> Endpoint:
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as e:
        raise LlmError("refused_endpoint", f"bad endpoint URL: {e}") from None
    if parts.scheme not in ("http", "https"):
        raise LlmError("refused_endpoint", "endpoint must be http:// or https://")
    if parts.username is not None or parts.password is not None:
        raise LlmError("refused_endpoint", "credentials in the endpoint URL are not allowed")
    if parts.query or parts.fragment or not parts.hostname:
        raise LlmError("refused_endpoint", "endpoint must be scheme://host[:port][/path]")
    host = parts.hostname
    port = port or (443 if parts.scheme == "https" else 80)
    addresses = sorted(_resolve(host, port), key=lambda a: (":" in a, a))
    for addr in addresses:
        if not ipaddress.ip_address(addr.split("%", 1)[0]).is_loopback:
            raise LlmError(
                "refused_endpoint",
                f"{host} resolves to {addr}, which is not loopback: only a local model is allowed",
            )
    if not addresses:
        raise LlmError("refused_endpoint", f"{host} resolves to no address")
    return Endpoint(parts.scheme, host, addresses[0], port, parts.path.rstrip("/"))
