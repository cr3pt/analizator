# FILE: src/analizator/llm/provider.py
"""Provider contract. Implementations get no tools: text in, schema-shaped JSON text out."""
from typing import Any, Protocol, runtime_checkable

from analizator.llm.types import LlmReply, Message


@runtime_checkable
class LlmProvider(Protocol):
    name: str
    endpoint: str
    model: str

    def models(self) -> list[str]: ...

    def complete(
        self,
        messages: list[Message],
        schema: dict[str, Any],
        max_tokens: int = 2048,
        timeout_s: float = 300,
    ) -> LlmReply: ...
