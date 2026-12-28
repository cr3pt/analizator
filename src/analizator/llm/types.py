# FILE: src/analizator/llm/types.py
"""Types shared by the LLM assistant (SPEC §7, INTERFACES "Asystent LLM")."""
from dataclasses import dataclass
from typing import Literal

Role = Literal["system", "user"]
Task = Literal["summary", "ask", "hypotheses", "explain", "explain_selected", "explain_files"]
TASKS: tuple[Task, ...] = ("summary", "ask", "hypotheses", "explain", "explain_selected", "explain_files")
ErrorKind = Literal[
    "refused_endpoint", "unreachable", "timeout", "too_large", "bad_response", "model_missing"
]


@dataclass(frozen=True)
class Message:
    role: Role
    content: str


@dataclass(frozen=True)
class LlmReply:
    text: str
    model: str
    finish_reason: str
    prompt_tokens: int | None
    completion_tokens: int | None
    raw_sha256: str


class LlmError(RuntimeError):
    def __init__(self, kind: ErrorKind, message: str) -> None:
        super().__init__(message)
        self.kind: ErrorKind = kind
