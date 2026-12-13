# FILE: src/analizator/llm/config.py
"""LLM settings: <data dir>/llm.json, then ANALIZATOR_LLM_* variables, then CLI flags."""
import json
import os
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from analizator.rules.store import data_dir

FILE = "llm.json"
DEFAULT_ENDPOINT = "http://127.0.0.1:11434/v1"  # Ollama
ENV_URL = "ANALIZATOR_LLM_URL"
ENV_MODEL = "ANALIZATOR_LLM_MODEL"
ENV_KEY = "ANALIZATOR_LLM_API_KEY"  # only for local servers started with a key (LM Studio, vLLM)


@dataclass(frozen=True)
class LlmConfig:
    endpoint: str = DEFAULT_ENDPOINT
    model: str = ""
    context_chars: int = 48_000
    timeout_s: float = 300

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def config_path(base: Path | None = None) -> Path:
    return (base or data_dir()) / FILE


def _from_file(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise ValueError(f"{path}: {e}") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: expected a JSON object")
    out: dict[str, Any] = {}
    for key, kind in (("endpoint", str), ("model", str), ("context_chars", int),
                      ("timeout_s", (int, float))):
        if key in doc:
            if not isinstance(doc[key], kind) or isinstance(doc[key], bool):
                raise ValueError(f"{path}: {key} has the wrong type")
            out[key] = doc[key]
    return out


def load(endpoint: str | None = None, model: str | None = None,
         base: Path | None = None) -> LlmConfig:
    cfg = replace(LlmConfig(), **_from_file(config_path(base)))
    if env := os.environ.get(ENV_URL):
        cfg = replace(cfg, endpoint=env)
    if env := os.environ.get(ENV_MODEL):
        cfg = replace(cfg, model=env)
    if endpoint:
        cfg = replace(cfg, endpoint=endpoint)
    if model:
        cfg = replace(cfg, model=model)
    if not 1000 <= cfg.context_chars <= 2_000_000 or not 1 <= cfg.timeout_s <= 3600:
        raise ValueError("llm.json: context_chars or timeout_s out of range")
    return cfg


def save(cfg: LlmConfig, base: Path | None = None) -> Path:
    path = config_path(base)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg.to_json(), indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    return path


def api_key() -> str | None:
    return os.environ.get(ENV_KEY) or None
