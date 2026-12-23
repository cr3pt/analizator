# FILE: src/analizator/llm/config.py
"""LLM settings: <data dir>/llm.json, then ANALIZATOR_LLM_* variables, then CLI flags."""
import json
import os
import tempfile
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from analizator.rules.store import data_dir

FILE = "llm.json"
DEFAULT_ENDPOINT = "http://127.0.0.1:11434/v1"  # Ollama
REASONING = ("", "none", "low", "medium", "high")  # "" = the model's default
# Known local servers (all OpenAI-compatible, all on this machine).
PRESETS = {
    "Splash": "http://127.0.0.1:8000/v1",
    "Ollama": "http://127.0.0.1:11434/v1",
    "LM Studio": "http://127.0.0.1:1234/v1",
    "llama.cpp (llama-server)": "http://127.0.0.1:8080/v1",
}
ENV_URL = "ANALIZATOR_LLM_URL"
ENV_MODEL = "ANALIZATOR_LLM_MODEL"
ENV_KEY = "ANALIZATOR_LLM_API_KEY"  # only for local servers started with a key (LM Studio, vLLM)


@dataclass(frozen=True)
class LlmConfig:
    endpoint: str = DEFAULT_ENDPOINT
    model: str = ""
    context_chars: int = 48_000
    timeout_s: float = 300
    reasoning_effort: str = ""
    api_key: str = field(default="", repr=False)  # only for a local server started with a key

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    def public(self) -> dict[str, Any]:
        """Settings safe to print or log: the API key only as set / not set."""
        out = {k: v for k, v in asdict(self).items() if k != "api_key"}
        return {**out, "api_key_set": bool(self.api_key or os.environ.get(ENV_KEY))}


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
                      ("timeout_s", (int, float)), ("reasoning_effort", str), ("api_key", str)):
        if key in doc:
            if not isinstance(doc[key], kind) or isinstance(doc[key], bool):
                raise ValueError(f"{path}: {key} has the wrong type")
            out[key] = doc[key]
    return out


def load_file(base: Path | None = None) -> LlmConfig:
    """Only what llm.json holds (no environment, no flags): the base for `llm config`."""
    return check(replace(LlmConfig(), **_from_file(config_path(base))))


def check(cfg: LlmConfig) -> LlmConfig:
    if not 1000 <= cfg.context_chars <= 2_000_000 or not 1 <= cfg.timeout_s <= 3600:
        raise ValueError("llm settings: context_chars (1000-2000000) or timeout_s (1-3600) out of range")
    if cfg.reasoning_effort not in REASONING:
        raise ValueError(f"reasoning_effort must be one of: {', '.join(r or '(default)' for r in REASONING)}")
    return cfg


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
    return check(cfg)


def save(cfg: LlmConfig, base: Path | None = None) -> Path:
    path = config_path(base)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Use a private, fresh directory on the same filesystem; never open a reused path.
    with tempfile.TemporaryDirectory(prefix=".llm-", dir=path.parent) as work:
        tmp = Path(work) / "config"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(cfg.to_json(), indent=2) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)
    return path


def api_key(cfg: LlmConfig | None = None) -> str | None:
    """ANALIZATOR_LLM_API_KEY, then the key saved in llm.json."""
    return os.environ.get(ENV_KEY) or (cfg.api_key if cfg else "") or None
