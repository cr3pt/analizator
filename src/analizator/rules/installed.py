# FILE: src/analizator/rules/installed.py
"""Read side for analysis commands: installed content, checked against the manifest. No network."""
import json
from collections.abc import Iterator
from contextlib import contextmanager
from functools import cache
from pathlib import Path
from typing import Any

from analizator.rules.build import ATTACK, NSRL_DB, YARC
from analizator.rules.catalog import BY_NAME
from analizator.rules.store import Store

KEYWORD = "installed"


def is_keyword(value: str | None) -> bool:
    return bool(value) and (value == KEYWORD or str(value).startswith(KEYWORD + ":"))


@contextmanager
def use_lease(*sources: str | None) -> Iterator[None]:
    """Protect catalogue references and explicit paths into the installed store."""
    selected = [s for s in sources if s]
    if not selected:
        yield
        return
    store = Store()
    base = store.root.resolve()
    if not any(is_keyword(s) or Path(s).expanduser().resolve().is_relative_to(base) for s in selected):
        yield
        return
    # Windows uses the existing exclusive byte-range lock for readers too.
    with store.lease(shared=True, timeout=0):
        yield


def _pick(value: str, kind: str, store: Store) -> str:
    """'installed' -> first installed source of kind (catalogue order); 'installed:NAME' -> NAME."""
    if value.startswith(KEYWORD + ":"):
        name = value.split(":", 1)[1]
        if BY_NAME.get(name) is None or BY_NAME[name].kind != kind:
            raise ValueError(f"{name} is not a {kind} source")
        return name
    have = store.manifest()["sources"]
    for name, s in BY_NAME.items():
        if s.kind == kind and name in have:
            return name
    raise ValueError(f"no {kind} content installed; run `analizator rules update`")


def yara_rules(value: str, store: Store | None = None) -> tuple[bytes, str, int, str]:
    """(serialized rules, SHA-256, number of source files, source name). Compiled earlier in the worker."""
    store = store or Store()
    name = _pick(value, "yara", store)
    data = store.verified_file(name, YARC).read_bytes()
    stats = (store.entry(name) or {}).get("stats", {})
    return data, str(stats.get("compiled_sha256", "")), int(stats.get("source_files", 0)), name


def clamav_db(value: str, store: Store | None = None) -> tuple[str, str]:
    """(signature directory, source name) after checking every file against the manifest."""
    store = store or Store()
    name = _pick(value, "clamav", store)
    problems = store.verify(name)
    if problems:
        raise ValueError("; ".join(problems[:3]) + "; run `analizator rules update " + name + "`")
    return str(store.path(name)), name


def sigma_dir(value: str, store: Store | None = None) -> tuple[str, str]:
    """(rules directory, source name) after checking every file against the manifest (T-042e)."""
    store = store or Store()
    name = _pick(value, "sigma", store)
    problems = store.verify(name)
    if problems:
        raise ValueError("; ".join(problems[:3]) + "; run `analizator rules update " + name + "`")
    return str(store.path(name)), name


def hashdb_path(value: str, store: Store | None = None) -> tuple[str, str]:
    store = store or Store()
    name = _pick(value, "nsrl", store)
    return str(store.verified_file(name, NSRL_DB, quick=True)), name


@cache
def attack_catalogue() -> dict[str, Any]:
    """Installed ATT&CK techniques ({} when absent or damaged: callers fall back to the built-in list)."""
    try:
        store = Store()
        if store.entry("attack-enterprise") is None:
            return {}
        data = json.loads(store.verified_file("attack-enterprise", ATTACK).read_text(encoding="utf-8"))
        tech = data.get("techniques") if isinstance(data, dict) else None
        return tech if isinstance(tech, dict) else {}
    except (OSError, ValueError):
        return {}
