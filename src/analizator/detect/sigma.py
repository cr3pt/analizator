# FILE: src/analizator/detect/sigma.py
"""Export case findings as Sigma rules for macOS telemetry (T-018).

Medium/high artifacts become IOC-style rules: executable paths -> process_creation Image,
other files -> file_event TargetFilename, bad hashes -> process_creation Hashes. One rule per
(detector kind, log source, level). Scalars are ASCII-only YAML double-quoted strings, so evidence-controlled text cannot inject YAML structure. Rule ids are deterministic (uuid5).
"""
import datetime as dt
import json
import uuid
from collections.abc import Iterable
from typing import Any

from analizator import __version__

NAMESPACE = uuid.UUID("6a1f3c2e-1d0b-5b8e-9a51-0c3c1e7f9d42")
MAX_VALUES = 500
_EXEC_KINDS = {"macho_binary", "background_item", "login_hook"}
_EXEC_FIELDS = ("executablePath", "program", "command")


def _q(v: Any) -> str:
    """YAML double-quoted scalar, pure printable ASCII (\\u/\\U escapes for everything else)."""
    out = []
    for ch in str(v):
        o = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        else:
            out.append(f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}")
    return '"' + "".join(out) + '"'


def _observables(a: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(logsource category, field, value) triples derived from one artifact."""
    d, kind, path = a["data"], a["kind"], a["source_path"]
    if a["module"] == "detect.hashlist" and d.get("sha256"):
        return [("process_creation", "Hashes|contains", f"SHA256={str(d['sha256']).upper()}")]
    if kind in _EXEC_KINDS:
        target = next((str(d[k]) for k in _EXEC_FIELDS if isinstance(d.get(k), str) and d[k]), "") \
            or (path if kind == "macho_binary" else str(d.get("path", "")))
        target = target.removeprefix("file://").split(" ", 1)[0] if kind == "login_hook" else target
        return [("process_creation", "Image", target)] if target.startswith("/") else []
    out = [("file_event", "TargetFilename", path)]
    if kind == "launchd_job" and str(d.get("program", "")).startswith("/"):
        out.append(("process_creation", "Image", str(d["program"])))
    return out


def _groups(artifacts: Iterable[dict[str, Any]]) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for a in artifacts:
        level = str(a["data"].get("severity"))
        if level not in ("medium", "high"):
            continue
        for cat, field, value in _observables(a):
            g = groups.setdefault((a["module"], a["kind"], cat, level),
                                  {"field": field, "values": {}, "attack": set()})
            if g["field"] == field and len(g["values"]) < MAX_VALUES:
                g["values"][value] = None
            g["attack"].update(a["attack"])
    return groups


def _tags(attack: set[str]) -> list[str]:
    from analizator.detect.attack import describe

    tags = {f"attack.{t.replace('-', '_')}" for tid in attack for t in describe(tid)["tactics"]}
    return sorted(tags) + sorted(f"attack.{t.lower()}" for t in attack)


def export(artifacts: Iterable[dict[str, Any]], case_name: str, generated_ns: int) -> tuple[str, int]:
    """(YAML text with one document per rule, number of rules)."""
    date = dt.datetime.fromtimestamp(generated_ns / 1e9, dt.UTC).strftime("%Y-%m-%d")
    docs = []
    for (module, kind, cat, level), g in sorted(_groups(artifacts).items()):
        values = sorted(g["values"])
        title = f"analizator {kind} ({cat}) from case {case_name}"
        rid = uuid.uuid5(NAMESPACE, json.dumps([title, level, values]))
        lines = [f"title: {_q(title)}", f"id: {rid}", "status: experimental",
                 f"description: {_q(f'IOCs from {module}/{kind} findings ({level}); review before deployment')}",
                 f"author: {_q(f'analizator {__version__}')}", f"date: {date}"]
        tags = _tags(g["attack"])
        if tags:
            lines += ["tags:", *(f"    - {t}" for t in tags)]
        lines += ["logsource:", "    product: macos", f"    category: {cat}", "detection:", "    selection:",
                  f"        {g['field']}:", *(f"            - {_q(v)}" for v in values),
                  "    condition: selection", "falsepositives:", "    - Legitimate software at the same path",
                  f"level: {level}"]
        docs.append("\n".join(lines) + "\n")
    return "---\n".join(docs), len(docs)
