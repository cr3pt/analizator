# FILE: src/analizator/gui/memory_model.py
"""Rows of the Memory tab (T-059d), without Qt: memory dump artifacts of the case, one line each."""
import json
from pathlib import Path
from typing import Any

from analizator.gui.casedata import CaseView
from analizator.gui.i18n import tr
from analizator.timeutil import to_iso

MODULES = ("memory", "memory.yara", "memory.correlate")
COLUMNS = [("id", "ID"), ("dump", "Dump"), ("kind", "Kind"), ("what", "Found"), ("address", "Address"),
           ("severity", "Severity"), ("time", "Time"), ("attack", "ATT&CK")]
KIND_NAMES = {
    "memory_dump": "dump", "memory_hit": "search hit", "kernel_banner": "kernel", "yara_match": "YARA",
    "memory_url": "URL", "memory_email": "e-mail", "memory_endpoint": "IP:port", "memory_cmdline": "command line",
    "memory_shell_history": "shell history", "memory_image": "executable", "memory_hive": "registry hive",
    "memory_link": "linked disk", "memory_backed_image": "file on disk", "memory_unbacked_image": "no file on disk",
    "memory_url_in_history": "URL in history", "memory_history_not_on_disk": "not in disk history"}
MAX_WHAT = 300


def _count(d: dict[str, Any], text: str) -> str:
    n = d.get("count")
    return f"{text} (x{n})" if type(n) is int and n > 1 else text


def describe(kind: str, d: dict[str, Any]) -> str:
    if kind == "memory_dump":
        meta = d.get("meta") or {}
        extra = meta.get("main_module") or meta.get("os_version") or meta.get("build") or ""
        return " ".join(str(x) for x in (d.get("format"), extra, "LSASS" if meta.get("lsass") else "") if x)
    if kind == "memory_hit":
        return f"{d.get('pattern')}: {d.get('context')}"
    if kind in ("memory_url", "memory_email", "memory_endpoint"):
        return _count(d, str(d.get("value")))
    if kind == "memory_cmdline":
        return f"{d.get('rule')}: {d.get('text')}"
    if kind in ("memory_shell_history", "memory_history_not_on_disk"):
        return str(d.get("command"))
    if kind in ("memory_image", "memory_backed_image", "memory_unbacked_image"):
        ident = d.get("id") or d.get("build_id") or d.get("uuid") or d.get("key") or ""
        paths = list(d.get("paths") or ([d["dylib_name"]] if d.get("dylib_name") else []))
        return _count(d, " ".join(str(x) for x in (d.get("type"), ident, *paths[:3]) if x))
    simple = {"kernel_banner": "banner", "yara_match": "rule", "memory_hive": "name", "memory_link": "image",
              "memory_url_in_history": "url"}
    return str(d.get(simple.get(kind, ""), "")) or json.dumps(d, ensure_ascii=False)[:MAX_WHAT]


def _address(d: dict[str, Any]) -> str:
    phys = d.get("phys")
    if isinstance(phys, list):
        phys = phys[0] if phys else None
    return f"{phys:#x}" if type(phys) is int else ""


def memory_rows(case: CaseView, tz: str | None = None) -> list[dict[str, Any]]:
    marks = ", ".join("?" * len(MODULES))
    rows = case._query(f"SELECT id, kind, source_path, timestamp_ns, data, attack FROM artifacts "
                       f"WHERE module IN ({marks}) ORDER BY source_path, id", MODULES)
    out = []
    for r in rows:
        try:
            d, attack = json.loads(r["data"]), json.loads(r["attack"] or "[]")
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        out.append({"id": r["id"], "dump": Path(str(r["source_path"])).name, "dump_path": str(r["source_path"]),
                    "raw_kind": str(r["kind"]), "kind": tr(KIND_NAMES.get(str(r["kind"]), str(r["kind"]))), "what": describe(str(r["kind"]), d)[:MAX_WHAT],
                    "address": _address(d), "severity": str(d.get("severity", "")),
                    "time": to_iso(r["timestamp_ns"], tz) if r["timestamp_ns"] is not None else "",
                    "attack": ", ".join(str(t) for t in attack)})
    return out


def dumps(rows: list[dict[str, Any]]) -> list[str]:
    """Paths of the memory dumps scanned into the case, in order."""
    return list(dict.fromkeys(r["dump_path"] for r in rows if r["raw_kind"] == "memory_dump"))


def dump_paths(case: CaseView) -> list[str]:
    """Paths of the files scanned into the case as memory dumps (also those first added as disk images)."""
    rows = case._query("SELECT DISTINCT source_path FROM artifacts WHERE module = 'memory' AND kind = 'memory_dump'",
                       ())
    return [str(r["source_path"]) for r in rows]
