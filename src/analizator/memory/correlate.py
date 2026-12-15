# FILE: src/analizator/memory/correlate.py
"""Memory dump + disk image of the same system (T-059f): match what the memory scan found with what is
on the disk. Pure functions over case rows (dicts with source_path, timestamp_ns, data); the caller
stores the returned artifacts. Identifiers come from memory_image (RAM) and binary_id (disk) artifacts."""
from collections.abc import Iterable
from typing import Any

from analizator.contracts.types import Artifact

MODULE = "memory.correlate"
MAX_PATHS = 20
MAX_PHYS = 20


def image_key(d: dict[str, Any]) -> tuple[str, str] | None:
    """(type, identifier) shared by memory_image and binary_id data; None when the header had none."""
    field = {"elf": "build_id", "macho": "uuid", "pe": "key"}.get(str(d.get("type")))
    value = d.get(field) if field else None
    return (str(d["type"]), str(value)) if isinstance(value, str) and value else None


def _group(rows: Iterable[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    out: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in rows:
        k = image_key(r["data"])
        if k is not None:
            out.setdefault(k, []).append(r)
    return out


def images(dump: str, mem: Iterable[dict[str, Any]], disk: Iterable[dict[str, Any]]) -> list[Artifact]:
    on_disk = _group(disk)
    out = []
    for (kind, ident), rows in sorted(_group(mem).items()):
        phys = sorted(r["data"].get("phys", 0) for r in rows)[:MAX_PHYS]
        extra = {k: rows[0]["data"][k] for k in ("dylib_name", "elf_type", "file_type", "dll")
                 if k in rows[0]["data"]}
        base = {"type": kind, "id": ident, "count": len(rows), "phys": phys, **extra}
        files = on_disk.get((kind, ident))
        if files:
            paths = sorted({f["source_path"] for f in files})
            out.append(Artifact(MODULE, "memory_backed_image", dump, None,
                                {"severity": "info", **base, "paths": paths[:MAX_PATHS], "paths_total": len(paths)}))
        else:
            out.append(Artifact(MODULE, "memory_unbacked_image", dump, None, {
                "severity": "low", **base,
                "note": "executable image in RAM without a file with the same identifier on the scanned partition"}))
    return out


def urls(dump: str, mem: Iterable[dict[str, Any]], visits: Iterable[dict[str, Any]]) -> list[Artifact]:
    seen: dict[str, set[str]] = {}
    for v in visits:
        url = v["data"].get("url")
        if isinstance(url, str):
            seen.setdefault(url, set()).add(str(v["data"].get("browser", "")))
    out = []
    for r in mem:
        url = r["data"].get("value")
        if isinstance(url, str) and url in seen:
            out.append(Artifact(MODULE, "memory_url_in_history", dump, None, {
                "severity": "info", "url": url, "count": r["data"].get("count"), "phys": r["data"].get("phys"),
                "browsers": sorted(seen[url])}))
    return out


def history(dump: str, mem: Iterable[dict[str, Any]], disk: Iterable[dict[str, Any]]) -> list[Artifact]:
    """Shell commands seen in RAM that no history file on the disk holds (cleared or never written)."""
    known = {str(r["data"].get("command", "")).strip() for r in disk}
    out, done = [], set()
    for r in mem:
        cmd = str(r["data"].get("command", "")).strip()
        key = (cmd, r.get("timestamp_ns"))
        if cmd and cmd not in known and key not in done:
            done.add(key)
            out.append(Artifact(MODULE, "memory_history_not_on_disk", dump, r.get("timestamp_ns"), {
                "severity": "medium", "command": cmd, "phys": r["data"].get("phys")}, ("T1070.003",)))
    return out
