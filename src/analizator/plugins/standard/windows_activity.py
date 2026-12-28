"""Windows inventory, compatibility cache and resource usage inside the image worker."""
import re
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from analizator.artifacts.regf import Hive, display, num, timestamp
from analizator.artifacts.windows_links import MAX_LINK, Cursor, automatic, custom, shell_link
from analizator.artifacts.windows_prefetch import MAX_PF, prefetch
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard import windows_tasks, windows_url
from analizator.preview.ese_db import catalog, rows
from analizator.preview.ese_pages import Pages, read_header
from analizator.preview.ese_record import Table

MODULE = "windows.activity"
LIMIT = 200_000
TABLES = {"{973F5D5C-1D90-4944-BE8E-24B94231A174}": "srum_network",
          "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": "srum_resources",
          "{DD6636C4-8929-4683-974E-22C046A43763}": "srum_connectivity"}


@dataclass
class Source:
    fs: FileSystem
    name: str
    size: int

    def read(self, offset: int, length: int) -> bytes:
        return bytes(self.fs.read(self.name, offset, length))


def shimcache(raw: bytes) -> Iterator[tuple[int, str, int | None]]:
    pos = num(raw, 0)
    if pos < 4 or pos > len(raw):
        raise ValueError("invalid AppCompatCache offset")
    for index in range(LIMIT):
        if pos == len(raw):
            return
        if raw[pos:pos + 4] != b"10ts":
            raise ValueError("expected Windows 10/11 10ts entry")
        end = pos + 12 + num(raw, pos + 8)
        size = num(raw, pos + 12, 2)
        stamp = pos + 14 + size
        if size % 2 or stamp + 12 > end or end > len(raw) or stamp + 12 + num(raw, stamp + 8) > end:
            raise ValueError("invalid AppCompatCache record")
        path = raw[pos + 14:stamp].decode("utf-16-le", "replace").rstrip("\0")
        yield index, path, timestamp(num(raw, stamp, 8))
        pos = end
    raise ValueError("Shimcache record limit")


def _normalize(path: str) -> str:
    return path.casefold().replace("/", "\\").removeprefix("\\??\\").removeprefix("\\\\?\\")


def inventory(src: Source, system: bool) -> Iterator[Artifact]:
    hive = Hive(src)
    for key in hive.keys():
        lower = key.path.casefold()
        if system:
            if not lower.endswith("\\control\\session manager\\appcompatcache"):
                continue
            for name, kind, value in hive.values(key):
                if name.casefold() == "appcompatcache" and kind == 3:
                    for idx, path, ts in shimcache(value):
                        yield Artifact(MODULE, "shimcache", src.name, ts, {
                            "severity": "info", "key": key.path, "key_offset": key.offset + 4096,
                            "position": idx, "path": path, "time_basis": "file_modified",
                            "dirty": hive.dirty, "key_last_write_ns": key.time})
        elif "\\inventoryapplicationfile\\" in lower or "\\root\\file\\" in lower:
            values = {name.casefold(): display(kind, raw) for name, kind, raw in hive.values(key)
                      if name.casefold() in {"lowercaselongpath", "15", "fileid", "101", "publisher",
                                            "productname", "version", "size", "programid"}}
            path = values.get("lowercaselongpath") or values.get("15")
            if not path:
                continue
            file_id = values.get("fileid") or values.get("101", "")
            yield Artifact(MODULE, "amcache", src.name, key.time, {
                "severity": "info", "key": key.path, "key_offset": key.offset + 4096,
                "time_basis": "key_last_write", "path": path, "dirty": hive.dirty, **values,
                "amcache_sha1": file_id[-40:] if re.fullmatch(r"(?:0000)?[0-9a-fA-F]{40}", file_id) else None})


def _blob(kind: Any, raw: Any) -> str:
    if not isinstance(raw, bytes):
        return str(raw or "")[:2048]
    if kind == 3 and len(raw) >= 8 and raw[0] == 1 and len(raw) >= 8 + 4 * raw[1]:
        fields = [str(int.from_bytes(raw[2:8], "big"))] + [str(num(raw, 8 + i * 4)) for i in range(raw[1])]
        return "S-1-" + "-".join(fields)
    return raw[:4096].decode("utf-16-le", "replace").rstrip("\0")


def _table(pages: Pages, table: Table) -> Iterator[dict[str, Any]]:
    names = [c.name.lower() for c in table.columns]
    for i, record in enumerate(rows(pages, table, LIMIT + 1)):
        if i >= LIMIT:
            raise ValueError(f"{table.name}: SRUM row limit")
        yield dict(zip(names, record, strict=True))


def srum(src: Source) -> Iterator[Artifact]:
    header = read_header(src)
    pages = Pages(src, header)
    yield from srum_tables(src, pages, catalog(pages))


def srum_tables(src: Source, pages: Pages, tables: list[Table]) -> Iterator[Artifact]:
    mapping: dict[int, str] = {}
    for table in tables:
        if table.name.casefold() == "srudbidmaptable":
            for item in _table(pages, table):
                if isinstance(item.get("idindex"), int):
                    mapping[item["idindex"]] = _blob(item.get("idtype"), item.get("idblob"))
    for table in tables:
        kind = TABLES.get(table.name.upper())
        if not kind:
            continue
        totals: dict[tuple[int, int], list[int]] = {}
        for item in _table(pages, table):
            ts = None
            try:
                dt = datetime.fromisoformat(str(item.get("timestamp")))
                if dt.tzinfo:
                    ts = round(dt.timestamp() * 1_000_000) * 1000
            except (ValueError, OverflowError, OSError):
                pass
            data: dict[str, Any] = {k: v for k, v in item.items() if isinstance(v, (int, str)) and k in (
                "autoincid", "timestamp", "appid", "userid", "bytessent", "bytesrecvd", "interfaceluid",
                "l2profileid", "connectedtime", "connectstarttime", "foregroundcycletime", "backgroundcycletime",
                "foregroundbytesread", "foregroundbyteswritten", "backgroundbytesread", "backgroundbyteswritten")}
            data.update(application=mapping.get(item.get("appid", -1)), user=mapping.get(item.get("userid", -1)),
                        severity="info", table=table.name, dirty=pages.h.state != 3)
            yield Artifact(MODULE, kind, src.name, ts, data)
            if kind == "srum_network":
                app, user = item.get("appid"), item.get("userid")
                sent, received = item.get("bytessent"), item.get("bytesrecvd")
                if (type(app) is int and type(user) is int and type(sent) is int and type(received) is int
                        and min(app, user, sent, received) >= 0):
                    summary = totals.setdefault((app, user), [0, 0, 0])
                    summary[0] += sent
                    summary[1] += received
                    summary[2] += 1
        for (app, user), (sent, received, count) in totals.items():
            yield Artifact(MODULE, "srum_network_total", src.name, None, {
                "severity": "info", "application": mapping.get(app), "user": mapping.get(user),
                "appid": app, "userid": user, "bytes_sent": sent, "bytes_received": received,
                "records": count, "table": table.name, "dirty": pages.h.state != 3})


_SIZES = {"lnk": MAX_LINK, "url": windows_url.MAX_URL_FILE, "pf": MAX_PF, "automaticdestinations-ms": 8 << 20,
          "customdestinations-ms": 8 << 20}


def _recent(src: Source, ext: str, data: bytes) -> Iterator[Artifact]:
    if ext == "pf":
        details = prefetch(data)
        yield Artifact(MODULE, "prefetch", src.name, details["last_run_ns"], {"severity": "info", **details})
        return
    if ext == "lnk":
        yield Artifact(MODULE, "lnk", src.name, None, {"severity": "info", **shell_link(Cursor(data))})
        return
    if ext == "url":
        yield Artifact(MODULE, "internet_shortcut", src.name, None, {
            "severity": "info", **windows_url.internet_shortcut(data)})
        return
    auto = ext == "automaticdestinations-ms"
    app = src.name.replace(chr(92), "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]
    for entry in automatic(data) if auto else custom(data):
        yield Artifact(MODULE, "jump_list_link", src.name, None, {
            "severity": "info", "app_id": app[:128], "format": "automatic" if auto else "custom", **entry})


def scan_activity(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    sources = []
    hive_limit = False
    remaining = 256 << 20
    files_left = 10000
    links_left = 50000
    tasks_left = 8192
    tasks_remaining = 32 << 20
    tasks_limit_reported = False
    warnings = 0
    for e in entries:
        if e.kind != "file" or not e.allocated or e.size <= 0:
            continue
        path = e.path.replace("\\", "/").casefold()
        name = path.rsplit("/", 1)[-1]
        if windows_tasks.is_task_path(path):
            if tasks_left <= 0 or e.size > tasks_remaining:
                if not tasks_limit_reported:
                    errors.append("Windows activity: scheduled task volume limit")
                    tasks_limit_reported = True
                continue
            tasks_left -= 1
            try:
                if e.size > windows_tasks.MAX_XML:
                    raise ValueError("scheduled task XML byte limit")
                tasks_remaining -= e.size
                data = Source(fs, e.path, e.size).read(0, e.size)
                if len(data) != e.size:
                    raise ValueError("short scheduled task read")
                yield windows_tasks.task_definition(e.path, data)
            except (ValueError, OSError, LookupError) as exc:
                warnings += 1
                if warnings <= 50:
                    errors.append(f"{e.path}: {exc}"[:480])
            continue
        ext = name.rpartition(".")[2] if "." in name else ""
        if ext in _SIZES:
            if files_left <= 0 or links_left <= 0:
                continue
            files_left -= 1
            try:
                if e.size > _SIZES[ext] or e.size > remaining:
                    raise ValueError("Windows activity file or volume byte limit")
                remaining -= e.size
                src = Source(fs, e.path, e.size)
                data = src.read(0, src.size)
                if len(data) != src.size:
                    raise ValueError("short Windows activity read")
                if ext == "pf" and data.startswith(b"MAM\x04"):
                    output = int.from_bytes(data[4:8], "little")
                    if output > min(MAX_PF, remaining):
                        raise ValueError("Prefetch output byte limit")
                    remaining -= output
                for item in _recent(src, ext, data):
                    yield item
                    links_left -= 1
                    if not links_left:
                        break
            except (ValueError, OSError, LookupError, OverflowError, TypeError, RecursionError, struct.error) as exc:
                warnings += 1
                if warnings <= 50:
                    errors.append(f"{e.path}: {exc}"[:480])
            if not files_left or not links_left:
                errors.append("Windows activity: Prefetch/shortcut limit reached")
            continue
        if e.size >= 4096 and name in ("amcache.hve", "srudb.dat", "system"):
            if name == "system" and not path.endswith("/config/system") and path != "/system":
                continue
            if len(sources) >= 128:
                if not hive_limit:
                    errors.append("Windows activity: hive/database limit")
                    hive_limit = True
                continue
            sources.append((name, e.path, e.size))
    index: dict[str, list[tuple[str, int, str]]] = {}
    if warnings > 50:
        errors.append(f"Windows activity: {warnings - 50} additional warnings")
    for name, path, size in sorted(sources):
        src = Source(fs, path, size)
        try:
            if name == "srudb.dat":
                yield from srum(src)
                continue
            for art in inventory(src, name == "system"):
                key = _normalize(str(art.data["path"]))
                if art.kind == "amcache" and len(index) < LIMIT:
                    refs = index.setdefault(key, [])
                    if len(refs) < 2:
                        refs.append((path, int(str(art.data["key_offset"])), str(art.data.get("amcache_sha1") or "")))
                elif art.kind == "shimcache" and key in index:
                    refs = index[key]
                    if len(refs) == 1:
                        art.data.update(amcache_hive=refs[0][0], amcache_key_offset=refs[0][1],
                                        amcache_sha1=refs[0][2], link_basis="same_path_in_volume")
                    else:
                        art.data["amcache_ambiguous"] = True
                yield art
        except (ValueError, OSError, LookupError, OverflowError) as exc:
            errors.append(f"{path}: {exc}"[:480])
