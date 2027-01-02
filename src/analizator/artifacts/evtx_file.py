# FILE: src/analizator/artifacts/evtx_file.py
"""Windows Event Log files (T-056a): active and recovered records.

File header (4 KiB, "ElfFile\\0"), then 64 KiB chunks ("ElfChnk\\0", records from offset 512).
Every 64 KiB block after the header is tried as a chunk, so chunks past the header's count
(not yet flushed or left from an older file) are read too. Records between the chunk's free
space offset and its end, and all records in undeclared chunks, are reported as recovered.
Each record becomes a flat event: System fields + EventData/UserData fields by name.
"""
import struct
from collections.abc import Callable, Iterator
from typing import Any

from analizator.artifacts import evtx_binxml
from analizator.artifacts.evtx_binxml import (
    BinXmlError,
    FileTime,
    GuidValue,
    HexValue,
    Node,
    Parser,
    filetime,
    instantiate,
)

FILE_MAGIC, CHUNK_MAGIC = b"ElfFile\x00", b"ElfChnk\x00"
RECORD_MAGIC = b"\x2a\x2a\x00\x00"
HEADER, CHUNK = 4096, 65536
OUTSIDE_DECLARED_CHUNKS = "outside_declared_chunks"
LEVELS = {1: "critical", 2: "error", 3: "warning", 4: "information", 5: "verbose"}

Read = Callable[[int, int], bytes]


def _text(n: Node) -> str:
    return "".join(_str(c) for c in n.children if not isinstance(c, Node)).strip()


def _str(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return ", ".join(_str(x) for x in v)
    return "" if v is None else str(v)


def _tau_scalar(value: Any) -> Any:
    if isinstance(value, HexValue):
        return hex(int(value, 16))
    if isinstance(value, GuidValue):
        return value.lower()
    if isinstance(value, FileTime):
        return str(value)[:-3] + "Z"
    if isinstance(value, (int, bool)):
        return value
    return _str(value)


# Only schema constants are shared. Never cache names or values from a record.
_TAU_SYSTEM_KEYS = {
    key: {attr: f"{key}_attributes.{attr}" for attr in (
        "Guid", "SystemTime", "ProcessID", "ThreadID", "ActivityID",
        "RelatedActivityID", "UserID", "Qualifiers", "EventSourceName",
    )}
    for key in ("Provider", "TimeCreated", "Execution", "Correlation", "Security", "EventID")
}


def _tau_system(fields: dict[str, Node]) -> dict[str, Any]:
    collect = getattr(evtx_binxml._NATIVE, "tau_system", None)
    if collect is not None:
        return collect(fields, _TAU_SYSTEM_KEYS, _tau_scalar)
    attrs = {}
    for key, names in _TAU_SYSTEM_KEYS.items():
        if key in fields:
            for attr, item in fields[key].attrs.items():
                if attr in names:
                    attrs[names[attr]] = _tau_scalar(item)
    return attrs


def _fields(el: Node | None, paths: dict[str, list[tuple[str, int]]] | None = None,
            overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """EventData Data[@Name] (unnamed: Data_N) or the leaf elements of UserData."""
    out: dict[str, Any] = {}
    if el is None:
        return out
    if el.name == "UserData" and paths is not None and not paths:
        user_fields = getattr(evtx_binxml._NATIVE, "user_fields", None)
        if user_fields is not None:
            result = user_fields(el.children, Node, _str)
            if result is not None:
                fields, user_paths = result
                paths.update(user_paths)
                return fields
    collect = getattr(evtx_binxml._NATIVE, "flat_fields", None)
    if collect is not None and paths is None and overrides is not None and el.name == "EventData":
        result = collect(el.children, Node, _str, _tau_scalar)
        if result is not None:
            fields, changes = result
            overrides.update(changes)
            return fields
    leaves: list[tuple[Node, str]] = []
    stack = [(c, c.name) for c in reversed(el.children) if isinstance(c, Node)]
    while stack:
        n, path = stack.pop()
        kids = [c for c in n.children if isinstance(c, Node)]
        if kids:
            stack.extend((child, path + "." + child.name) for child in reversed(kids))
        else:
            leaves.append((n, path))
    for i, (n, path) in enumerate(leaves):
        value = _text(n)
        name = _str(n.attrs.get("Name"))
        if not name:  # unnamed <Data> (classic events): one list, so Sigma matches any item
            if n.name in out and not isinstance(out[n.name], list):
                out[n.name] = [out[n.name]]
            items = out.setdefault(n.name, [])
            if isinstance(items, list):
                if paths is not None:
                    paths.setdefault(path, []).append((n.name, len(items)))
                items.append(value)
            continue
        if name in out:
            base = name
            suffix = i
            while name in out:
                name = f"{base}_{suffix}"
                suffix += 1
        if paths is not None:
            paths.setdefault(path, []).append((name, 0))
        out[name] = value
        if overrides is not None and len(n.children) == 1:
            scalar = _tau_scalar(n.children[0])
            if scalar != out[name]:
                overrides[name] = scalar
    return {k: (v[0] if isinstance(v, list) and len(v) == 1 else v) for k, v in out.items()}


def source_values(root: Node) -> str:
    """Collect scalar values before adding case and detection metadata."""
    collect = getattr(evtx_binxml._NATIVE, "source_values", None)
    if collect is not None and type(root) is Node:
        try:
            return collect(root, Node, _str)
        except UnicodeEncodeError:
            # Python can sort keys containing lone surrogates without UTF-8 conversion.
            pass
    values: list[str] = []
    stack = [root]
    while stack:
        node = stack.pop()
        scalars = [node.attrs[k] for k in sorted(node.attrs) if k != "Name" or node.name != "Data"]
        scalars.extend(c for c in node.children if not isinstance(c, Node))
        for value in scalars:
            if value is None:
                continue
            text = _str(value)
            values.append(text)
        children = [c for c in node.children if isinstance(c, Node)]
        stack.extend(reversed(sorted(children, key=lambda n: str(n.attrs.get("Name", n.name))
                                     if n.name == "Data" else n.name)))
    return "\n".join(values)


def _number(node: Node | None) -> int | None:
    text = _text(node) if node is not None else ""
    return int(text) if text.isdigit() else None


def to_event(root: Node) -> dict[str, Any] | None:
    sys_el = next((c for c in root.children if isinstance(c, Node) and c.name == "System"), None)
    if sys_el is None:
        return None
    s = {c.name: c for c in sys_el.children if isinstance(c, Node)}
    collect = getattr(evtx_binxml._NATIVE, "system_values", None)
    values = collect(s) if collect is not None else None
    if values is None:
        eid = _number(s.get("EventID"))
        rid = _number(s.get("EventRecordID"))
        lvl = _number(s.get("Level"))
        channel = _text(s["Channel"]) if "Channel" in s else ""
        computer = _text(s["Computer"]) if "Computer" in s else ""
        metadata = {key: _text(s[key]) for key in ("Version", "Task", "Opcode", "Keywords") if key in s}
    else:
        eid, rid, lvl, channel, computer, metadata = values
    t = s["TimeCreated"].attrs.get("SystemTime") if "TimeCreated" in s else None
    ev: dict[str, Any] = {
        "event_id": eid,
        "provider": _str(s["Provider"].attrs.get("Name")) if "Provider" in s else "",
        "channel": channel,
        "computer": computer,
        "record_id": rid,
        "level": LEVELS.get(lvl, "") if lvl is not None else "",
        "user_sid": _str(s["Security"].attrs.get("UserID")) if "Security" in s else "",
        "time_ns": t.ns if isinstance(t, FileTime) else None,
    }
    if isinstance(t, FileTime):
        ev["timestamp_basis"] = "evtx_time_created"
    # Preserve explicit empty strings separately from the legacy "" defaults.
    empty = [key for key, field in (("Channel", "channel"), ("Computer", "computer"))
             if key in s and not ev[field]]
    if "Provider" in s and "Name" in s["Provider"].attrs and not ev["provider"]:
        empty.append("Provider")
    if empty:
        ev["empty_system_fields"] = empty
    ev["level_id"] = lvl
    ev["system_fields"] = metadata
    if "Execution" in s:
        ev["thread_id"] = _str(s["Execution"].attrs.get("ThreadID"))
        ev["process_id"] = _str(s["Execution"].attrs.get("ProcessID"))
    data = next((c for c in root.children if isinstance(c, Node) and c.name in ("EventData", "UserData")), None)
    ev["user_data"] = data is not None and data.name == "UserData"
    ev["source_values_v1"] = source_values(root)
    overrides: dict[str, Any] = {}
    ev["fields"] = _fields(data, ev.setdefault("user_paths", {}) if ev["user_data"] else None, overrides)
    if overrides:
        ev["tau_data"] = overrides
    attrs = _tau_system(s)
    if attrs:
        ev["tau_system"] = attrs
    return ev


def _record(p: Parser, pos: int, limit: int) -> tuple[dict[str, Any] | None, int]:
    """Event at chunk offset pos (record header) and the record size (0 = not a record)."""
    c = p.c
    if c[pos:pos + 4] != RECORD_MAGIC or pos + 24 > limit:
        return None, 0
    size, rid, written = struct.unpack_from("<IQQ", c, pos + 4)
    if size < 28 or pos + size > limit or c[pos + size - 4:pos + size] != struct.pack("<I", size):
        return None, 0
    return _decode(p, pos, size, rid, written), size


def _decode(p: Parser, pos: int, size: int, rid: int, written: int) -> dict[str, Any] | None:
    items, _ = p.fragment(pos + 24, pos + size - 4)
    roots = [n for it in items for n in instantiate(it) if isinstance(n, Node)]
    ev = to_event(roots[0]) if roots else None
    if ev is not None:
        if ev["record_id"] is None:
            ev["record_id"] = rid
        if ev["time_ns"] is None:
            ft = filetime(written)
            ev["time_ns"] = ft.ns if ft else None
            if ft is not None:
                ev["timestamp_basis"] = "evtx_record_header"
    return ev


def chunk_events(chunk: bytes, errors: list[str], where: str, *, base: int | None = None) -> Iterator[dict[str, Any]]:
    p = Parser(chunk)
    # PyO3 tuple/vector conversion is not safe on the local CPython 3.15 ABI;
    # use the bounded Python walker until that ABI is validated. The decoder
    # still uses native scalar helpers where their return type is safe.
    frames = None
    layout = frames(chunk) if frames and type(chunk) is bytes else None
    if layout is not None:
        free, records = layout
        bad = 0
        for pos, size, rid, written in records:
            try:
                ev = _decode(p, pos, size, rid, written)
            except (BinXmlError, struct.error, IndexError, ValueError, RecursionError):
                bad += 1
                continue
            if ev is not None:
                ev["recovered"] = False
                if base is not None:
                    ev["record_offset"] = base + pos
                yield ev
        yield from _slack(p, free, errors, where, base)
        if bad:
            errors.append(f"evtx: {where}: {bad} damaged record(s) in a chunk")
        return
    free, = struct.unpack_from("<I", chunk, 48)
    free = min(max(free, 512), CHUNK)
    pos, bad = 512, 0
    while pos + 24 <= free:
        try:
            ev, size = _record(p, pos, free)
        except (BinXmlError, struct.error, IndexError, ValueError, RecursionError):
            ev, size = None, struct.unpack_from("<I", chunk, pos + 4)[0] if chunk[pos:pos + 4] == RECORD_MAGIC else 0
            bad += 1
        if ev is not None:
            ev["recovered"] = False
            if base is not None:
                ev["record_offset"] = base + pos
            yield ev
        if size < 28:
            break
        pos += (size + 7) & ~7 if size % 8 else size
    yield from _slack(p, free, errors, where, base)
    if bad:
        errors.append(f"evtx: {where}: {bad} damaged record(s) in a chunk")


def _slack(p: Parser, start: int, errors: list[str], where: str, base: int | None) -> Iterator[dict[str, Any]]:
    frames = getattr(evtx_binxml._NATIVE, "slack_records", None)
    if frames and type(p.c) is bytes and len(p.c) == CHUNK and start >= 0:
        next_pos = start
        for pos, size, rid, written in frames(p.c, start):
            if pos < next_pos:
                continue
            try:
                ev = _decode(p, pos, size, rid, written)
            except (BinXmlError, struct.error, IndexError, ValueError, RecursionError):
                continue
            next_pos = pos + size
            if ev is not None:
                ev["recovered"] = True
                if base is not None:
                    ev["record_offset"] = base + pos
                yield ev
        return
    pos = p.c.find(RECORD_MAGIC, start)
    while 0 <= pos < CHUNK - 28:
        try:
            ev, size = _record(p, pos, CHUNK)
        except (BinXmlError, struct.error, IndexError, ValueError, RecursionError):
            ev, size = None, 0
        if ev is not None:
            ev["recovered"] = True
            if base is not None:
                ev["record_offset"] = base + pos
            yield ev
        pos = p.c.find(RECORD_MAGIC, pos + max(size, 4))


def iter_file(read: Read, size: int, errors: list[str], where: str, *, with_offsets: bool = False) -> Iterator[dict[str, Any]]:
    header = read(0, 128)
    if not header.startswith(FILE_MAGIC):
        errors.append(f"evtx: {where}: no ElfFile header")
        return
    # Do not interpret an absent or unrecognizable layout as a declared count
    # of zero. The dirty flag is not an authenticity or completeness guarantee.
    declared = None
    if len(header) >= 128:
        header_size, _, major, chunk_offset, count = struct.unpack_from("<I4H", header, 32)
        if (header_size, major, chunk_offset) == (128, 3, HEADER):
            declared = count
    valid_declared = 0
    for index, off in enumerate(range(HEADER, size - 512 + 1, CHUNK)):
        chunk = read(off, CHUNK)
        if chunk[:8] != CHUNK_MAGIC:
            continue
        outside = declared is not None and index >= declared
        if declared is not None and not outside and len(chunk) == CHUNK:
            valid_declared += 1
        for event in chunk_events(chunk.ljust(CHUNK, b"\0"), errors, f"{where} chunk @{off}",
                                  base=off if with_offsets else None):
            if outside:
                event["recovered"] = True
                event["recovery_basis"] = OUTSIDE_DECLARED_CHUNKS
            yield event
    if declared is not None and valid_declared < declared:
        errors.append(f"evtx: {where}: {declared - valid_declared} declared chunks missing, truncated or invalid")
