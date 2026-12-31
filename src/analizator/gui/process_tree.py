"""Reconstruct recorded Windows process relationships within one evidence scope."""
import json
import re
from dataclasses import dataclass, field
from typing import Any

from analizator.native_core import kernel
from analizator.plugins.standard.windows_evtx import sysmon_context

_parents = kernel("security_parents")
_cycles = kernel("process_cycles")

Row = dict[str, Any]
Key = tuple[str, str]
_ZERO = "00000000-0000-0000-0000-000000000000"


def scope(origin: object) -> tuple | None:
    if not isinstance(origin, dict):
        return None
    keys = ("evidence_id", "path_key", "partition", "volume", "snapshot", "shadow")
    ident, image, part, volume, snapshot, shadow = (origin.get(k) for k in keys)
    if (type(ident) is not int or ident <= 0 or not isinstance(image, str) or not re.fullmatch("[a-f0-9]{64}", image)
            or type(part) is not int or type(volume) is not int or not all(k in origin for k in keys)
            or (snapshot is not None and type(snapshot) is not str)
            or (shadow is not None and type(shadow) is not int)):
        return None
    return ident, image, part, volume, snapshot, shadow


def _text(value: object) -> str:
    return value if isinstance(value, str) and value.isprintable() and value != "-" else ""


def _pid(value: object) -> int | None:
    if isinstance(value, str) and re.fullmatch(r"0[xX][a-fA-F0-9]{1,8}|[0-9]{1,10}", value):
        value = int(value, 16 if value.lower().startswith("0x") else 10)
    return value if type(value) is int and 0 < value < 2**32 else None


def _path(value: str) -> str:
    return value.replace("\\", "/").removeprefix("//?/").casefold()


def matches(path: str, candidate: str) -> bool:
    left, right = _path(path), _path(candidate)
    if re.match("^[a-z]:/", left):
        return left == right
    return bool(left.startswith("/") and not left.startswith("//") and left != "/"
                and left == re.sub("^[a-z]:/", "/", right))


@dataclass
class Event:
    row: Row
    code: int
    fields: Row
    record: object

    @property
    def stamp(self) -> int | None:
        return self.row.get("ts_ns")

    def get(self, name: str) -> str:
        return _text(self.fields.get(name))


@dataclass
class Process:
    key: Key
    image: str = ""
    pid: int | None = None
    parent: Key | None = None
    events: list[Event] = field(default_factory=list)
    children: list[Key] = field(default_factory=list)
    start: Event | None = None
    uncertain: bool = False
    conflict: bool = False


@dataclass
class Forest:
    nodes: dict[Key, Process] = field(default_factory=dict)
    focus: list[tuple[Key, Event]] = field(default_factory=list)
    downloads: list[Row] = field(default_factory=list)
    incomplete: int = 0


def build(rows: list[Row], origin: object, path: str = "", selected: int | None = None) -> Forest:
    result = Forest()
    source = scope(origin)
    if source is None:
        return result
    nodes = result.nodes
    security = []
    downloads = []
    for row in rows:
        evtx = (row.get("module"), row.get("kind")) == ("windows.evtx", "evtx_event")
        if not evtx and row.get("kind") != "browser_download":
            continue
        if scope(row.get("_source_origin")) != source:
            continue
        try:
            data = json.loads(row["detail"])
        except (ValueError, KeyError, TypeError, RecursionError):
            result.incomplete += 1
            continue
        if not isinstance(data, dict):
            continue
        if not evtx:
            target = _text(data.get("target_path"))
            if row["id"] == selected and target:
                path = target
            if target:
                downloads.append((target, row, data))
            continue
        host = _text(data.get("computer")).casefold()
        code, fields = data.get("event_id"), data.get("fields")
        if not host or type(code) is not int or not isinstance(fields, dict):
            continue
        event = Event(row, code, fields, data.get("record_id"))
        if (code in (4688, 4689) and _text(data.get("channel")).lower() == "security"
                and _text(data.get("provider")).lower() == "microsoft-windows-security-auditing"):
            if type(event.stamp) is int:
                security.append((host, event))
            continue
        context = sysmon_context(data)
        if not context or (code not in (1, 3, 5, 11, 15, 22, 23, 26, 29) and row["id"] != selected):
            continue
        guid = context.get("process_guid")
        if not isinstance(guid, str) or guid == _ZERO:
            result.incomplete += 1
            continue
        key = host, guid
        node = nodes.setdefault(key, Process(key))
        node.events.append(event)
        if not node.start or code == 1:
            node.image = event.get("Image") or node.image
            node.pid = _pid(context.get("process_id")) or node.pid
        if code == 1:
            parent = context.get("parent_process_guid")
            if node.start and node.start.fields != fields:
                node.conflict = True
            node.start = event
            if isinstance(parent, str) and parent != _ZERO:
                node.parent = host, parent
                stub = nodes.setdefault(node.parent, Process(node.parent))
                stub.image = stub.image or event.get("ParentImage")
                stub.pid = stub.pid or _pid(context.get("parent_process_id"))

    _security_nodes(nodes, security)

    for node in nodes.values():
        node.events.sort(key=lambda e: (e.stamp is None, e.stamp or 0, e.row["id"]))
        if node.parent:
            parent_node = nodes[node.parent]
            if (node.conflict or parent_node.conflict or node.parent == node.key or
                    (node.start and parent_node.start and node.start.stamp is not None
                     and parent_node.start.stamp is not None and node.start.stamp < parent_node.start.stamp)):
                node.parent = None
                node.conflict = True

    _break_cycles(nodes)
    for node in nodes.values():
        if node.parent:
            nodes[node.parent].children.append(node.key)
        for event in node.events:
            target = {1: "Image", 11: "TargetFilename", 4688: "NewProcessName"}.get(event.code)
            if event.row["id"] == selected or (path and target and matches(path, event.get(target))):
                result.focus.append((node.key, event))
    result.focus.sort(key=lambda pair: (pair[1].stamp is None, pair[1].stamp or 0))
    # Download evidence for the selected file and executable paths in its ancestry.
    ancestry: set[Key] = set()
    related = set()
    for key, event in result.focus:
        if event.code == 11:
            related.add(_path(event.get("TargetFilename")))
        cursor: Key | None = key
        while cursor is not None and cursor not in ancestry:
            ancestry.add(cursor)
            related.add(_path(nodes[cursor].image))
            cursor = nodes[cursor].parent
    for target, row, data in downloads:
        if (path and matches(path, target)) or (_path(target) in related and re.match("^[a-z]:/", _path(target))):
            result.downloads.append({"row": row, "target": target, "data": data})
    return result


def _security_nodes(nodes: dict[Key, Process], security: list[tuple[str, Event]]) -> None:
    if _parents and security:
        # Intern paths after Python's Windows normalization and Unicode casefold.
        keys: dict[str, int] = {}

        def token(value: str) -> int:
            return keys.setdefault(value, len(keys) + 1)

        rows = [(e.stamp, token(host), _pid(e.fields.get("ProcessId")) or 0,
                 _pid(e.fields.get("NewProcessId")) or 0,
                 token(_path(e.get("NewProcessName"))) if e.get("NewProcessName") else 0,
                 token(_path(e.get("ParentProcessName"))), e.code == 4689) for host, e in security]
        try:
            starts = _parents(rows)
        except OverflowError:
            pass  # timestamps beyond i128 retain the reference implementation
        else:
            for index, parent in starts:
                host, event = security[index]
                key = host, f"4688/#{event.row['id']}"
                node = nodes[key] = Process(key, event.get("NewProcessName"), _pid(event.fields.get("NewProcessId")),
                                            start=event, events=[event])
                if parent is not None:
                    node.parent = host, f"4688/#{security[parent][1].row['id']}"
                    node.uncertain = True
            return
    # Security has no ProcessGuid. Require an earlier active PID and matching parent path.
    active: dict[tuple[str, int], Process] = {}
    for host, event in sorted(security, key=lambda pair: pair[1].stamp or 0):
        pid = _pid(event.fields.get("ProcessId"))
        if event.code == 4689:
            if pid:
                active.pop((host, pid), None)
            continue
        child = _pid(event.fields.get("NewProcessId"))
        key = host, f"4688/#{event.row['id']}"
        node = nodes[key] = Process(key, event.get("NewProcessName"), child, start=event, events=[event])
        parent_node = active.get((host, pid)) if pid else None
        if (parent_node and parent_node.start and parent_node.image and pid != child
                and _path(parent_node.image) == _path(event.get("ParentProcessName"))
                and (parent_node.start.stamp or 0) < (event.stamp or 0)):
            node.parent = parent_node.key
            node.uncertain = True
        if child:
            active[host, child] = node


def _break_cycles(nodes: dict[Key, Process]) -> None:
    if _cycles and nodes:
        keys = list(nodes)
        indexes = {key: i for i, key in enumerate(keys)}
        conflicts = _cycles([indexes[n.parent] if n.parent else None for n in nodes.values()])
        if conflicts is not None:
            for index in conflicts:
                nodes[keys[index]].conflict = True
                nodes[keys[index]].parent = None
            return
    # Break cyclic records before handing anything to Qt, including same-time events.
    done: set[Key] = set()
    for node in nodes.values():
        chain: set[Key] = set()
        current = node
        while current.parent and current.key not in done:
            chain.add(current.key)
            if current.parent in chain:
                for key in chain:
                    nodes[key].conflict = True
                    nodes[key].parent = None
                break
            current = nodes[current.parent]
        done.update(chain)
