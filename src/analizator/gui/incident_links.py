"""Directed incident links derived from saved evidence, independently of display filters."""
import re
from collections import defaultdict
from dataclasses import dataclass

from analizator.gui.process_tree import build, scope
from analizator.native_core import kernel

_file_links = kernel("file_links")


@dataclass(frozen=True, slots=True)
class Link:
    source: int
    target: int
    reason: str
    automatic: bool

    def other(self, ident):
        return self.target if ident == self.source else self.source


def _path(value):
    path = value.replace("\\", "/").removeprefix("//?/").casefold()
    return path if re.match(r"^[a-z]:/.+", path) else ""


def _pairs(files):
    if _file_links:
        try:
            return _file_links(files)
        except OverflowError:
            pass  # Older cases may contain dates outside the signed nanosecond range.
    writes = {}
    pairs = []
    for stamp, ident, key, code in sorted(files):
        if code in (23, 26):
            writes.pop(key, None)
        elif code == 11:
            writes[key] = stamp, ident
        elif key in writes and writes[key][0] < stamp:
            pairs.append((writes[key][1], ident))
    return pairs


def reconstruct(rows):
    groups = defaultdict(list)
    for row in rows:
        if (row.get("module") != "windows.evtx" or row.get("kind") != "evtx_event"
                or type(row.get("ts_ns")) is not int):
            continue
        key = scope(row.get("_source_origin"))
        if key is not None:
            groups[key].append(row)

    links = defaultdict(list)

    def connect(first, second, reason, automatic):
        if first.stamp >= second.stamp:
            return
        edge = Link(first.row["id"], second.row["id"], reason, automatic)
        links[edge.source].append(edge)
        links[edge.target].append(edge)

    for group in groups.values():
        nodes = build(group, group[0]["_source_origin"]).nodes
        ends = {key: min(e.stamp for e in node.events if e.code == 5)
                for key, node in nodes.items() if any(e.code == 5 for e in node.events)}
        files = []
        paths = {}
        for key, node in nodes.items():
            if node.conflict:
                continue
            start = node.start
            parent = nodes.get(node.parent)
            if (start and parent and parent.start and not parent.conflict
                    and (parent.key not in ends or ends[parent.key] > start.stamp)):
                if node.uncertain:
                    connect(parent.start, start, "Security 4688 · parent PID and path", False)
                else:
                    connect(parent.start, start, "Sysmon 1 · ProcessGuid → ParentProcessGuid", True)
            for event in node.events:
                if key in ends and event.stamp > ends[key]:
                    continue
                if start and event.code not in (1, 4688):
                    connect(start, event, f"Sysmon 1 → {event.code} · ProcessGuid", True)
                if event.code in (1, 11, 23, 26):
                    path = _path(event.get("Image" if event.code == 1 else "TargetFilename"))
                    if path:
                        token = paths.setdefault((key[0], path), len(paths))
                        files.append((event.stamp, event.row["id"], token, event.code))
        # A recorded write and a later launch at the same path do not establish file identity.
        for source, target in _pairs(files):
            edge = Link(source, target, "Sysmon 11 → 1 · same path after write", False)
            links[source].append(edge)
            links[target].append(edge)
    return dict(links)
