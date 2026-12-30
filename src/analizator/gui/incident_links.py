"""Directed incident links derived from saved evidence, independently of display filters."""
from collections import defaultdict
from dataclasses import dataclass
import re

from analizator.gui.process_tree import build, scope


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
                        files.append((event.stamp, event.row["id"], (key[0], path), event))
        # A recorded write and a later launch at the same path do not establish file identity.
        writes = {}
        for _, _, key, event in sorted(files):
            if event.code in (23, 26):
                writes.pop(key, None)
            elif event.code == 11:
                writes[key] = event
            elif key in writes:
                connect(writes[key], event, "Sysmon 11 → 1 · same path after write", False)
    return dict(links)
