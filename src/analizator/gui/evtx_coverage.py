"""Observed EVTX records by scan source and log, not a completeness or activity verdict."""
import re
from collections.abc import Iterable
from dataclasses import dataclass

from analizator.commands_fs import printable
from analizator.gui.casedata import Evidence, evtx_scan_origin, registered_evtx_evidence
from analizator.gui.i18n import tr
from analizator.timeutil import to_iso

COLUMNS = [
    ("evidence", "Recorded evidence"), ("channel", "EVTX channel"), ("status", "EVTX record status"),
    ("count", "Records"), ("first", "First observed (UTC)"), ("last", "Last observed (UTC)"),
    ("no_time", "Records without time"), ("view", "Partition / volume / snapshot"),
    ("path", "Path"), ("inode", "Inode"), ("scan", "Scan source ID"),
]
_SCAN_ID = re.compile(r"[0-9a-f]{64}")


@dataclass(slots=True)
class Observations:
    count: int = 0
    no_time: int = 0
    first: int | None = None
    last: int | None = None

    def add(self, ns: object) -> None:
        self.count += 1
        if type(ns) is not int:
            self.no_time += 1
            return
        self.first = ns if self.first is None else min(self.first, ns)
        self.last = ns if self.last is None else max(self.last, ns)


def _view(origin: dict) -> str:
    fields = []
    for key, label in (("partition", "Partition"), ("volume", "Volume"),
                       ("snapshot", "Snapshot"), ("shadow", "Shadow copy")):
        val = origin.get(key)
        if type(val) in (str, int):
            fields.append(f"{tr(label)} {printable(str(val))}")
    return " · ".join(fields) or tr("Not recorded")


def coverage(rows: Iterable[dict], evidence: Iterable[Evidence]) -> tuple[list[dict], list[int]]:
    entries = {item.id: item for item in evidence}
    seen: set[int] = set()
    grouped: dict[tuple[str, ...], Observations] = {}
    for row in rows:
        if (row.get("module"), row.get("kind")) != ("windows.evtx", "evtx_event"):
            continue
        token = row.get("_evtx_scan_source")
        scan = token if isinstance(token, str) and _SCAN_ID.fullmatch(token) else ""
        inode = row.get("_evtx_inode")
        inode = str(inode) if type(inode) is int and inode >= 0 else ""
        origin = evtx_scan_origin(row)
        ident = origin.get("evidence_id")
        if type(ident) is int and ident in entries and registered_evtx_evidence(row, (entries[ident],)):
            seen.add(ident)
            evidence_label = printable(entries[ident].label)
        else:
            evidence_label = tr("No recorded evidence link")
        path = row.get("_evtx_source_path", row.get("path")) or ""
        channel = row.get("_evtx_channel") or ""
        status = row.get("evtx_record_status") or tr("Unknown EVTX record status")
        key = (evidence_label, scan, _view(origin), path, inode, channel, status)
        if key not in grouped:
            grouped[key] = Observations()
        grouped[key].add(row.get("ts_ns"))
    out = []
    for key, obs in sorted(grouped.items()):
        row = dict(zip(("evidence", "scan", "view", "path", "inode", "channel", "status"),
                       key, strict=True))
        # Legacy records lacking a scan source may be from different volumes with the same paths.
        # Do not publish a combined date interval as if those records shared a source.
        scoped = bool(row["scan"] and row["path"])
        row.update(scan=row["scan"] or tr("Unattributed records"),
                   path=printable(row["path"]) or tr("Not recorded"),
                   inode=row["inode"] or tr("Not recorded"),
                   channel=printable(row["channel"]) or tr("Not recorded"),
                   count=obs.count, no_time=obs.no_time,
                   first=to_iso(obs.first) if scoped and obs.first is not None else "—",
                   last=to_iso(obs.last) if scoped and obs.last is not None else "—")
        out.append(row)
    return out, sorted(entries.keys() - seen)
