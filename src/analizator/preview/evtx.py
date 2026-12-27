# FILE: src/analizator/preview/evtx.py
"""Windows Event Log (.evtx) preview (T-056b): events as a table, 500 per page, in place.

Same own parser as the `evtx` detector (artifacts/evtx_file.py), reading 64 KiB chunks from the
Source; recovered records are marked with their origin. Event data fields are shown as text,
nothing is resolved through message DLLs (none are read from the evidence).
"""
import json
from collections.abc import Iterator

from analizator.artifacts.evtx_file import FILE_MAGIC, OUTSIDE_DECLARED_CHUNKS, iter_file
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, Source
from analizator.timeutil import to_iso

NAME = "evtx"
PAGE = 500
MAX_FIELDS_TEXT = 1000


def probe(head: bytes, name: str) -> int:
    return 95 if head.startswith(FILE_MAGIC) else 0


def render(src: Source, opts: Options) -> Iterator[Block]:
    errors: list[str] = []
    first = opts.page * PAGE
    rows, total, recovered, outside_count = [], 0, 0, 0
    ids: dict[int, int] = {}
    channels: set[str] = set()
    for ev in iter_file(src.read, src.size, errors, src.name):
        outside = ev.get("recovery_basis") == OUTSIDE_DECLARED_CHUNKS
        if first <= total < first + PAGE:
            fields = json.dumps(ev["fields"], ensure_ascii=False)
            rows.append([total + 1, "" if ev["time_ns"] is None else to_iso(ev["time_ns"]), ev["event_id"],
                         ev["level"], ev["provider"], ev["computer"], ev["record_id"],
                         "Outside declared chunks" if outside else "yes" if ev["recovered"] else "",
                         fields[:MAX_FIELDS_TEXT]])
        total += 1
        recovered += ev["recovered"] and not outside
        outside_count += outside
        channels.add(str(ev["channel"]))
        if ev["event_id"] is not None:
            ids[ev["event_id"]] = ids.get(ev["event_id"], 0) + 1
    top = ", ".join(f"{k} ({v})" for k, v in sorted(ids.items(), key=lambda x: -x[1])[:15])
    yield blocks.properties("Windows Event Log", [("channel", ", ".join(sorted(channels))), ("events", total),
                                                  ("recovered from slack", recovered),
                                                  ("outside declared chunks", outside_count), ("most frequent ids", top)])
    pages = max(1, (total + PAGE - 1) // PAGE)
    yield blocks.nav(min(opts.page, pages - 1), pages, "page")
    yield blocks.table("Events", ["#", "Time (UTC)", "Event ID", "Level", "Provider", "Computer", "Record",
                                  "Recovered", "Fields"], rows)
    if errors:
        yield blocks.findings("Damaged parts", [blocks.finding("info", "evtx", e) for e in errors[:50]])
