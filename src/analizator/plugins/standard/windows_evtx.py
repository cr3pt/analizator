# FILE: src/analizator/plugins/standard/windows_evtx.py
"""Windows Event Logs (.evtx), detector `evtx` (T-056a): every record as an artifact.

Parsed in the worker by the own BinXML parser (evtx_file, evtx_binxml), read in 64 KiB chunks
from the evidence. Records recovered from chunk slack or undeclared chunks carry `recovered: true`. Notable event ids
get ATT&CK techniques and a severity; everything else is `info` for the timeline and Sigma
(detect/sigma_match.py maps channels and Sysmon/4688/4104 to Sigma log sources).
"""
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.artifacts.evtx_file import FILE_MAGIC, iter_file
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "windows.evtx"
KIND = "evtx_event"
MAX_EVENTS = 5_000_000  # per file
# (channel lower-case, event id) -> (ATT&CK, severity); only what is notable on its own
NOTABLE: dict[tuple[str, int], tuple[tuple[str, ...], str]] = {
    ("security", 1102): (("T1070.001",), "high"), ("system", 104): (("T1070.001",), "high"),
    ("security", 4625): (("T1110",), "low"), ("security", 4720): (("T1136.001",), "medium"),
    ("security", 4732): (("T1098",), "medium"), ("security", 4728): (("T1098",), "medium"),
    ("security", 4756): (("T1098",), "medium"), ("security", 4697): (("T1543.003",), "medium"),
    ("system", 7045): (("T1543.003",), "medium"), ("security", 4698): (("T1053.005",), "medium"),
    ("security", 4648): (("T1078",), "low"), ("security", 4624): (("T1078",), "info"),
    ("microsoft-windows-powershell/operational", 4104): (("T1059.001",), "low"),
}


def is_evtx(e: FileEntry) -> bool:
    return e.kind == "file" and e.size >= 4096 and e.path.lower().endswith((".evtx", ".evt_"))


def scan_evtx(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if not is_evtx(e):
            continue

        def read(off: int, n: int, path: str = e.path) -> bytes:
            return bytes(fs.read(path, off, n))

        try:
            if read(0, 8) != FILE_MAGIC:
                continue
            for i, ev in enumerate(iter_file(read, e.size, errors, e.path, with_offsets=True)):
                if i >= MAX_EVENTS:
                    errors.append(f"evtx: {e.path}: more than {MAX_EVENTS} events, rest skipped")
                    break
                attack, sev = NOTABLE.get((str(ev["channel"]).lower(), ev["event_id"] or -1), ((), "info"))
                ts = ev.pop("time_ns")
                yield Artifact(MODULE, KIND, e.path, ts, {**ev, "severity": sev, "source_inode": e.inode}, attack)
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(f"evtx: {e.path}: {exc}"[:300])
