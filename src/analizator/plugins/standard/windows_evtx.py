# FILE: src/analizator/plugins/standard/windows_evtx.py
"""Windows Event Logs (.evtx), detector `evtx` (T-056a): every record as an artifact.

Parsed in the worker by the own BinXML parser (evtx_file, evtx_binxml), read in 64 KiB chunks
from the evidence. Records recovered from chunk slack or undeclared chunks carry `recovered: true`. Notable event ids
get ATT&CK techniques and a severity; everything else is `info` for the timeline and Sigma
(detect/sigma_match.py maps channels and Sysmon/4688/4104 to Sigma log sources).
"""
import struct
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
        if is_evtx(e):
            yield from scan_evtx_file(fs, e, errors)


def scan_evtx_file(fs: FileSystem, entry: FileEntry, errors: list[str], *,
                   discovered: bool = False, header: bytes = b"",
                   discovery: str = "deep_signature") -> Iterator[Artifact]:
    """Read an EVTX entry already selected by extension or by a separate signature probe."""
    def read(off: int, n: int) -> bytes:
        return header[:n] if off == 0 and n <= len(header) else bytes(fs.read(entry.path, off, n))

    try:
        if discovered:
            head = read(0, 128)
            # Strict file layout confirmation for extension-independent discovery.
            if len(head) != 128 or not head.startswith(FILE_MAGIC):
                raise ValueError("invalid EVTX file header")
            header_size, _, major, chunk_offset, _ = struct.unpack_from("<I4H", head, 32)
            if (header_size, major, chunk_offset) != (128, 3, 4096):
                raise ValueError("unsupported EVTX file layout")
        elif read(0, 8) != FILE_MAGIC:
            return
        for i, ev in enumerate(iter_file(read, entry.size, errors, entry.path, with_offsets=True)):
            if i >= MAX_EVENTS:
                errors.append(f"evtx: {entry.path}: more than {MAX_EVENTS} events, rest skipped")
                break
            attack, sev = NOTABLE.get((str(ev["channel"]).lower(), ev["event_id"] or -1), ((), "info"))
            ts = ev.pop("time_ns")
            provenance = {"discovery": discovery} if discovered else {}
            yield Artifact(MODULE, KIND, entry.path, ts,
                           {**ev, "severity": sev, "source_inode": entry.inode, **provenance}, attack)
    except (OSError, ValueError, RuntimeError) as exc:
        errors.append(f"evtx: {entry.path}: {exc}"[:300])
