# FILE: src/analizator/plugins/standard/windows_evtx.py
"""Windows Event Logs (.evtx), detector `evtx` (T-056a): every record as an artifact.

Parsed in the worker by the own BinXML parser (evtx_file, evtx_binxml), read in 64 KiB chunks
from the evidence. Records recovered from chunk slack or undeclared chunks carry `recovered: true`. Notable event ids
get ATT&CK techniques and a severity; everything else is `info` for the timeline and Sigma
(detect/sigma_match.py maps channels and Sysmon/4688/4104 to Sigma log sources).
"""
import re
import struct
from collections.abc import Iterable, Iterator, Mapping
from typing import TYPE_CHECKING, Any

from analizator.artifacts.evtx_file import FILE_MAGIC, iter_file
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "windows.evtx"
KIND = "evtx_event"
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


# Verify the declared event source, not a filename or an Event ID in isolation.
# These names identify telemetry, not proof of authenticity or wrongdoing.
_SYSMON_PROVIDER = "microsoft-windows-sysmon"
_SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"
_SYSMON_EVENTS = {
    1: "process_create",
    2: "file_creation_time_changed",
    3: "network_connect",
    4: "service_state",
    5: "process_terminate",
    6: "driver_load",
    7: "image_load",
    8: "remote_thread",
    9: "raw_access_read",
    10: "process_access",
    11: "file_create",
    12: "registry_object",
    13: "registry_value_set",
    14: "registry_rename",
    15: "file_stream_create",
    16: "configuration_change",
    17: "pipe_create",
    18: "pipe_connect",
    19: "wmi_event_filter",
    20: "wmi_event_consumer",
    21: "wmi_consumer_binding",
    22: "dns_query",
    23: "file_delete_archived",
    24: "clipboard_change",
    25: "process_tampering",
    26: "file_delete",
    27: "file_block_executable",
    28: "file_block_shredding",
    29: "file_executable_detected",
    255: "error",
}
_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII | re.IGNORECASE)
_BAD_FILE_CHARS = frozenset('<>:"|?*#')


def _guid_field(value: object) -> str | None:
    if type(value) is not str or len(value) not in (36, 38):
        return None
    bare = value[1:-1] if value.startswith("{") and value.endswith("}") else value
    return bare.lower() if _GUID.fullmatch(bare) else None


def _pid_field(value: object) -> int | None:
    if type(value) is str and 0 < len(value) <= 10 and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 0 < value < 2**32 else None


def _basename_field(value: object) -> str | None:
    if type(value) is not str or len(value) > 1024 or "://" in value:
        return None
    basename = value.replace("\\", "/").rsplit("/", 1)[-1]
    if (0 < len(basename) <= 160 and basename not in (".", "..", "-") and basename.isprintable()
            and not _BAD_FILE_CHARS.intersection(basename)):
        return basename
    return None


def sysmon_context(ev: Mapping[str, object]) -> dict[str, str | int] | None:
    """Bounded secondary metadata for a standard Sysmon event; never changes the raw record.

    Process GUIDs let an analyst link events from the same process, unlike a reused PID.
    No command, URL, DNS query text, full path or registry value is copied to this summary.
    """
    channel, provider, event_id = ev.get("channel"), ev.get("provider"), ev.get("event_id")
    if (type(channel) is not str or channel.casefold() != _SYSMON_CHANNEL
            or type(provider) is not str or provider.casefold() != _SYSMON_PROVIDER
            or type(event_id) is not int or not 1 <= event_id <= 65535):
        return None
    details: dict[str, str | int] = {"event": _SYSMON_EVENTS.get(event_id, "other")}
    fields = ev.get("fields")
    if type(fields) is not dict:
        return details
    for keys, label, parse in (
            (("ProcessGuid", "ProcessGUID"), "process_guid", _guid_field),
            (("ProcessId", "ProcessID"), "process_id", _pid_field),
            (("Image",), "image_name", _basename_field),
    ):
        for key in keys:
            if (value := parse(fields.get(key))) is not None:
                details[label] = value
                break
    if event_id == 1:
        for keys, label, parse in (
                (("ParentProcessGuid", "ParentProcessGUID"), "parent_process_guid", _guid_field),
                (("ParentProcessId", "ParentProcessID"), "parent_process_id", _pid_field),
                (("ParentImage",), "parent_image_name", _basename_field),
        ):
            for key in keys:
                if (value := parse(fields.get(key))) is not None:
                    details[label] = value
                    break
    if event_id in (2, 11, 15, 23, 26, 27, 28, 29):
        if (filename := _basename_field(fields.get("TargetFilename"))) is not None:
            details["target_name"] = filename
    return details


def is_evtx(e: FileEntry) -> bool:
    return e.kind == "file" and e.size >= 4096 and e.path.lower().endswith((".evtx", ".evt_"))


def scan_evtx(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
              classified: bool = False, trace: Any = None) -> Iterator[Artifact]:
    for e in entries:
        named = is_evtx(e)
        if named or (classified and e.allocated and e.size >= 4096):
            if trace is not None:
                trace.record(e, detector="evtx", state="assigned")
            yield from scan_evtx_file(fs, e, errors, discovered=not named, discovery="standard_header",
                                      trace=trace)


def scan_evtx_file(fs: FileSystem, entry: FileEntry, errors: list[str], *,
                   discovered: bool = False, header: bytes = b"",
                   discovery: str = "deep_signature", trace: Any = None) -> Iterator[Artifact]:
    """Read an EVTX entry already selected by extension or by a separate signature probe."""
    before = len(errors), len(getattr(fs, "errors", ()))
    head = header
    incomplete = 0
    first_incomplete = None

    def read(off: int, n: int) -> bytes:
        if off == 0 and n <= len(head):
            return head[:n]
        expected = min(n, max(0, entry.size - off))
        data = bytes(fs.read(entry.path, off, expected))
        if len(data) != expected:
            raise OSError(f"short EVTX read at {off}: expected {expected}, got {len(data)}")
        return data

    try:
        head = read(0, 128)
        if not head.startswith(FILE_MAGIC):
            if trace is not None:
                trace.record(entry, detector="evtx", state="skipped", reason="not_evtx_header")
            if discovered:
                raise ValueError("invalid EVTX file header")
            return
        header_size, _, major, chunk_offset, _ = struct.unpack_from("<I4H", head, 32)
        if (header_size, major, chunk_offset) != (128, 3, 4096):
            if discovered:
                raise ValueError("unsupported EVTX file layout")
            # Retain recoverable named records, but do not claim clean coverage.
            errors.append(f"evtx: {entry.path}: nonstandard file header; record coverage is partial"[:300])
        for ev in iter_file(read, entry.size, errors, entry.path, with_offsets=True):
            if ev.get("coverage_warnings"):
                if not incomplete:
                    first_incomplete = ev.get("record_offset")
                incomplete += 1
            attack, sev = NOTABLE.get((str(ev["channel"]).lower(), ev["event_id"] or -1), ((), "info"))
            ts = ev.pop("time_ns")
            provenance = {"discovery": discovery} if discovered else {}
            context = sysmon_context(ev)
            if context is not None:
                ev["sysmon"] = context
            yield Artifact(MODULE, KIND, entry.path, ts,
                           {**ev, "severity": sev, "source_inode": entry.inode, **provenance}, attack)
    except (OSError, ValueError, RuntimeError, struct.error) as exc:
        errors.append(f"evtx: {entry.path}: {exc}"[:300])
    if incomplete:
        errors.append(f"{entry.path}: {incomplete} EVTX event(s) have incomplete fields or source values; "
                      f"first event at byte {first_incomplete}. See coverage_warnings on each event.")
    if trace is not None:
        if before == (len(errors), len(getattr(fs, "errors", ()))):
            trace.record(entry, detector="evtx", state="checked")
        else:
            trace.record(entry, detector="evtx", state="failed", reason="parser_warning")
