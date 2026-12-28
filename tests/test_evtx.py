# FILE: tests/test_evtx.py
"""Windows Event Logs (T-056): own BinXML parser, detector `evtx`, preview, Sigma on Windows events."""
import gzip
import json
import random
from pathlib import Path
from typing import Any

import pytest

from analizator.artifacts.evtx_file import CHUNK, HEADER, iter_file
from analizator.contracts.types import FileEntry
from analizator.detect import sigma_match
from analizator.plugins.standard import windows_evtx
from analizator.preview import run as prun
from analizator.preview.plugin import Options
from analizator.preview.validate import Collector
from tests.test_preview import MemSource

DATA = Path(__file__).parent / "data"
SEC = gzip.decompress((DATA / "evtx" / "security.evtx.gz").read_bytes())
SYS = gzip.decompress((DATA / "evtx" / "system.evtx.gz").read_bytes())


def events(data: bytes, errors: list[str] | None = None) -> list[dict[str, Any]]:
    return list(iter_file(lambda o, n: data[o:o + n], len(data), errors if errors is not None else [], "x"))


def test_security_log() -> None:
    errors: list[str] = []
    evs = events(SEC, errors)
    live = [e for e in evs if not e["recovered"]]
    assert (len(live), len(evs) - len(live)) == (2261, 25) and not errors
    first = live[0]
    assert (first["event_id"], first["record_id"], first["channel"], first["computer"]) == \
        (4608, 1, "Security", "37L4247F27-25")
    assert first["provider"] == "Microsoft-Windows-Security-Auditing" and first["time_ns"] == 1468001571681640800
    logon = next(e for e in live if e["event_id"] == 4624)
    assert {"TargetUserName", "LogonType", "IpAddress", "LogonProcessName"} <= logon["fields"].keys()
    assert sorted({e["record_id"] for e in live}) == list(range(1, 2262))


def test_system_log_classic_and_userdata() -> None:
    evs = events(SYS)
    assert len(evs) == 1601 and not any(e["recovered"] for e in evs)
    by = {e["record_id"]: e for e in evs}
    assert by[12091]["fields"]["Data"] == ["", "", "", "", "1039089", "60", "300 Eastern Standard Time"]  # string array
    assert "Data" not in by[12141]["fields"]  # optional substitution without a value is left out
    assert by[12054]["fields"] == {"param1": "Disk Defragmenter", "param2": "running",
                                   "Binary": "6400650066007200610067007300760063002F0034000000"}
    assert by[12155]["fields"]["CachingSubsystemState"] == "false"


def test_matches_libevtx_when_installed() -> None:
    """libevtx-python (C, no wheels for 3.15) as an independent reference, where it can be built."""
    pyevtx = pytest.importorskip("pyevtx")
    import io
    from xml.etree import ElementTree as ET

    f = pyevtx.file()
    f.open_file_object(io.BytesIO(SEC))
    mine = {e["record_id"]: e for e in events(SEC) if not e["recovered"]}
    for i in range(f.number_of_records):
        r = f.get_record(i)
        try:
            root = ET.fromstring(r.xml_string)
        except ET.ParseError:  # libevtx writes control characters unescaped in a few records
            continue
        named = {d.get("Name"): (d.text or "").strip() for d in root.iter() if d.tag.endswith("}Data") and d.get("Name")}
        m = mine[r.identifier]
        assert m["event_id"] == r.event_identifier and m["computer"] == r.computer_name
        assert {k: v.replace("\r\n", "\n") for k, v in m["fields"].items() if k in named} == named


def test_damaged_files_do_not_raise() -> None:
    rnd = random.Random(7)
    for _ in range(30):
        b = bytearray(SEC[:HEADER + 3 * CHUNK])
        for _ in range(200):
            b[rnd.randrange(HEADER, len(b))] = rnd.randrange(256)
        errors: list[str] = []
        evs = events(bytes(b), errors)
        assert len(evs) < 2286
    assert events(SEC[:HEADER + 1000]) == []
    errors = []
    assert events(b"MZ" + SEC[2:], errors) == [] and "no ElfFile header" in errors[0]


class Fs:
    fs_type = "ntfs"

    def read(self, path: str, offset: int, size: int) -> bytes:
        return (SEC if "Security" in path else SYS)[offset:offset + size]


def test_detector_artifacts() -> None:
    entries = [FileEntry("/Windows/System32/winevt/Logs/Security.evtx", 1, "file", len(SEC)),
               FileEntry("/Windows/System32/winevt/Logs/System.evtx", 2, "file", len(SYS)),
               FileEntry("/notes.txt", 3, "file", 10)]
    errors: list[str] = []
    arts = list(windows_evtx.scan_evtx(Fs(), entries, errors))  # type: ignore[arg-type]
    assert len(arts) == 2286 + 1601 and not errors
    grp = next(a for a in arts if a.data["event_id"] == 4732)
    assert grp.attack == ("T1098",) and grp.data["severity"] == "medium" and grp.module == "windows.evtx"
    svc = next(a for a in arts if a.data["event_id"] == 7045)
    assert svc.attack == ("T1543.003",) and "ServiceName" in svc.data["fields"]  # type: ignore[operator]
    assert all(a.timestamp_ns for a in arts) and json.dumps([a.data for a in arts])


def test_preview_pages() -> None:
    col = Collector()
    prun.emit(prun.render(MemSource(SYS, "System.evtx"), "auto", Options(page=3)), "/System.evtx", col.add)
    res = col.result()
    assert res.plugin == "evtx"
    t = {b.get("title"): b for b in res.blocks}
    props = dict(map(tuple, t["Windows Event Log"]["items"]))
    assert props["events"] == 1601 and props["channel"] == "System" and props["most frequent ids"].startswith("7036")
    nav = next(b for b in res.blocks if b["type"] == "nav")
    assert (nav["page"], nav["pages"]) == (3, 4) and len(t["Events"]["rows"]) == 101
    assert t["Events"]["rows"][0][0] == 1501


def art(i: int, channel: str, provider: str, eid: int, fields: dict[str, Any]) -> dict[str, Any]:
    return {"id": i, "module": "windows.evtx", "kind": "evtx_event", "source_path": f"/{channel}.evtx",
            "timestamp_ns": 10**18, "data": {"event_id": eid, "provider": provider, "channel": channel,
                                            "computer": "PC", "record_id": i, "fields": fields}}


ARTS = [
    art(1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", 1,
        {"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /priv", "User": "PC\\jan"}),
    art(2, "Security", "Microsoft-Windows-Security-Auditing", 4688,
        {"NewProcessName": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami.exe -priv",
         "SubjectUserName": "jan", "SubjectDomainName": "PC"}),
    art(3, "Security", "Microsoft-Windows-Eventlog", 1102, {"SubjectUserName": "jan"}),
    art(4, "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 4104,
        {"ScriptBlockText": "Invoke-Mimikatz -Command 'sekurlsa::logonpasswords'"}),
    art(5, "System", "Service Control Manager", 7045, {"ServiceName": "BTOBTO", "ImagePath": "x"}),
    art(6, "Security", "Microsoft-Windows-Security-Auditing", 4688,  # 4688 without /priv: no match
        {"NewProcessName": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"}),
    art(7, "Application", "Microsoft-Windows-Eventlog", 1102, {}),  # wrong service for the rule
]


def test_sigma_windows_rules() -> None:
    rs = sigma_match.load_rules(str(DATA / "sigma" / "windows"))
    assert len(rs.rules) == 4 and not rs.skipped
    hits = sorted((m.data["artifact_id"], m.data["title"]) for m in sigma_match.match(rs.rules, ARTS))
    assert hits == [(1, "Security Privileges Enumeration Via Whoami.EXE"),
                    (2, "Security Privileges Enumeration Via Whoami.EXE"),
                    (3, "Security Eventlog Cleared"), (4, "Potential Invoke-Mimikatz PowerShell Script"),
                    (5, "smbexec.py Service Installation")]
    ev = sigma_match.to_event(ARTS[1])
    assert ev is not None and ev.fields["Image"].endswith("whoami.exe") and ev.fields["User"] == "PC\\jan"
    assert ev.product == "windows" and ev.categories == {"process_creation"} and ev.services == {"security"}


def test_undeclared_chunk_visible_but_not_aggregated() -> None:
    import struct

    from analizator.detect.evtx_rules import Pack
    from analizator.timeline import evtx_record_status
    from tests.test_multihost_case import fixture_evtx

    def chunk(rid: int) -> bytes:
        return fixture_evtx("lab", "Security", rid, [(18_000_000_000_000_000 + rid, 4624, {})])[HEADER:]

    header = bytearray(SEC[:HEADER])
    struct.pack_into("<I4H", header, 32, 128, 1, 3, HEADER, 1)
    struct.pack_into("<I", header, 120, 1)
    sample = bytes(header) + chunk(1) + chunk(2)
    a, b = events(sample)
    assert a["recovered"] is False
    assert b["recovered"] is True
    assert evtx_record_status("windows.evtx", "evtx_event", b) == "outside_declared_chunks"

    collector = Collector()
    prun.emit(prun.render(MemSource(sample, "Security.evtx"), "auto", Options()), "/Security.evtx", collector.add)
    tables = {block.get("title"): block for block in collector.result().blocks}
    props = dict(map(tuple, tables["Windows Event Log"]["items"]))
    assert props["outside declared chunks"] == 1 and props["recovered from slack"] == 0
    assert tables["Events"]["rows"][1][7] == "Outside declared chunks"

    def matches(rows: list[dict[str, Any]], *, correlate: bool = True) -> list:
        pack = Pack()
        pack.add({"title": "Login", "name": "login",
                  "detection": {"e": {"EventID": 4624}, "condition": "e"}}, "login")
        if correlate:
            pack.add({"title": "Two logins", "correlation": {"type": "event_count", "rules": ["login"],
                      "group-by": ["Computer"], "timespan": "5s", "condition": {"gte": 2}}}, "pair")
        assert not pack.skipped
        return list(pack.match({"id": r["record_id"], "timestamp_ns": r["time_ns"], "source_path": "/Security.evtx",
                                "data": r} for r in rows))

    assert any(hit.data.get("correlation") == "event_count" for hit in matches([a, {**a, "record_id": 2}]))
    hits = matches([a, b])
    assert not any(hit.data.get("correlation") for hit in hits)
    # A correlation dependency is hidden in the combined pack. Verify the
    # per-record result with the same rule enabled as a standalone rule.
    individual = matches([a, b], correlate=False)
    assert any(hit.data.get("recovery_basis") == "outside_declared_chunks" for hit in individual)
