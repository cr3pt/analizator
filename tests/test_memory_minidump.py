"""Process minidumps (T-059g): parser, memory info/scan on MDMP, detector `minidump` on a disk image."""
import json
import random
import shutil
import sqlite3
import subprocess

import pytest

from analizator import cli
from analizator.memory.dump import open_dump
from analizator.memory.layer import DumpFormatError
from analizator.memory.scan import Options, scan_dump
from tests import memory_build as mb

LSASS = ["C:\\Windows\\System32\\lsass.exe", "C:\\Windows\\System32\\ntdll.dll", "C:\\Windows\\System32\\lsasrv.dll"]
MARK = b"ANALIZATOR_MDMP_MARK"


def _open(data: bytes):
    return open_dump(lambda o, n: data[o:o + n], len(data))


def test_minidump_parse_and_scan_virtual_addresses():
    data = mb.minidump(LSASS, [(0x10000, mb.page(b"\0")), (0x7FFE0000, mb.page(b"\0", MARK))])
    d = _open(data)
    m = d.meta
    assert d.kind == "minidump" and m["lsass"] and m["pid"] == 672 and m["arch"] == "x64"
    assert m["os_version"] == "10.0.19045" and m["main_module"].endswith("lsass.exe") and m["modules"] == 3
    assert m["module_list"][2]["key"] == "5E000002" + format(0x80002, "x")
    assert m["dump_time_ns"] == 1734260000 * 10**9 and m["process_create_time_ns"] == 1734250000 * 10**9
    assert any("LSASS" in w for w in d.warnings)
    hits = [a for a in scan_dump(d, Options([{"kind": "text", "value": MARK.decode(), "ignore_case": False}],
                                            None, False, 10), []) if a.kind == "memory_hit"]
    assert [h.data["phys"] for h in hits] == [0x7FFE0000 + 100]


def test_minidump_without_memory_is_info_only():
    d = _open(mb.minidump(["C:\\app\\crashy.exe"], []))
    assert d.layer.mapped == 0 and not d.meta["lsass"] and "no process memory" in d.warnings[0]


def test_minidump_garbage_fails_cleanly():
    data = mb.minidump(LSASS, [(0x1000, mb.page(b"\1"))])
    rnd = random.Random(7)
    for _ in range(200):
        bad = bytearray(data[:rnd.randrange(16, len(data))])
        for _ in range(rnd.randrange(0, 6)):
            bad[rnd.randrange(4, len(bad))] = rnd.randrange(256)
        try:
            _open(bytes(bad))
        except DumpFormatError:
            pass


def test_cli_memory_scan_lsass_dump_is_high(tmp_path, capsys):
    dump = tmp_path / "lsass.dmp"
    dump.write_bytes(mb.minidump(LSASS, [(0x10000, mb.page(b"\0", MARK))]))
    case = tmp_path / "case"
    assert cli.main(["memory", "scan", str(dump), "--case", str(case), "--json"]) == 0
    capsys.readouterr()
    row = sqlite3.connect(case / "case.db").execute(
        "select data, attack, timestamp_ns from artifacts where kind = 'memory_dump'").fetchone()
    assert json.loads(row[0])["severity"] == "high" and json.loads(row[1]) == ["T1003.001"]
    assert row[2] == 1734260000 * 10**9


@pytest.mark.skipif(not shutil.which("mkfs.ext4"), reason="needs mkfs.ext4 (e2fsprogs)")
def test_detector_minidump_on_disk(tmp_path, capsys):
    root = tmp_path / "root"
    (root / "Temp").mkdir(parents=True)
    (root / "Temp" / "out.bin").write_bytes(mb.minidump(LSASS, [(0x10000, mb.page(b"\0"))]))
    (root / "Temp" / "app.dmp").write_bytes(mb.minidump(["C:\\app\\crashy.exe"], []))
    (root / "Temp" / "fake.dmp").write_bytes(b"MDMP" + b"\xff" * 60)
    disk = tmp_path / "disk.raw"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(root), str(disk), "4M"], check=True)
    case = tmp_path / "case"
    assert cli.main(["scan", str(disk), "--case", str(case)]) == 0
    err = capsys.readouterr().err
    rows = {p: (json.loads(d), json.loads(a)) for p, d, a in sqlite3.connect(case / "case.db").execute(
        "select source_path, data, attack from artifacts where kind = 'minidump'")}
    assert rows["/Temp/out.bin"][0]["severity"] == "high" and rows["/Temp/out.bin"][1] == ["T1003.001"]
    assert rows["/Temp/app.dmp"][0]["severity"] == "low" and rows["/Temp/app.dmp"][0]["module_names"] == ["C:\\app\\crashy.exe"]
    assert "/Temp/fake.dmp" not in rows and "fake.dmp: minidump" in err


def test_real_breakpad_minidump_matches_stackwalk():
    from pathlib import Path

    data = (Path(__file__).parent / "data" / "breakpad_minidump2.dmp").read_bytes()
    d = _open(data)
    m = d.meta
    assert (m["arch"], m["processors"], m["os_version"], m["pid"], m["threads"]) == ("x86", 1, "5.1.2600", 3932, 2)
    # minidump2.stackwalk.out "Loaded modules" (base - end) and "Process uptime: 0 seconds"
    want = {"test_app.exe": (0x400000, 0x42CFFF), "dbghelp.dll": (0x59A60000, 0x59B00FFF),
            "ole32.dll": (0x774E0000, 0x7761CFFF), "kernel32.dll": (0x7C800000, 0x7C8F3FFF),
            "ntdll.dll": (0x7C900000, 0x7C9AFFFF)}
    got = {x["name"].rsplit("\\", 1)[-1]: (int(x["base"], 16), int(x["base"], 16) + x["size"] - 1)
           for x in m["module_list"]}
    assert m["modules"] == 13 and all(got[k] == v for k, v in want.items())
    assert m["process_create_time_ns"] == m["dump_time_ns"] and not m["lsass"] and d.layer.mapped > 0
