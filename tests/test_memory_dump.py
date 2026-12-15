"""Memory dumps (T-059): formats, physical layer, streaming scan, worker and CLI."""
import json
import os
import random
import sqlite3

import pytest

from analizator import cli
from analizator.memory import scan as memscan
from analizator.memory.dump import UnsupportedDump, open_dump
from analizator.memory.formats import detect
from analizator.memory.layer import DumpFormatError, PhysicalLayer, Run
from analizator.memory.scan import Options, scan_dump
from tests import memory_build as mb

PAGE = mb.PAGE
MARK = b"ANALIZATOR_MEM_MARK"


def _open(data: bytes):
    return open_dump(lambda o, n: data[o:o + n], len(data))


def test_raw_is_flat():
    data = mb.page(b"\0", MARK) + mb.page(b"\x11")
    d = _open(data)
    assert d.kind == "raw" and d.layer.mapped == 2 * PAGE and d.layer.read(100, len(MARK)) == MARK


def test_lime_ranges_and_gap_reads_zero():
    data = mb.lime([(0x1000, mb.page(b"\x01")), (0x10000, mb.page(b"\x02", MARK))])
    d = _open(data)
    assert d.kind == "lime" and [(r.phys, r.length) for r in d.layer.runs] == [(0x1000, PAGE), (0x10000, PAGE)]
    assert d.layer.read(0x10000 + 100, len(MARK)) == MARK
    assert d.layer.read(0x1FFE, 4) == b"\x01\x01\0\0"  # end of run 1, then unmapped
    assert d.layer.file_offset(0x10000) == 32 * 2 + PAGE


def test_elf_core_with_vmcoreinfo():
    data = mb.elf_core([(0, mb.page(b"\x03")), (0x100000, mb.page(b"\x04", MARK))],
                       "OSRELEASE=6.8.0-155-generic\nPAGESIZE=4096\nSYMBOL(init_uts_ns)=ffffffff\n")
    d = _open(data)
    assert d.kind == "elfcore" and d.layer.read(0x100000 + 100, len(MARK)) == MARK
    assert d.meta["vmcoreinfo"] == {"OSRELEASE": "6.8.0-155-generic", "PAGESIZE": "4096"}
    assert d.meta["notes"] == {"VMCOREINFO": 1}


def test_elf_core_without_paddr_uses_vaddr():
    d = _open(mb.elf_core([(0x1000, mb.page(b"\x05")), (0x3000, mb.page(b"\x06"))], paddr=False))
    assert d.meta["addresses"] == "virtual" and [r.phys for r in d.layer.runs] == [0x1000, 0x3000]


def test_crash64_full():
    ft = 133_000_000_000_000_000  # FILETIME
    data = mb.crash64_full([(1, mb.page(b"\x07") * 2), (16, mb.page(b"\x08", MARK))], ft)
    d = _open(data)
    assert d.kind == "crashdump64" and d.meta["dump_type"] == "full" and d.meta["build"] == 19045
    assert d.meta["machine"] == "x64" and d.meta["system_time_ns"] == (ft - 116_444_736_000_000_000) * 100
    assert d.layer.read(16 * PAGE + 100, len(MARK)) == MARK and d.layer.file_offset(PAGE) == 0x2000


@pytest.mark.parametrize("dtype,kind", [(5, "bitmap"), (2, "kernel")])
def test_crash64_bitmap(dtype, kind):
    pages = {0: mb.page(b"\x09"), 1: mb.page(b"\x0a"), 9: mb.page(b"\x0b", MARK), 23: mb.page(b"\x0c")}
    d = _open(mb.crash64_bitmap(pages, 24, dtype))
    assert d.meta["dump_type"] == kind and [(r.phys // PAGE, r.length // PAGE) for r in d.layer.runs] == \
        [(0, 2), (9, 1), (23, 1)]
    assert d.layer.read(9 * PAGE + 100, len(MARK)) == MARK and d.layer.read(23 * PAGE, 1) == b"\x0c"
    assert bool(d.warnings) == (kind == "kernel")


def test_crash32_full():
    d = _open(mb.crash32_full([(2, mb.page(b"\x0d", MARK))]))
    assert d.kind == "crashdump32" and d.meta["machine"] == "x86" and d.layer.read(2 * PAGE + 100, 4) == MARK[:4]


@pytest.mark.parametrize("head,kind", [(b"AVML\x02\0\0\0", "avml"), (b"HIBR" + b"\0" * 60, "hiberfil"),
                                       (b"\xd2\xbe\xd2\xbe" + b"\0" * 60, "vmware-state"),
                                       (b"EVF\x09\x0d\x0a\xff\x00" + b"\0" * 60, "ewf"),
                                       (b"\x1f\x8b\x08\x00" + b"\0" * 60, "archive")])
def test_unsupported_formats_refused_with_hint(head, kind):
    assert detect(head) == kind
    with pytest.raises(UnsupportedDump, match=kind):
        _open(head + b"\0" * 4096)


def test_layer_rejects_overlap_and_outside_runs():
    with pytest.raises(DumpFormatError, match="overlapping"):
        PhysicalLayer(lambda o, n: b"", [Run(0, 0, 100), Run(50, 100, 100)], 1000)
    with pytest.raises(DumpFormatError, match="outside"):
        PhysicalLayer(lambda o, n: b"", [Run(0, 900, 200)], 1000)


def test_truncated_and_random_dumps_fail_cleanly():
    good = [mb.lime([(0, mb.page(b"\x01")), (PAGE * 4, mb.page(b"\x02"))]),
            mb.elf_core([(0, mb.page(b"\x03"))], "OSRELEASE=x\n"),
            mb.crash64_full([(0, mb.page(b"\x04"))]), mb.crash64_bitmap({3: mb.page(b"\x05")}, 8)]
    rnd = random.Random(58)
    for data in good:
        for _ in range(60):
            bad = bytearray(data[:rnd.randrange(8, len(data))])
            for _ in range(rnd.randrange(0, 8)):
                bad[rnd.randrange(len(bad))] = rnd.randrange(256)
            try:
                d = _open(bytes(bad))
                d.layer.read(0, 16)
            except DumpFormatError:
                pass


def test_scan_reports_hits_once_across_chunk_edges(monkeypatch):
    monkeypatch.setattr(memscan, "CHUNK", 3 * PAGE)
    monkeypatch.setattr(memscan, "OVERLAP", 256)
    buf = bytearray(5 * PAGE)
    spots = [10, 3 * PAGE - 265, 3 * PAGE - 200, 3 * PAGE - 10, 4 * PAGE + 200, 5 * PAGE - len(MARK)]
    for at in spots:
        buf[at:at + len(MARK)] = MARK
    d = _open(mb.lime([(0x100000, bytes(buf))]))
    banner = b"Linux version"
    errors: list[str] = []
    arts = list(scan_dump(d, Options([{"kind": "text", "value": MARK.decode(), "ignore_case": False}], None, True,
                                     100), errors))
    hits = sorted(a.data["phys"] for a in arts if a.kind == "memory_hit")
    assert hits == [0x100000 + at for at in spots]
    assert not errors and banner not in buf


def test_scan_yara_banners_and_limit():
    yx = pytest.importorskip("yara_x")
    import io

    comp = yx.Compiler()
    comp.add_source('rule mark { meta: severity = "medium" strings: $a = "ANALIZATOR_MEM_MARK" condition: $a }')
    buf = io.BytesIO()
    comp.build().serialize_into(buf)
    data = mb.page(b"\0", MARK) + mb.page(b"\0", b"Linux version 6.8.0-155-generic (buildd@x) #1 SMP PREEMPT")
    d = _open(mb.elf_core([(0x2000, data)]))
    arts = list(scan_dump(d, Options([], buf.getvalue(), True, 10), []))
    kinds = {a.kind: a for a in arts}
    assert kinds["yara_match"].data["severity"] == "medium" and kinds["yara_match"].data["phys"] == 0x2000 + 100
    assert kinds["kernel_banner"].data["os"] == "linux"
    errors: list[str] = []
    many = _open(b"".join(mb.page(b"\0", MARK) for _ in range(5)))
    got = list(scan_dump(many, Options([{"kind": "text", "value": "ANALIZATOR", "ignore_case": False}], None,
                                       False, 3), errors))
    assert len(got) == 3 and "limit of 3 hits" in errors[0]


def test_cli_memory_info_and_scan_in_worker(tmp_path, capsys):
    dump = tmp_path / "ram.lime"
    dump.write_bytes(mb.lime([(0, mb.page(b"\0")), (0x40000, mb.page(b"\0", MARK))]))
    assert cli.main(["memory", "info", str(dump), "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["format"] == "lime" and info["runs"] == 2 and info["max_address"] == 0x41000
    case = tmp_path / "case"
    rc = cli.main(["memory", "scan", str(dump), "--case", str(case), "--text", "ANALIZATOR_MEM", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["counts"] == {"memory_hit": 1}
    db = sqlite3.connect(case / "case.db")
    rows = db.execute("select kind, source_path, data from artifacts order by id").fetchall()
    assert [r[0] for r in rows] == ["memory_hit", "memory_dump"] and rows[0][1] == str(dump)
    assert json.loads(rows[0][2])["phys"] == 0x40000 + 100
    assert db.execute("select count(*) from evidence").fetchone()[0] == 1
    actions = [json.loads(line)["event"]["action"] for line in (case / "audit.jsonl").read_text().splitlines()]
    assert actions[-3:] == ["hash_done", "memory_scan_start", "memory_scan_done"]


def test_cli_memory_unsupported_is_an_error(tmp_path, capsys):
    dump = tmp_path / "hiberfil.sys"
    dump.write_bytes(b"HIBR" + b"\0" * 8192)
    assert cli.main(["memory", "info", str(dump)]) == 1
    assert "hibernation" in capsys.readouterr().err


SAMPLE_DIR = os.environ.get("ANALIZATOR_MEMORY_SAMPLE_DIR", "")


@pytest.mark.skipif(not os.path.isfile(os.path.join(SAMPLE_DIR, "guest.elf")),
                    reason="set ANALIZATOR_MEMORY_SAMPLE_DIR (scripts/memory_sample/build.sh)")
def test_real_qemu_dump_same_hits_in_every_format():
    seen = {}
    for name in ("guest.elf", "guest.lime", "guest.raw"):
        path = os.path.join(SAMPLE_DIR, name)
        with open(path, "rb") as fh:
            d = open_dump(lambda o, n, fh=fh: os.pread(fh.fileno(), n, o), os.path.getsize(path))
            arts = list(scan_dump(d, Options([{"kind": "text", "value": "ANALIZATOR_MEMORY_MARKER",
                                               "ignore_case": False}], None, True, 1000), []))
        seen[name] = sorted(a.data["phys"] for a in arts if a.kind == "memory_hit")
        assert any(a.data.get("banner", "").startswith("Linux version 6.") for a in arts)
    assert seen["guest.elf"] and seen["guest.elf"] == seen["guest.lime"] == seen["guest.raw"]
