import hashlib
import os
import sqlite3
import struct
import sys

import pytest

from analizator import commands_fs
from analizator.cli import main
from analizator.contracts.types import FileEntry
from analizator.gui.model import (
    MAX_PREVIEW,
    Session,
    as_text,
    format_meta,
    hexdump,
    human_size,
    load_artifacts,
)

NS = 1_000_000_000
TREE = {
    "/zeta": ("dir", b"", 1 * NS, True),
    "/zeta/inner.txt": ("file", b"inner", 2 * NS, True),
    "/alpha.txt": ("file", b"hello world\n", 3 * NS, True),
    "/Beta.bin": ("file", b"\x00\x01\x02" * 10, 4 * NS, True),
    "/gone.txt": ("file", b"x", 5 * NS, False),
    "/evil\x1b[31mname": ("file", b"zz", 6 * NS, True),
    "/big.dat": ("file", b"A" * (MAX_PREVIEW + 100), 7 * NS, True),
    "/lnk": ("symlink", b"", 8 * NS, True),
}


class FakeFs:
    fs_type = "fake"

    def _entry(self, p):
        kind, data, ts, alloc = TREE[p]
        return FileEntry(p, hash(p) % 1000, kind, len(data), alloc, mtime_ns=ts, btime_ns=ts)

    def walk(self, path="/"):
        base = path.rstrip("/")
        kids = sorted(p for p in TREE if p.rsplit("/", 1)[0] == base)
        for p in kids:
            yield self._entry(p)
        for p in kids:
            if TREE[p][0] == "dir":
                yield from self.walk(p)

    def read(self, path, offset, size):
        return TREE[path][1][offset : offset + size]

    def stat(self, path):
        return self._entry(path)

    def xattrs(self, path):
        if path == "/alpha.txt":
            return {"com.apple.quarantine": b"0081;5f;Safari;", "bad\x1bname": b"x"}
        raise OSError("no xattrs")


@pytest.fixture
def factory(monkeypatch):
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)  # FakeFs lives in this process


@pytest.fixture
def blank(tmp_path):
    p = tmp_path / "blank.dd"
    p.write_bytes(bytes(64 * 512))
    return str(p)


@pytest.fixture
def mbr(tmp_path):
    p = tmp_path / "mbr.dd"
    data = bytearray(64 * 512)
    data[446 + 4] = 0x83
    struct.pack_into("<II", data, 446 + 8, 8, 16)
    data[510:512] = b"\x55\xaa"
    p.write_bytes(bytes(data))
    return str(p)


def test_hexdump_exact_format():
    out = hexdump(b"ABC\x00\xffxyz0123456789!", base=0x10)
    first, second = out.splitlines()
    assert first == "00000010  41 42 43 00 ff 78 79 7a 30 31 32 33 34 35 36 37  |ABC..xyz01234567|"
    assert second == "00000020  38 39 21" + " " * 41 + "|89!|"
    assert hexdump(b"") == ""


def test_as_text_binary_controls_and_invalid_utf8():
    assert as_text(b"abc\x00def") is None
    assert as_text(b"a\x1b[31mb\r\n\tc") == "a\\u001b[31mb\\u000d\n\tc"
    assert as_text(b"ok \xff") == "ok \ufffd"
    assert as_text("zolw-\u017c".encode()) == "zolw-\u017c"


def test_human_size():
    assert [human_size(n) for n in (0, 1023, 1024, 1536, 5 * 1024**2)] == ["0 B", "1023 B", "1.0 KiB", "1.5 KiB", "5.0 MiB"]


def test_session_whole_image_children_sorted_and_sanitised(blank, factory):
    s = Session(blank, tz="Europe/Warsaw")
    assert s.partitions == () and s.open_partition(None) == "fake"
    rows = s.children("/")
    assert [r.name for r in rows][:3] == ["zeta", "alpha.txt", "Beta.bin"]
    assert rows[0].is_dir and not rows[1].is_dir
    names = {r.name for r in rows}
    assert "evil\\u001b[31mname" in names and all("\x1b" not in n for n in names)
    assert next(r for r in rows if r.path == "/evil\x1b[31mname").path.count("\x1b") == 1
    gone = next(r for r in rows if r.name == "gone.txt")
    assert gone.flags == "deleted" and next(r for r in rows if r.name == "lnk").flags == "symlink"
    alpha = next(r for r in rows if r.name == "alpha.txt")
    assert alpha.mtime == "1970-01-01T01:00:03.000000000+01:00" and alpha.size == 12
    assert [r.name for r in s.children("/zeta")] == ["inner.txt"]
    s.close()


def test_session_partition_choice_and_errors(mbr, blank, factory):
    s = Session(mbr)
    assert [p.index for p in s.partitions] == [1]
    with pytest.raises(ValueError, match="available: 1"):
        s.open_partition(None)
    assert s.open_partition(1) == "fake"
    s.close()
    t = Session(blank)
    with pytest.raises(ValueError, match="no partition opened"):
        t.children("/")
    with pytest.raises(ValueError, match="no partition table"):
        t.open_partition(3)
    t.close()
    with pytest.raises(ValueError, match="unknown time zone"):
        Session(blank, tz="Nope/Zone")


def test_preview_is_capped_and_offsettable(blank, factory):
    s = Session(blank)
    s.open_partition(None)
    assert s.preview("/alpha.txt") == b"hello world\n"
    assert s.preview("/alpha.txt", offset=6, size=3) == b"wor"
    assert len(s.preview("/big.dat", size=10 * MAX_PREVIEW)) == MAX_PREVIEW
    assert s.preview("/alpha.txt", offset=-5, size=-1) == b""
    s.close()


def test_metadata_includes_xattrs_sanitised(blank, factory):
    s = Session(blank)
    s.open_partition(None)
    meta = s.metadata("/alpha.txt")
    assert meta["kind"] == "file" and meta["size"] == "12" and meta["modified"].startswith("1970-01-01T00:00:03")
    assert meta["xattr com.apple.quarantine"] == "15 bytes"
    assert "xattr bad\\u001bname" in meta and "\x1b" not in format_meta(meta)
    assert not any(k.startswith("xattr") for k in s.metadata("/zeta"))
    s.close()


def make_case(path, rows):
    os.makedirs(path, exist_ok=True)
    con = sqlite3.connect(os.path.join(path, "case.db"))
    con.execute("CREATE TABLE artifacts (id INTEGER PRIMARY KEY, module TEXT, kind TEXT, source_path TEXT,"
                " timestamp_ns INTEGER, data TEXT, attack TEXT)")
    con.executemany("INSERT INTO artifacts (module, kind, source_path, timestamp_ns, data, attack)"
                    " VALUES (?,?,?,?,?,?)", rows)
    con.commit()
    con.close()


def test_load_artifacts_sorted_readonly_and_sanitised(tmp_path):
    case = str(tmp_path / "case")
    make_case(case, [
        ("detect.hashlist", "known_good_hash", "/a", 5 * NS, '{"severity": "info"}', "[]"),
        ("detect.launchd", "launchd_job", "/ev\x1bil", 9 * NS, '{"severity": "high"}', '["T1543.001"]'),
        ("x", "weird", "/b", None, "not json", "not json"),
        ("detect.signature", "extension_mismatch", "/c", 1 * NS, '{"severity": "medium"}', "[]"),
    ])
    db = os.path.join(case, "case.db")
    before = hashlib.sha256(open(db, "rb").read()).hexdigest()
    rows = load_artifacts(case)
    assert [r["severity"] for r in rows] == ["high", "medium", "info", "-"]
    assert rows[0]["attack"] == "T1543.001" and "\x1b" not in rows[0]["path"] and rows[1]["time"].endswith("Z")
    assert rows[3]["time"] == "" and rows[3]["attack"] == ""
    assert hashlib.sha256(open(db, "rb").read()).hexdigest() == before
    assert sorted(os.listdir(case)) == ["case.db"]


def test_load_artifacts_errors_and_no_creation(tmp_path):
    with pytest.raises(ValueError, match="no case database"):
        load_artifacts(str(tmp_path / "ghost"))
    assert not (tmp_path / "ghost").exists()
    bad = tmp_path / "bad"
    bad.mkdir()
    sqlite3.connect(bad / "case.db").close()
    with pytest.raises(ValueError, match="cannot read case database"):
        load_artifacts(str(bad))


def test_gui_command_without_pyside6_is_a_clear_error(monkeypatch, capsys):
    import analizator.gui

    monkeypatch.setitem(sys.modules, "PySide6", None)
    # app.py may already be imported by another test; force a fresh (failing) import
    monkeypatch.setitem(sys.modules, "analizator.gui.app", None)
    monkeypatch.delattr(analizator.gui, "app", raising=False)
    assert main(["gui"]) == 1
    assert "PySide6 is not installed" in capsys.readouterr().err
