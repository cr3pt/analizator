# FILE: tests/test_leveldb.py
"""T-054: LevelDB (log, table, Snappy), Chromium Local/Session Storage and IndexedDB, detector `webstorage`.

tests/data/leveldb/chrome_storage.tar.gz: written by real Chromium (scripts/chrome_storage_fixture/build.sh):
localStorage key0..key49 = "wartość-N" (key3 and token removed), big0..big3 (200 kB), latin, run;
sessionStorage sess (tab closed = deleted); IndexedDB mailbox/messages ids 0..59 (5 deleted), drafts d1,
bulk/blobs b0, b1.
"""
import json
import shutil
import struct
import subprocess
import tarfile
from pathlib import Path

import pytest

from analizator.artifacts import chromium_storage as cs
from analizator.artifacts import leveldb, v8value
from analizator.cli import main
from analizator.contracts.types import FileEntry
from analizator.plugins.standard.chromium_webstorage import app_name, scan_webstorage, store_kind

FIXTURE = Path(__file__).parent / "data" / "leveldb" / "chrome_storage.tar.gz"
CHROME = "/Users/anna/Library/Application Support/Google/Chrome/Default"


def _files() -> dict[str, bytes]:
    out = {}
    with tarfile.open(FIXTURE) as t:
        for m in t.getmembers():
            if m.isfile():
                out[m.name] = t.extractfile(m).read()  # type: ignore[union-attr]
    return out


def _records(prefix: str) -> list[leveldb.Record]:
    errors: list[str] = []
    out = []
    for name, data in sorted(_files().items()):
        if name.startswith(prefix):
            out += list(leveldb.iter_file(name, lambda o, n, d=data: d[o:o + n], len(data), errors))
    assert errors == []
    return out


def test_snappy_literals_and_overlapping_copies():
    # "abcd" literal, copy len 8 offset 4 (overlap), copy2 len 3 offset 2
    raw = bytes([15, 3 << 2]) + b"abcd" + bytes([1 | (4 << 2), 4]) + bytes([2 | (2 << 2)]) + struct.pack("<H", 2)
    assert leveldb.snappy(raw) == b"abcdabcdabcdcdc"
    with pytest.raises(leveldb.LevelDBError):
        leveldb.snappy(bytes([4, 1 | (0 << 2), 9]))  # copy before the start


def _varint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    return bytes(out + bytes([n]))


def _batch(seq: int, ops: list[tuple[bytes, bytes | None]]) -> bytes:
    out = struct.pack("<QI", seq, len(ops))
    for k, v in ops:
        out += bytes([0 if v is None else 1, len(k)]) + k
        if v is not None:
            out += _varint(len(v)) + v
    return out


def _log(batches: list[bytes]) -> bytes:
    """Write-ahead log with fragments split at 32 KiB block boundaries."""
    out = bytearray()
    for b in batches:
        first = True
        while True:
            room = leveldb.LOG_BLOCK - len(out) % leveldb.LOG_BLOCK - 7
            if room < 0:
                out += bytes(leveldb.LOG_BLOCK - len(out) % leveldb.LOG_BLOCK)
                continue
            frag, b = b[:room], b[room:]
            typ = (leveldb.FULL if not b else leveldb.FIRST) if first else (leveldb.LAST if not b else leveldb.MIDDLE)
            out += struct.pack("<IHB", 0, len(frag), typ) + frag
            first = False
            if not b:
                break
    return bytes(out)


def test_log_fragments_versions_and_torn_tail():
    big = b"v" * 40_000  # spans two blocks: FIRST + LAST
    data = _log([_batch(1, [(b"a", b"1"), (b"b", big)]), _batch(3, [(b"a", None)]), _batch(4, [(b"a", b"2")])])
    errors: list[str] = []
    recs = list(leveldb.iter_log(lambda o, n: data[o:o + n], len(data), errors))
    assert errors == [] and [(r.key, r.seq, r.deleted) for r in recs] == [
        (b"a", 1, False), (b"b", 2, False), (b"a", 3, True), (b"a", 4, False)]
    assert recs[1].value == big and leveldb.latest(recs)[b"a"].value == b"2"
    torn = data[:leveldb.LOG_BLOCK] + b"\xff" * 20
    recs = list(leveldb.iter_log(lambda o, n: torn[o:o + n], len(torn), errors))
    assert [r.key for r in recs] == [] and errors  # the FIRST fragment never completes


def test_local_storage_from_chrome_table_and_log():
    recs = _records("Local Storage/")
    assert {r.origin for r in recs} == {"table", "log"}
    items = {i.key: i for i in cs.local_storage(recs)}
    assert items["key7"].value == "wartość-7" and items["key7"].state == "live"
    assert items["key3"].state == "deleted" and items["token"].state == "deleted"
    assert items["big0"].value.endswith("…") and items["latin"].value == "abc"
    assert all(i.origin == "http://localhost:8765" for i in items.values())


def test_session_storage_deleted_value_recovered():
    (item,) = cs.session_storage(_records("Session Storage/"))
    assert (item.key, item.value, item.state, item.recovered) == ("sess", "session value ż", "deleted", True)
    assert item.origin == "http://localhost:8765/"


def test_indexeddb_records_names_and_deleted_message():
    items = list(cs.indexeddb(_records("IndexedDB/")))
    msgs = {i.key: i for i in items if i.extra["object_store"] == "messages"}
    assert len(msgs) == 60 and all(i.extra["database"] == "mailbox" for i in msgs.values())
    m5 = msgs["5"]
    assert m5.state == "deleted" and m5.recovered and m5.value["subject"] == "Temat 5"
    assert msgs["7"].value["when"] == "2026-01-02T03:04:12+00:00" and len(msgs["7"].value["body"]) == 2001
    drafts = [i for i in items if i.extra["object_store"] == "drafts"]
    assert [(d.key, d.value) for d in drafts] == [("d1", "szkic wiadomości")]
    assert {i.key for i in items if i.extra["database"] == "bulk"} == {"b0", "b1"}


def test_v8_values_and_fallback():
    # {a: [1, "x"], m: Map{1: true}, n: null} after a Blink envelope with trailer tag
    body = (b"o" + b'"\x01a' + b"A\x02" + b"I\x02" + b'"\x01x' + b"$\x00\x02"
            + b'"\x01m' + b";I\x02T:\x02" + b'"\x01n0' + b"{\x03")
    env = b"\xff\x15\xfe" + bytes(12) + b"\xff\x0f"
    assert v8value.decode(env + body)[0] == {"a": [1, "x"], "m": {1: True}, "n": None}
    value, strings = v8value.decode(b"\xff\x0f\x01\x02weird-host-object-data")
    assert value is None and "weird-host-object-data" in strings


def test_store_kind_and_app_names():
    assert store_kind(f"{CHROME}/Local Storage/leveldb") == "localstorage"
    assert store_kind(f"{CHROME}/IndexedDB/https_app.slack.com_0.indexeddb.leveldb") == "indexeddb"
    assert store_kind(f"{CHROME}/Cache") is None
    assert app_name(f"{CHROME}/Local Storage/leveldb") == "Google/Chrome (Default)"
    assert app_name("/Users/anna/Library/Application Support/Slack/Local Storage/leveldb") == "Slack"


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def test_detector_on_profile_tree():
    files = {f"{CHROME}/{k}": v for k, v in _files().items()}
    entries = [FileEntry(p, i, "file", len(d)) for i, (p, d) in enumerate(files.items())]
    errors: list[str] = []
    arts = list(scan_webstorage(FakeFs(files), entries, errors))
    assert errors == []
    kinds = {a.kind for a in arts}
    assert kinds == {"localstorage", "sessionstorage", "indexeddb_record"}
    tok = next(a for a in arts if a.data["key"] == "token")
    assert tok.data["secret_like_key"] is True and tok.data["app"] == "Google/Chrome (Default)"
    json.dumps([a.data for a in arts])  # everything serialisable for the case database


def test_preview_plugin_shows_deletions():
    from tests.test_pagefile import preview

    files = _files()
    p = preview(files["Local Storage/leveldb/000003.ldb"], "000003.ldb")
    assert p.plugin == "leveldb"
    rows = next(b for b in p.blocks if b["type"] == "table")["rows"]
    assert any(r[1] == "delete" and r[2].endswith("key3") for r in rows)
    assert preview(b"\x00" * 10, "notes.log").plugin != "leveldb"


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("mke2fs") is None, reason="mke2fs missing")
def test_scan_through_worker(tmp_path, capsys):
    pytest.importorskip("pytsk3")
    root = tmp_path / "root"
    dest = root / "Users/anna/Library/Application Support/Google/Chrome/Default"
    dest.mkdir(parents=True)
    with tarfile.open(FIXTURE) as t:
        t.extractall(dest, filter="data")
    img = tmp_path / "ext4.raw"
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", str(root), str(img), "8M"], check=True)
    case = str(tmp_path / "c.noindex")
    assert main(["scan", str(img), "--case", case, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["artifacts"]["webstorage"] == 57 + 1 + 63


def test_garbage_files_do_not_raise_unexpected():
    import random

    rnd = random.Random(3)
    data = _files()["Local Storage/leveldb/000003.ldb"]
    for _ in range(60):
        b = bytearray(data)
        for _ in range(20):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        errors: list[str] = []
        try:
            list(leveldb.iter_table(lambda o, n, b=b: bytes(b[o:o + n]), len(b), errors))
        except leveldb.LevelDBError:
            pass
