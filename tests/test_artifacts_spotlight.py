# FILE: tests/test_artifacts_spotlight.py
import gzip
import random
from pathlib import Path

import pytest

from analizator.artifacts.macos_spotlight_format import SpotlightError, Store, varint
from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_spotlight import STORE, cocoa_ns, paths, scan_spotlight

DATA = gzip.decompress((Path(__file__).parent / "data" / "spotlight_store.db.gz").read_bytes())
SRC = "/.Spotlight-V100/Store-V2/5D2A2C1E-0000-4000-8000-000000000000/store.db"


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def test_varint():
    assert varint(b"\x05", 0) == (5, 1)
    assert varint(b"\x81\x02", 0) == (0x102, 2)
    assert varint(b"\xc1\x02\x03", 0) == (0x10203, 3)
    assert varint(b"\xff" + bytes(range(1, 9)), 0) == (0x0102030405060708, 9)
    with pytest.raises(SpotlightError):
        varint(b"\x81", 0)


def test_tables_and_items_of_real_store():
    st = Store(DATA)
    assert (len(st.types), len(st.values)) == (167, 11745)
    errors: list[str] = []
    items = {i.identifier: i for i in st.items(errors)}
    assert len(items) == 567 and errors == []
    assert items[1].attrs["_kStoreMetadataVersion"] == 65549
    root = items[2].attrs
    assert root["kMDItemContentType"] == "public.volume" and root["_kMDItemFileName"] == "MacintoshHD"
    assert root["kMDItemContentTypeTree"] == ["public.volume", "public.folder", "public.directory", "public.item"]


def test_scan_download_item():
    errors: list[str] = []
    arts = list(scan_spotlight(FakeFs({SRC: DATA}), [FileEntry(SRC, 1, "file", len(DATA))], errors))
    assert len(arts) == 566 and errors == []
    (dmg,) = [a for a in arts if a.data["name"] == "Tunnelblick_3.5.3_build_4270.4371.dmg"]
    d = dmg.data
    assert d["path"] == "<missing 47452>/dean/Downloads/Tunnelblick_3.5.3_build_4270.4371.dmg"
    assert d["where_froms"][1] == "https://tunnelblick.net/downloads.html"
    assert d["downloaded_ns"] // 10**9 == 1440536487 and d["content_type"] == "com.apple.disk-image-udif"
    assert dmg.timestamp_ns == d.get("last_used_ns") or d["content_modified_ns"]
    assert next(a for a in arts if a.data["id"] == 2).data["path"] == "/"


def test_paths_and_dates():
    root = (1 << 64) - 1
    names = {2: (root, "HD"), 10: (2, "Users"), 11: (10, "anna"), 12: (11, "x.txt"), 20: (99, "orphan"),
             30: (31, "a"), 31: (30, "b")}
    got = dict(paths(names))
    assert got[2] == "/" and got[12] == "/Users/anna/x.txt" and got[20] == "<missing 99>/orphan"
    assert got[30].endswith("/a") and got[31].endswith("/b")  # cycle terminates
    assert cocoa_ns(0.0) == 978_307_200 * 10**9 and cocoa_ns([1.0, 5.0]) == (978_307_205) * 10**9
    assert cocoa_ns("x") is None and cocoa_ns(float("nan")) is None


def test_store_paths():
    assert STORE.search(SRC) and STORE.search("/private/var/db/Spotlight-V100/BootVolume/Store-V2/U/.store.db")
    assert STORE.search("/Users/a/Library/Metadata/CoreSpotlight/index.spotlightV3/store.db")
    assert not STORE.search("/Users/a/store.db")


def test_mutations_only_raise_spotlight_error():
    rng = random.Random(5)
    head = DATA[:0x40000]  # header, map and the first table pages
    for _ in range(300):
        data = bytearray(DATA)
        for _ in range(rng.randint(1, 6)):
            i = rng.randrange(len(head))
            data[i] = rng.randrange(256)
        try:
            st = Store(bytes(data))
            list(st.items([]))
        except SpotlightError:
            pass
    with pytest.raises(SpotlightError):
        Store(DATA[:100])
