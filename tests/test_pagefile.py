# FILE: tests/test_pagefile.py
"""T-053 pagefile.sys analysis; T-052f previews of NTFS metadata files; scan of a real NTFS image via the worker."""
import gzip
import json
import random
import struct
from pathlib import Path

import pytest

from analizator.cli import main
from analizator.contracts.types import FileEntry
from analizator.plugins.standard import windows_pagefile as pf
from analizator.preview import run as prun
from analizator.preview.plugin import Options
from analizator.preview.validate import Collector
from tests import ntfs_build as nb

DATA = Path(__file__).parent / "data"
CMD = b"powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
WIDE = "https://c2.example.net/beacon?id=42 C:\\Users\\jan\\AppData\\Local\\Temp\\x.dll 203.0.113.7 jan@example.org"


def synthetic_pagefile() -> bytes:
    """The pagefile.sys inside tests/data/ntfs_pf.raw.gz (1 MiB)."""
    random.seed(7)
    pages = []
    for i in range(256):
        r = i % 8
        if r == 1:
            pages.append(bytes(random.getrandbits(8) for _ in range(4096)))
        elif r == 2:
            pages.append((CMD + b"\0").ljust(4096, b"\0"))
        elif r == 3:
            pages.append(WIDE.encode("utf-16-le").ljust(4096, b"\0"))
        elif r == 4:
            pe = b"MZ" + bytes(58) + struct.pack("<I", 0x80) + bytes(0x40) + b"PE\0\0"
            pages.append((pe + struct.pack("<HHIIIHH", 0x8664, 4, 1700000000, 0, 0, 0xF0, 0x2022)).ljust(4096, b"\0"))
        elif r == 5:
            pages.append(b"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater\0".ljust(4096, b"\0"))
        else:
            pages.append(bytes(4096))
    return b"".join(pages)


def test_analyze_categories_pe_and_zero_pages():
    data = synthetic_pagefile()
    st = pf.analyze(lambda o, n: data[o:o + n], len(data))
    assert st.pages == 256 and st.zero_pages == 32 * 3  # i % 8 in (0, 6, 7)
    assert set(st.found["url"]) == {"https://c2.example.net/beacon?id=42"}
    assert set(st.found["path"]) == {"C:\\Users\\jan\\AppData\\Local\\Temp\\x.dll"}
    assert set(st.found["ipv4"]) == {"203.0.113.7"} and set(st.found["email"]) == {"jan@example.org"}
    assert set(st.found["registry"]) == {"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater"}
    assert set(st.found["command"]) == {CMD.decode()} and st.found["command"][CMD.decode()] == 32
    assert len(st.pe) == 32 and st.pe[0]["machine"] == "0x8664" and st.pe[0]["dll"]
    arts = list(pf.artifacts("/pagefile.sys", st))
    cmd = next(a for a in arts if a.kind == "pagefile_command")
    assert cmd.data["severity"] == "medium" and cmd.attack == ("T1059.001",)
    assert arts[0].kind == "pagefile_summary" and arts[0].data["pe_headers"] == 32


def test_short_pagefile_scan_does_not_publish_a_summary(monkeypatch):
    monkeypatch.setattr(pf, "CHUNK", pf.PAGE)
    size = 3 * pf.PAGE
    content = bytes(2 * pf.PAGE)

    class ShortFs:
        def stat(self, path):
            if path != "/pagefile.sys":
                raise FileNotFoundError(path)
            return FileEntry(path, 1, "file", size)

        def read(self, path, offset, length):
            return content[offset:offset + length]

    errors = []
    assert list(pf.scan_pagefile(ShortFs(), iter(()), errors)) == []
    assert len(errors) == 1
    assert errors[0].startswith("/pagefile.sys: pagefile read at 0x1000: expected ")


def test_partial_overlap_is_rejected(monkeypatch):
    monkeypatch.setattr(pf, "CHUNK", pf.PAGE)
    with pytest.raises(OSError, match="pagefile read at 0x0"):
        pf.analyze(lambda _, n: b"\0" * (n - 1), 2 * pf.PAGE)


def test_strings_across_chunks_and_odd_utf16(monkeypatch):
    monkeypatch.setattr(pf, "CHUNK", 8192)
    url = b"http://cut.example.com/path"
    data = bytearray(16384 + 64)
    data[8192 - 10:8192 - 10 + len(url)] = url  # crosses the first chunk boundary
    wide = "D:\\tools\\nc.exe".encode("utf-16-le")
    data[12001:12001 + len(wide)] = wide  # odd offset: found on the odd byte plane
    st = pf.analyze(lambda o, n: bytes(data[o:o + n]), len(data))
    assert st.found["url"] == {"http://cut.example.com/path": 1}
    assert st.first[("path", "D:\\tools\\nc.exe")] == 12001


def test_ipv4_filters_and_not_utf16_when_high_bytes_set():
    data = b" 1.2.3.4.5 0.1.2.3 10.0.0.256 192.168.1.10 " + "8.8.8.8".encode("utf-16-le").replace(b"\0", b"\1")
    st = pf.analyze(lambda o, n: data[o:o + n], len(data))
    assert set(st.found["ipv4"]) == {"192.168.1.10"}


class MemSource:
    def __init__(self, data: bytes, name: str) -> None:
        self.data, self.name, self.size = data, name, len(data)

    def read(self, offset: int, length: int) -> bytes:
        return self.data[offset:offset + length]


def preview(data: bytes, name: str, page: int = 0):
    col = Collector()
    prun.emit(prun.render(MemSource(data, name), "auto", Options(page=page)), "/" + name, col.add)
    return col.result()


def test_preview_pagefile_and_ntfs_files():
    p = preview(synthetic_pagefile(), "pagefile.sys")
    assert p.plugin == "pagefile"
    titles = [b.get("title", "") for b in p.blocks]
    assert "Suspicious command lines" in titles and any(t.startswith("url (1 unique)") for t in titles)
    mft = b"".join(nb.file_record(i, f"f{i}", 5, (1_700_000_000 * 10**9,) * 4) for i in range(30))
    p = preview(mft, "$MFT")
    assert p.plugin == "ntfs"
    table = next(b for b in p.blocks if b["type"] == "table")
    assert len(table["rows"]) == 30 and table["rows"][29][4] == "f29"
    p = preview(nb.boot_sector(), "$Boot")
    props = dict(next(b for b in p.blocks if b["type"] == "properties")["items"])
    assert props["volume serial"] == "66D6-7B00"
    p = preview(nb.i_file("C:\\x\\y.txt", 3, 1_700_000_000 * 10**9), "$I1A2B3C.txt")
    props = dict(next(b for b in p.blocks if b["type"] == "properties")["items"])
    assert props["original path"] == "C:\\x\\y.txt" and props["content file"] == "$R1A2B3C.txt"
    p = preview(b"just a file someone named $MFT", "$MFT")
    assert p.plugin != "ntfs"  # content does not match: no NTFS parser


def test_preview_usn_pages():
    j = bytes(64 * 1024) + b"".join(nb.usn_v2(64 * 1024 + 80 * i, 1_700_000_000 * 10**9, f"n{i}", 0x100, 30, 5)
                                     for i in range(5))
    p = preview(j, "$UsnJrnl:$J")
    table = next(b for b in p.blocks if b["type"] == "table")
    assert [r[2] for r in table["rows"]] == ["n0", "n1", "n2", "n3", "n4"]


@pytest.mark.integration
def test_scan_ntfs_image_through_worker(tmp_path, capsys):
    pytest.importorskip("pytsk3")
    from analizator.casedb import CaseDB

    raw = tmp_path / "ntfs_pf.raw"
    raw.write_bytes(gzip.decompress((DATA / "ntfs_pf.raw.gz").read_bytes()))
    case = str(tmp_path / "c.noindex")
    assert main(["scan", str(raw), "--case", case, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["artifacts"]["mft"] == 1 and out["artifacts"]["pagefile"] >= 7
    db = CaseDB(f"{case}/case.db")
    vol = db.artifacts("ntfs_volume")[0]["data"]
    assert vol["volume_name"] == "PFTEST" and vol["mftmirr_matches"] is True
    assert db.artifacts("pagefile_summary")[0]["data"]["pe_headers"] == 32
    assert [a["data"]["value"] for a in db.artifacts("pagefile_url")] == ["https://c2.example.net/beacon?id=42"]
