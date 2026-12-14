import gzip
import random
from pathlib import Path

import pytest

from analizator.fsbackend import InProcessFs
from analizator.preview import ese
from analizator.preview.ese_lzx import lzxpress_plain
from analizator.preview.ese_record import decompress, ole_date
from tests.test_preview import FakeFs, preview

DATA = Path(__file__).parent / "data" / "ese"


def sample(name):
    return gzip.decompress((DATA / f"{name}.gz").read_bytes())


def query(data, sql):
    p = InProcessFs(FakeFs({"/x": data})).preview("/x", query=sql)
    return [b for b in p.blocks if b.get("title") == "Query result"][0]["rows"]


def tables(p):
    return dict(map(tuple, [b for b in p.blocks if b.get("title") == "Tables"][0]["rows"]))


@pytest.fixture(scope="module")
def srum():
    return sample("SRUDB.dat")


@pytest.fixture(scope="module")
def webcache():
    return sample("WebCacheV01.dat")


def test_srum_tables_counts_and_values(srum):
    p = preview(srum, "SRUDB.dat")
    assert p.plugin == "ese"
    counts = tables(p)  # numbers as libesedb 20260704 reports them
    assert counts["SruDbIdMapTable"] == 5895 and counts["{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"] == 16183
    assert counts["{5C8CF1C7-7257-4F13-B223-970EF5939312}"] == 2851 and counts["MSysObjects"] == 236
    props = dict(map(tuple, p.blocks[0]["items"]))
    assert props["{973F5D5C-1D90-4944-BE8E-24B94231A174}"] == "SRUM network data usage"
    assert props["state"] == "clean shutdown" and props["page size"] == 4096
    rows = query(srum, 'SELECT AutoIncId, TimeStamp, AppId, UserId, BytesSent FROM '
                       '"{973F5D5C-1D90-4944-BE8E-24B94231A174}" ORDER BY AutoIncId LIMIT 1')
    assert rows[0][:4] == [3495, "2017-11-05T11:32:00Z", 153, 4]


def test_webcache_32k_pages_and_long_values(webcache):
    assert query(webcache, "SELECT Name, Directory FROM Containers WHERE ContainerId = 2") == [
        ["History", "C:\\Users\\test\\AppData\\Local\\Microsoft\\Windows\\History\\History.IE5\\"]]
    url = query(webcache, "SELECT length(Url), substr(Url, 1, 40), substr(Url, -16) FROM Container_12 "
                          "WHERE EntryId = 11")
    assert url == [[832, "Visited: test@http://ams1.ib.adnxs.com/i", "pes=1&ct=0&dlo=1"]]


def test_catalog1_and_garbage():
    p = preview(sample("Catalog1.edb"), "Catalog1.edb")
    assert tables(p)["namespace"] == 1373 and tables(p)["string"] == 994
    assert ese.probe(b"\x00" * 4 + ese.SIGNATURE + b"\x00" * 700, "x") == 95 and ese.probe(b"x" * 700, "x") == 0
    bad = preview(b"\x00" * 4 + ese.SIGNATURE + b"\x00" * 700, "x.edb")
    assert bad.blocks[-1]["type"] == "error" and "page size" in bad.blocks[-1]["message"]


def test_damaged_pages_never_crash(webcache):
    rnd = random.Random(3)
    data = bytearray(sample("Catalog1.edb"))
    for _ in range(15):
        bad = bytearray(data)
        for _ in range(300):
            bad[rnd.randrange(4096 * 2, len(bad))] = rnd.randrange(256)
        p = preview(bytes(bad), "c.edb")
        assert p.plugin == "ese" and p.blocks
    loop = bytearray(data)
    loop[(4 + 1) * 4096 + 16:(4 + 1) * 4096 + 24] = b"\x00" * 8  # catalog root stays, neighbours vanish
    assert preview(bytes(loop), "c.edb").plugin == "ese"
    assert preview(bytes(data[:4096 * 6]), "cut.edb").blocks[-1]["type"] in ("error", "text")


def test_compression_and_dates():
    # [MS-XCA] 3.1 example: "abc" * 100
    assert lzxpress_plain(bytes.fromhex("ffffff1f61626317000fff2601"), 300) == b"abc" * 100
    assert decompress(b"\x18\x1a\x00" + bytes.fromhex("3f000000") + b"abcdefghijklmnopqrstuvwxyz") == \
        b"abcdefghijklmnopqrstuvwxyz"
    packed, acc, bits = bytearray([0x10]), 0, 0
    for ch in b"Hello":
        acc, bits = acc | ch << bits, bits + 7
        while bits >= 8:
            packed.append(acc & 0xFF)
            acc, bits = acc >> 8, bits - 8
    packed.append(acc)
    assert decompress(bytes(packed)).rstrip(b"\x00") == b"Hello"
    with pytest.raises(ValueError):
        lzxpress_plain(bytes.fromhex("00000080") + b"\x08\x00", 10)  # match before the start
    assert ole_date(43044.48055555556) == "2017-11-05T11:32:00Z" and ole_date(1e300) == 1e300
