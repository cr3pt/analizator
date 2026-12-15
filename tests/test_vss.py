# FILE: tests/test_vss.py
"""Volume Shadow Copies (T-066): catalog and stores, reading rules (store chain, forwarders,
overlays, unused blocks), CLI `shadows` / `convert --shadow`, hostile metadata; dfvfs's vss.raw
(Windows 10 NTFS with two copies) against libvshadow's vshadowmount when ANALIZATOR_VSS_IMAGES is set."""
import hashlib
import json
import os
import random
import struct
from pathlib import Path

import pytest

from analizator.cli import main
from analizator.contracts.types import ImageInfo
from analizator.fs.vss import BLOCK, FORWARDER, OVERLAY, Volume, VssError
from analizator.fs.vss_read import ShadowVolume
from tests.vss_build import build

REAL = os.environ.get("ANALIZATOR_VSS_IMAGES", "")
# sha256 of vss1/vss2 as libvshadow's vshadowmount 20190323 exposes them
REAL_SHA = {1: "d830fe9e2f75e66edfe0f9b0730c0ec8148233ed9c2ab5601195c293d593d9a9",
            2: "d47ca0497f4aa3098a7d0b5407a6406a4f8d747e6207fdbc197e2224fb4838ae"}


class Mem:
    def __init__(self, b: bytes) -> None:
        self.b = b

    def info(self) -> ImageInfo:
        return ImageInfo("<mem>", len(self.b), "raw", 512)

    def read_at(self, o: int, n: int) -> bytes:
        return self.b[o:o + n]


def blk(tag: int) -> bytes:
    return bytes([tag]) * BLOCK


@pytest.fixture(scope="module")
def image() -> bytes:
    rnd = random.Random(66)
    live = bytearray(rnd.randbytes(64 * BLOCK))
    live[:BLOCK] = bytes(BLOCK)
    old = {
        # store 1 (older): block 11 saved at 40; block 14 forwards to block 15 of the next store
        1: {"descs": [(11, 0, 40, 0, 0), (14, 15, 0, FORWARDER, 0)], "data": {40: blk(0xB1)}},
        # store 2 (newer): block 10 at 41; block 13 at 42 with an overlay of its first sector at 43;
        # block 12 not in use when the copy was taken
        2: {"descs": [(10, 0, 41, 0, 0), (13, 0, 42, 0, 0), (13, 1, 43, OVERLAY, 1)],
            "data": {41: blk(0xA2), 42: blk(0xC2), 43: blk(0xD2)}, "bitmap": {12}},
    }
    return build(bytes(live), [old[1], old[2]])


def test_catalog_and_info(image: bytes) -> None:
    v = Volume(Mem(image))
    assert [s.index for s in v.stores] == [1, 2]
    info = v.stores[0].info
    assert info["machine"] == "pc" and info["volume_size"] == len(image) and info["attribute_flags"] == 0x420009
    assert v.stores[0].creation_ns < v.stores[1].creation_ns


def test_reading_rules(image: bytes) -> None:
    v = Volume(Mem(image))
    s1, s2 = ShadowVolume(v, 1), ShadowVolume(v, 2)

    def b(sv: ShadowVolume, n: int) -> bytes:
        return sv.read_at(n * BLOCK, BLOCK)

    live = lambda n: image[n * BLOCK:(n + 1) * BLOCK]  # noqa: E731
    assert b(s2, 10) == blk(0xA2) and b(s1, 10) == blk(0xA2)  # older copy falls through to the newer store
    assert b(s1, 11) == blk(0xB1) and b(s2, 11) == live(11)
    assert b(s2, 12) == bytes(BLOCK) and b(s1, 12) == live(12)  # unused block: zeros only in the newest
    assert b(s2, 13) == b"\xd2" * 512 + b"\xc2" * (BLOCK - 512)  # overlay applies to its own store only
    assert b(s1, 13) == blk(0xC2)
    assert b(s1, 14) == live(15)  # forwarder
    assert s1.read_at(13 * BLOCK - 100, 300) == live(12)[-100:] + blk(0xC2)[:200]
    assert s2.read_at(13 * BLOCK + 500, 30) == b"\xd2" * 12 + b"\xc2" * 18
    assert b(s2, 20) == live(20) and s2.size == len(image)
    with pytest.raises(VssError):
        ShadowVolume(v, 3)


def test_no_vss_and_hostile_metadata(image: bytes) -> None:
    with pytest.raises(VssError, match="no Volume Shadow Copy"):
        Volume(Mem(bytes(4 * BLOCK)))
    loop = bytearray(image)
    struct.pack_into("<Q", loop, BLOCK + 40, BLOCK)  # catalog block pointing at itself
    with pytest.raises(VssError, match="chain"):
        Volume(Mem(bytes(loop)))
    rnd = random.Random(7)
    for _ in range(200):
        bad = bytearray(image)
        for _ in range(8):
            pos = rnd.choice([0x1E00 + rnd.randrange(128), BLOCK + rnd.randrange(640),
                              rnd.randrange(2 * BLOCK, 9 * BLOCK)])
            bad[pos] = rnd.randrange(256)
        try:
            v = Volume(Mem(bytes(bad)))
            for i in range(1, len(v.stores) + 1):
                ShadowVolume(v, i).read_at(10 * BLOCK, 5 * BLOCK)
        except (VssError, ValueError):
            pass


def test_cli_shadows_and_convert(image: bytes, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    img = tmp_path / "vol.raw"
    img.write_bytes(image)
    capsys.readouterr()
    assert main(["shadows", str(img), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)["shadows"]
    assert [s["index"] for s in out] == [1, 2] and out[0]["created"].endswith("Z")
    assert main(["convert", str(img), "--shadow", "2", "--out", str(tmp_path / "s2.dd")]) == 0
    expect = ShadowVolume(Volume(Mem(image)), 2).read_at(0, len(image))
    assert (tmp_path / "s2.dd").read_bytes() == expect
    side = json.loads((tmp_path / "s2.dd.json").read_text())
    assert side["shadow"] == 2 and side["source_stored_md5_match"] is None
    assert main(["convert", str(img), "--shadow", "3", "--out", str(tmp_path / "s3.dd")]) != 0


@pytest.mark.skipif(not REAL, reason="ANALIZATOR_VSS_IMAGES not set (scripts/fetch_vss_samples.sh)")
def test_dfvfs_vss_matches_vshadowmount(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    raw = Path(REAL) / "vss.raw"
    for i, want in REAL_SHA.items():
        out = tmp_path / f"s{i}.dd"
        assert main(["convert", str(raw), "--shadow", str(i), "--out", str(out)]) == 0
        assert hashlib.sha256(out.read_bytes()).hexdigest() == want
    capsys.readouterr()
    assert main(["ls", str(raw), "-r", "--json", "--shadow", "1"]) == 0
    old = {json.loads(x)["path"] for x in capsys.readouterr().out.splitlines() if x.strip()}
    assert main(["ls", str(raw), "-r", "--json"]) == 0
    live = {json.loads(x)["path"] for x in capsys.readouterr().out.splitlines() if x.strip()}
    assert old and live and old != live
