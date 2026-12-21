import hashlib
import json
import os
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from analizator.audit import verify
from analizator.cli import main
from analizator.imageio import EwfImage, RawImage, ewf, open_image, sniff

MD5 = hashlib.md5


def make_media():
    data = bytearray(os.urandom(256 * 512))
    data[446:510] = bytes(64)
    data[446 + 4] = 0x83
    struct.pack_into("<II", data, 446 + 8, 8, 16)
    data[510:512] = b"\x55\xaa"
    return bytes(data)


class FakeHandle:
    def __init__(self, media, hashes, bps, delay):
        self.media, self.hashes, self.bps, self.delay = media, hashes, bps, delay
        self.pos, self.opened, self.closed = 0, None, False

    def open(self, names, mode="r"):
        self.opened = (list(names), mode)

    def get_media_size(self):
        return len(self.media)

    def get_bytes_per_sector(self):
        return self.bps

    def seek_offset(self, offset, whence):
        assert whence == 0
        self.pos = offset

    def read_buffer(self, n):
        time.sleep(self.delay)
        data = self.media[self.pos : self.pos + n]
        self.pos += len(data)
        return data

    def get_hash_value(self, ident):
        if ident not in self.hashes:
            raise OSError("no such hash")
        return self.hashes[ident]

    def close(self):
        self.closed = True


def fake_pyewf(media, hashes=None, bps=512, segments=None, delay=0.0):
    handles = []

    def handle():
        h = FakeHandle(media, hashes or {}, bps, delay)
        handles.append(h)
        return h

    return SimpleNamespace(glob=lambda p: list(segments) if segments is not None else [p],
                           handle=handle, handles=handles)


@pytest.fixture
def e01(tmp_path, monkeypatch):
    media = make_media()
    mod = fake_pyewf(media)
    monkeypatch.setattr(ewf, "load_pyewf", lambda: mod)
    path = tmp_path / "evidence.E01"
    path.write_bytes(ewf.EWF1 + b"\x01\x01\x00\x00\x00" + os.urandom(64))
    return SimpleNamespace(path=str(path), media=media, mod=mod, tmp=tmp_path)


def test_sniff_and_open_image_dispatch(tmp_path, e01):
    cases = {"a.raw": (b"\x00" * 600, "raw"), "short.bin": (b"EVF", "raw"),
             "b.Ex01": (ewf.EWF2 + b"x" * 20, "ex01"), "c.L01": (ewf.LOGICAL[0] + b"x" * 20, "logical"),
             "d.Lx01": (ewf.LOGICAL[1] + b"x" * 20, "logical"), "e.E01": (ewf.EWF1 + b"x" * 20, "e01")}
    for name, (blob, kind) in cases.items():
        p = tmp_path / name
        p.write_bytes(blob)
        assert sniff(str(p)) == kind, name
    assert isinstance(open_image(str(tmp_path / "a.raw")), RawImage)
    assert isinstance(open_image(str(tmp_path / "e.E01")), EwfImage)
    assert open_image(str(tmp_path / "b.Ex01")).info().format == "ex01"
    with pytest.raises(ValueError, match="logical"):
        open_image(str(tmp_path / "c.L01"))
    with pytest.raises(FileNotFoundError):
        open_image(str(tmp_path / "missing"))


def test_sniff_ignores_non_regular_files(tmp_path):
    assert sniff(str(tmp_path)) == "raw"


def test_ewf_info_read_clamp_close(e01):
    with open_image(e01.path) as img:
        info = img.info()
        assert (info.size, info.format, info.sector_size) == (len(e01.media), "e01", 512)
        assert img.read_at(10, 20) == e01.media[10:30]
        assert img.read_at(len(e01.media) - 5, 100) == e01.media[-5:]
        assert img.read_at(len(e01.media) + 1, 10) == b""
        with pytest.raises(ValueError):
            img.read_at(-1, 1)
    h = e01.mod.handles[0]
    assert h.closed and h.opened == ([e01.path], "r")
    with pytest.raises(ValueError):
        img.read_at(0, 1)
    img.close()


def test_segments_come_from_glob_and_empty_is_error(e01, monkeypatch):
    mod = fake_pyewf(e01.media, segments=["x.E01", "x.E02"], bps=4096)
    monkeypatch.setattr(ewf, "load_pyewf", lambda: mod)
    with open_image(e01.path) as img:
        assert img.info().sector_size == 4096
    assert mod.handles[0].opened[0] == ["x.E01", "x.E02"]
    empty = fake_pyewf(e01.media, segments=[])
    monkeypatch.setattr(ewf, "load_pyewf", lambda: empty)
    with pytest.raises(FileNotFoundError):
        open_image(e01.path)
    assert not empty.handles


def test_stored_hashes_best_effort(e01, monkeypatch):
    mod = fake_pyewf(e01.media, hashes={"MD5": " ABC123 "})
    monkeypatch.setattr(ewf, "load_pyewf", lambda: mod)
    with open_image(e01.path) as img:
        assert img.stored_hashes() == {"md5": "abc123"}
    mod2 = fake_pyewf(e01.media)
    monkeypatch.setattr(ewf, "load_pyewf", lambda: mod2)
    with open_image(e01.path) as img:
        assert img.stored_hashes() == {}

    class NoHash(FakeHandle):
        get_hash_value = None

    mod3 = SimpleNamespace(glob=lambda p: [p], handle=lambda: NoHash(e01.media, {}, 512, 0))
    monkeypatch.setattr(ewf, "load_pyewf", lambda: mod3)
    with open_image(e01.path) as img:
        assert img.stored_hashes() == {}


def test_concurrent_reads_are_atomic(e01, monkeypatch):
    mod = fake_pyewf(e01.media, delay=0.0005)
    monkeypatch.setattr(ewf, "load_pyewf", lambda: mod)
    offsets = [(i * 997) % (len(e01.media) - 700) for i in range(160)]
    with open_image(e01.path) as img, ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda o: img.read_at(o, 700), offsets))
    assert all(g == e01.media[o : o + 700] for g, o in zip(got, offsets, strict=True))


def test_missing_pyewf_is_a_clear_error(e01, monkeypatch):
    monkeypatch.undo()
    monkeypatch.setitem(sys.modules, "pyewf", None)
    with pytest.raises(RuntimeError, match="pyewf is not installed"):
        open_image(e01.path)


def real_e01(tmp_path, media, md5=None, sha1=None):
    """A real EWF file (our writer), read by libewf inside the worker (T-037d)."""
    pytest.importorskip("pyewf")
    from analizator.imageio.ewf_writer import EwfWriter

    path = str(tmp_path / "real.E01")
    w = EwfWriter(path, len(media), 512)
    w.write(media)
    w.finish(md5 or MD5(media).hexdigest(), sha1 or hashlib.sha1(media).hexdigest())
    return path


def test_cli_hash_on_e01_matches_media_and_records_format(tmp_path, capsys):
    media = make_media()
    path = real_e01(tmp_path, media)
    case = str(tmp_path / "case.noindex")
    assert main(["hash", path, "--json", "--case", case]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sha256"] == hashlib.sha256(media).hexdigest() and out["format"] == "e01"
    assert out["size"] == len(media)
    assert out["stored"]["md5"] == {"value": MD5(media).hexdigest(), "match": True}
    from analizator.casedb import CaseDB
    ev = CaseDB(os.path.join(case, "case.db")).list_evidence()
    assert ev[0]["format"] == "e01" and ev[0]["sha256"] == out["sha256"]


def test_cli_hash_verifies_stored_acquisition_hash(tmp_path, capsys):
    media = make_media()
    path = real_e01(tmp_path, media, md5="1" * 32)  # libewf reads back the MD5 our writer stores (all zeros = absent)
    case = str(tmp_path / "case.noindex")
    assert main(["hash", path, "--case", case]) == 3
    cap = capsys.readouterr()
    assert "md5=" + "1" * 32 + " MISMATCH" in cap.out
    assert "stored md5" in cap.err and MD5(media).hexdigest() in cap.err
    actions = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert actions == ["hash_start", "hash_mismatch"] and verify(os.path.join(case, "audit.jsonl")).ok


def test_cli_partitions_on_e01(tmp_path, capsys):
    path = real_e01(tmp_path, make_media())
    assert main(["partitions", path, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["scheme"] == "mbr" and out["partitions"][0]["offset"] == 8 * 512


def test_cli_rejects_logical_evidence(tmp_path, capsys):
    p = tmp_path / "x.L01"
    p.write_bytes(ewf.LOGICAL[0] + b"\x00" * 40)
    assert main(["hash", str(p)]) == 1
    assert "logical evidence" in capsys.readouterr().err


def test_multi_segment_e01_decoded_in_the_worker(tmp_path, capsys):
    """Several segment files served by index; libewf in the worker joins them (T-037d)."""
    pytest.importorskip("pyewf")
    from analizator.imageio.ewf_writer import EwfWriter

    media = os.urandom(4 << 20)
    path = str(tmp_path / "multi.E01")
    w = EwfWriter(path, len(media), 512, segment_size=1 << 20)
    w.write(media)
    files = w.finish(MD5(media).hexdigest(), hashlib.sha1(media).hexdigest())
    assert len(files) > 1
    assert main(["hash", path, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sha256"] == hashlib.sha256(media).hexdigest() and out["stored"]["md5"]["match"] is True


@pytest.mark.parametrize("signature,label", [
    (b"ADSEGMENTEDFILE\x00", "AD1"),
    (ewf.LOGICAL[0], "L01"),
    (ewf.LOGICAL[1], "Lx01"),
])
def test_logical_containers_never_fall_back_to_disk(tmp_path, capsys, signature, label):
    from analizator.gui.wizard_plan import check_image

    path = str(tmp_path / "renamed.dd")
    # Competing footer magic must not override a logical container header.
    with open(path, "wb") as stream:
        stream.write(signature.ljust(512, b"\0") + b"conectix" + bytes(504))
    assert sniff(path) == ("ad1" if label == "AD1" else "logical")
    for opener in (open_image, check_image):
        with pytest.raises(ValueError, match=label):
            opener(path)
    assert main(["hash", path]) == 1
    assert label in capsys.readouterr().err


def test_ad1_extension_alone_does_not_change_raw(tmp_path):
    p = tmp_path / "sample.ad1"
    p.write_bytes(b"ADSEGMENTEDFIL" + bytes(512))
    assert sniff(str(p)) == "raw"
