import base64
import gzip
import hashlib
import json
import struct
from pathlib import Path

import pytest

from analizator import carve_text
from analizator.audit import verify
from analizator.cli import main
from analizator.imageio.ewf_writer import EwfWriter
from analizator.worker import supervisor
from analizator.worker.tasks.fs import TaskParamsError, validate
from tests.test_export_ads import _loopback


@pytest.mark.parametrize("enc", ["utf-8", "utf-16-le"])
def test_fragments_cross_read_window_but_not_free_extent(monkeypatch, enc):
    monkeypatch.setattr(carve_text, "WINDOW", 13)
    needle = "zażółć"
    text = "def zażółć():\n\tpass"
    data = b"\0" * 17 + text.encode(enc) + b"\0" * 2
    hit = data.index(needle.encode(enc))

    def read(o, n):
        assert 0 <= o <= o + n <= len(data)
        return data[o:o + n]

    errors = []
    first, last = list(carve_text.text_messages(read, [(1, len(data))], needle, 1000, errors))
    assert base64.b64decode(first.data["b64"]).decode(enc) == text
    assert last.source_path.endswith(f"@17-{hit}") and not errors
    assert not list(carve_text.text_messages(read, [(1, hit + 3), (hit + 3, len(data))], needle, 1000, errors))

    repeated = data + data
    assert len(list(carve_text.text_messages(lambda o, n: repeated[o:o + n], [(0, len(repeated))],
                                             needle, 1, errors))) == 2
    assert "partial" in errors[-1]


def test_short_read_does_not_silently_complete():
    with pytest.raises(OSError, match="short read"):
        list(carve_text.text_messages(lambda o, n: b"", [(0, 100)], "needle", 5, []))


@pytest.mark.parametrize("changes", [
    {"query": ""}, {"query": "   "}, {"query": "\x1bhello"}, {"query": "a" * 257},
    {"scope": "all"}, {"shadow": 1}, {"snapshot": "now"}, {"max_hits": 1001}, {"types": ["pdf"]},
])
def test_worker_rejects_bad_text_jobs(changes):
    params = {"op": "carve", "size": 1 << 20, "query": "test", "types": [], "max_hits": 5}
    assert validate(params)["query"] == "test"
    with pytest.raises(TaskParamsError):
        validate({**params, **changes})


@pytest.mark.integration
@pytest.mark.parametrize("image_type", ["raw", "E01"])
def test_cli_carves_only_ntfs_free_ranges(noindex_dir, monkeypatch, capsys, image_type):
    pytest.importorskip("pytsk3")
    marker = "def sample_test"
    media = bytearray(gzip.decompress((Path(__file__).parent / "data/ntfs.raw.gz").read_bytes()))
    # Known fixture positions: the first is inside the allocated $MFT, the others
    # are in unallocated clusters. Changing the allocated file's payload does not
    # change the volume bitmap or its metadata.
    live = media.index(b"place,user,password")
    media[live:live + len(marker)] = marker.encode()
    fragments = [(12290, f"{marker}():\n    return 'test'\n", "utf-8"),
                 (100001, f"# test\r\n{marker}():\r\n    pass", "utf-16-le")]
    expected = {}
    for off, frag, enc in fragments:
        exact = frag.encode(enc)
        media[off:off + len(exact)] = exact
        expected[off] = (exact, off + exact.index(marker.encode(enc)))
    # Put NTFS in MBR partition 1 at a nonzero offset.
    offset = 1 << 20
    disk = bytearray(offset)
    struct.pack_into("<B3sB3sII", disk, 446, 0, bytes(3), 7, bytes(3), offset // 512, len(media) // 512)
    disk[510:512] = b"\x55\xaa"
    disk += media
    img = noindex_dir / f"fixture.{image_type}"
    if image_type == "E01":
        pytest.importorskip("pyewf")
        writer = EwfWriter(str(img), len(disk))
        writer.write(bytes(disk))
        writer.finish(hashlib.md5(disk, usedforsecurity=False).hexdigest(),
                      hashlib.sha1(disk, usedforsecurity=False).hexdigest())
    else:
        img.write_bytes(disk)
    before = hashlib.sha256(img.read_bytes()).digest()

    monkeypatch.setattr(supervisor, "run_worker", _loopback)
    case = noindex_dir / "case.noindex"
    assert main(["carve", str(img), "--partition", "1", "--case", str(case), "--text", marker, "--json"]) == 0
    response = json.loads(capsys.readouterr().out)
    assert response["errors"] == 0 and len(response["files"]) == 2
    out = case / response["out"]
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["source_view"]["partition_offset"] == offset
    for rec in manifest["files"]:
        start = rec["partition_offset"]
        exact, hit = expected[start]
        assert rec["hit_partition_offset"] == hit and rec["hit_image_offset"] == offset + hit
        assert rec["image_offset"] == offset + start
        assert rec["sha256"] == hashlib.sha256(exact).hexdigest()
        assert rec["file"].endswith(".txt") and (out / rec["file"]).read_bytes() == exact
    audit = case / "audit.jsonl"
    assert marker not in audit.read_text() and verify(str(audit)).ok
    assert hashlib.sha256(img.read_bytes()).digest() == before
