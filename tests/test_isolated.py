"""T-037c: containers are decoded only in workers; the parent validates what workers report."""
import gzip
from pathlib import Path

import pytest

from analizator import imageio
from analizator.cli import main
from analizator.contracts.types import Artifact
from analizator.isolated import IsolatedImage, IsolatedImageError, open_evidence
from analizator.worker import supervisor
from analizator.worker.supervisor import WorkerResult

DATA = Path(__file__).parent / "data"
DECODERS = ["DmgImage", "VmdkImage", "Qcow2Image", "VhdImage", "VhdxImage", "SparseImage", "SparseBundleImage"]


def _img(tmp_path, name):
    p = tmp_path / name[:-3]
    p.write_bytes(gzip.decompress((DATA / name).read_bytes()))
    return str(p)


@pytest.mark.integration
@pytest.mark.parametrize("name", ["image.vhd.gz", "ext2.qcow2.gz", "hfsplus.sparseimage.gz"])
def test_parent_never_runs_a_container_decoder(tmp_path, monkeypatch, capsys, name):
    pytest.importorskip("pytsk3")
    path = _img(tmp_path, name)

    def boom(*a, **k):
        raise AssertionError("container decoded in the parent process")

    for cls in DECODERS:
        monkeypatch.setattr(getattr(imageio, cls), "__init__", boom)
    part = ["--partition", "1"] if "sparseimage" in name else []
    assert main(["partitions", path, "--json"]) == 0
    assert main(["hash", path, "--json"]) == 0
    assert main(["ls", path, *part, "--json"]) == 0
    assert "passwords.txt" in capsys.readouterr().out


def _fake(monkeypatch, data, status="ok"):
    def run_worker(*a, **k):
        return WorkerResult(status, (Artifact("worker.image", "x", "/", None, data),))
    monkeypatch.setattr(supervisor, "run_worker", run_worker)


PART: dict = {"index": 1, "offset": 512, "length": 1024, "scheme": "mbr", "type_id": "0x83", "label": None}
GOOD: dict = {"size": 4096, "sector_size": 512, "scheme": "mbr", "warnings": [], "partitions": [PART]}


@pytest.mark.parametrize("bad", [
    {"size": -1}, {"size": "4096"}, {"sector_size": 7}, {"partitions": "x"},
    {"partitions": [{**PART, "length": 4096}]},
    {"partitions": [{**PART, "type_id": 5}]},
    {"partitions": [PART] * 1025},
])
def test_hostile_worker_info_is_rejected(tmp_path, monkeypatch, bad):
    p = tmp_path / "x.vhd"
    p.write_bytes(b"\0" * 1024)
    _fake(monkeypatch, {**GOOD, **bad})
    with IsolatedImage(str(p), "vhd") as img, pytest.raises(IsolatedImageError):
        img.info()


def test_worker_info_accepted_and_digests_checked(tmp_path, monkeypatch):
    p = tmp_path / "x.vhd"
    p.write_bytes(b"\0" * 1024)
    _fake(monkeypatch, GOOD)
    img = IsolatedImage(str(p), "vhd")
    assert img.info().size == 4096 and img.partition_table().partitions[0].offset == 512
    _fake(monkeypatch, {"size": 4096, "md5": "0" * 32, "sha1": "0" * 40, "sha256": "g" * 64})
    with pytest.raises(IsolatedImageError, match="digests"):
        img.digests()
    _fake(monkeypatch, {"size": 100, "md5": "0" * 32, "sha1": "0" * 40, "sha256": "0" * 64})
    with pytest.raises(IsolatedImageError, match="different number"):
        img.digests()
    img.close()


def test_raw_stays_in_process(tmp_path):
    p = tmp_path / "x.raw"
    p.write_bytes(b"\0" * 1024)
    with open_evidence(str(p)) as img:
        assert isinstance(img, imageio.RawImage)


def test_failed_worker_is_an_error(tmp_path, monkeypatch):
    p = tmp_path / "x.vhd"
    p.write_bytes(b"\0" * 1024)
    _fake(monkeypatch, GOOD, status="crashed")
    with IsolatedImage(str(p), "vhd") as img, pytest.raises(IsolatedImageError, match="crashed"):
        img.partition_table()


def test_raw_partition_table_is_parsed_in_a_worker(tmp_path, monkeypatch, capsys):
    """T-039: GPT/APM/MBR of a RAW image are hostile input too; the parent only serves bytes."""
    import struct

    from analizator import isolated, partitions

    data = bytearray(64 * 512)
    data[446 + 4] = 0x83
    struct.pack_into("<II", data, 446 + 8, 8, 16)
    data[510:512] = b"\x55\xaa"
    p = tmp_path / "disk.dd"
    p.write_bytes(bytes(data))

    def boom(*a, **k):
        raise AssertionError("partition table parsed in the parent process")

    monkeypatch.setattr(isolated, "scan", boom)
    monkeypatch.setattr(partitions, "scan", boom)
    assert main(["partitions", str(p), "--json"]) == 0
    import json

    out = json.loads(capsys.readouterr().out)
    assert out["scheme"] == "mbr" and out["partitions"][0]["offset"] == 8 * 512
