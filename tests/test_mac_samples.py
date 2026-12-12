# FILE: tests/test_mac_samples.py
"""Images made with hdiutil on macOS 27.2.1 for this project (tests/data/README.md), read through the worker:
a .sparseimage with chained band index headers (T-008d), exFAT with files (T-011w) and APFS with a Spotlight
index whose tables live in dbStr-N.map files (T-029c)."""
import gzip
import importlib.util
import json
from pathlib import Path

import pytest

from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.fsbackend import WorkerFs
from analizator.imageio import sniff
from analizator.isolated import IsolatedImage, open_evidence, partition_table

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")]
DATA = Path(__file__).parent / "data"
A_TXT = b"test\n"


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    root = tmp_path_factory.mktemp("mac")
    out = {}
    for name in ("apfs_bands.sparseimage.gz", "exfat_macos.raw.gz", "spot_macos27.raw.gz"):
        dst = root / name[:-3]
        dst.write_bytes(gzip.decompress((DATA / name).read_bytes()))
        out[name] = str(dst)
    return out


def walk(fs):
    entries: list = []
    fs.walk("/", True, entries.append)
    return {e.path: e for e in entries}


def test_sparseimage_with_chained_index_headers(images):
    path = images["apfs_bands.sparseimage.gz"]
    assert sniff(path) == "sparseimage"
    with open_evidence(path) as img:
        assert isinstance(img, IsolatedImage) and img.info().size == 64 << 20
        (part,) = partition_table(img).partitions
        fs = WorkerFs(img, part)
        files = walk(fs)
        assert fs.fs_type == "apfs"
        assert files["/losowe.bin"].size == 10_000_000 and files["/probka/ls.bin"].size == 252_512
        # a.txt and the tree metadata sit in bands listed only by the later index headers.
        assert fs.read("/probka/a.txt", 0, 100) == A_TXT


def test_exfat_with_files_and_deleted_entry(images):
    with open_evidence(images["exfat_macos.raw.gz"]) as img:
        (part,) = partition_table(img).partitions
        assert (part.scheme, part.type_id, part.offset) == ("mbr", "07", 512)
        fs = WorkerFs(img, part)
        files = walk(fs)
        assert fs.fs_type == "exfat"
        assert fs.read("/a.txt", 0, 100) == A_TXT
        assert files["/ls.bin"].size == 252_512 and files["/ls.bin"].allocated
        deleted = [p for p, e in files.items() if not e.allocated]
        assert len(deleted) == 1 and deleted[0].startswith("/.BC.T_")


def test_spotlight_store_with_dbstr_maps(images, tmp_path, capsys):
    case = str(tmp_path / "c.noindex")
    assert main(["scan", images["spot_macos27.raw.gz"], "--partition", "1", "--case", case, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["errors"] == 0
    items = [a for a in CaseDB(f"{case}/case.db").artifacts("spotlight_item") if a["source_path"].endswith("/.store.db")]
    by_name = {a["data"]["name"]: a["data"] for a in items}
    assert set(by_name) == {"a.txt", "ls.bin"}
    a = by_name["a.txt"]
    assert (a["path"], a["size"], a["content_type"], a["owner_uid"]) == ("/a.txt", 5, "public.plain-text", 501)
    assert a["created_ns"] // 10**9 == 1797081594  # 2026-12-12 13:19:54 UTC, when hdiutil copied the file
