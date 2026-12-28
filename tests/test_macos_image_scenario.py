# FILE: tests/test_macos_image_scenario.py
"""scripts/macos_image without the VM: artifact paths hit the detectors, builders parse, actions are sane."""
import gzip
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "macos_image"))
binfmt = pytest.importorskip("binfmt")
build = pytest.importorskip("build")

from analizator.detect import macho  # noqa: E402
from analizator.plugins.standard import (  # noqa: E402
    browsers,
    macos_dsstore,
    macos_knowledgec,
    macos_messages,
    macos_notes,
    macos_quarantine,
    macos_tcc,
)


@pytest.fixture(scope="module")
def plan():
    return build.scenario("apfs")


def paths(plan):
    return {"/" + it.path for it in plan.items}


@pytest.mark.parametrize("rx", [browsers.SAFARI_DB, browsers.SAFARI_DL, browsers.CHROMIUM, macos_quarantine.EVENTS_DB,
                                macos_tcc.TCC_DB, macos_knowledgec.KNOWLEDGE_DB, macos_messages.CHAT_DB,
                                macos_notes.NOTE_DB])
def test_every_parser_has_a_file(plan, rx):
    assert any(rx.search(p) for p in paths(plan)), rx.pattern


def test_builders_parse_with_analizator_parsers():
    ds = binfmt.ds_store(binfmt.put_back("a.pkg", "Users/jdoe/Downloads/", "a.pkg"))
    assert macos_dsstore.put_back(ds) == {"a.pkg": ("Users/jdoe/Downloads/", "a.pkg")}
    assert macos_dsstore.parse(binfmt.ds_store([binfmt.iloc("x.pdf", 1, 2)])) == ["x.pdf"]
    stub = binfmt.macho_stub()
    (s,) = macho.parse(lambda off, n: stub[off:off + n], len(stub))
    assert s.arch == "arm64" and s.signature is None
    assert gzip.decompress(binfmt.fsevents_page([("a", 1, 1)])).startswith(b"2SLD")
    assert binfmt.pdf("x").rstrip().endswith(b"%%EOF") and binfmt.jpeg("x").endswith(b"\xff\xd9")


def test_actions_ordered_by_time_and_complete(plan, tmp_path):
    segs = build.payload_tar(plan, tmp_path / "p.tar")
    script = build.actions(plan, segs)
    stamps = [int(line.split("@")[1].split()[0]) for line in script.splitlines() if line.startswith("date -s @")]
    assert stamps == sorted(stamps) and len(set(stamps)) == len(stamps)
    assert script.count("| tar -x -C /mnt") == len({it.t for it in plan.items})
    with tarfile.open(tmp_path / "p.tar", ignore_zeros=True) as tar:
        assert sorted(tar.getnames()) == sorted(it.path for it in plan.items)
    assert script.count("guest_xattr set") == len(plan.xattrs) and "guest_xattr snap" in script
    assert script.index("guest_xattr snap") < script.index("rm -f /mnt/Users/jdoe/Pictures/IMG_0001.jpg")


def test_no_hfs_snapshot_and_unique_paths():
    p = build.scenario("hfsplus")
    assert not any("snap" in cmd for _, cmd in p.steps)
    assert len(paths(p)) == len(p.items)
