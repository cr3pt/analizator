"""T-064: opt-in xattrs are ordinary files, with exact bytes or an explicit error."""
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from analizator.contracts.types import FileEntry
from analizator.fs.export_xattr import MAX_XATTR_EXPORT, ExportXattr, XattrRef
from analizator.recover import RecoveryError, RecoveryWriter, export_messages
from analizator.worker.tasks import fs as task
from tests.test_export_ads import _loopback
from tests.test_recover import msg


def test_loss_aware_values_check_size_before_reading():
    read = Mock(return_value=b"short")
    assert ExportXattr.read("user.big", MAX_XATTR_EXPORT + 1, MAX_XATTR_EXPORT, read).value is None
    read.assert_not_called()
    truncated = ExportXattr.read("user.truncated", 10, MAX_XATTR_EXPORT, read)
    assert truncated.value is None and truncated.size == 10 and "short" in truncated.error
    assert ExportXattr.read("user.empty", 0, MAX_XATTR_EXPORT, read).value == b""


def test_preview_and_export_share_reader_but_not_truncation_policy():
    read = Mock(side_effect=lambda n: b"abcd"[:n])
    ref = XattrRef("attr", 4, read)
    assert ref.preview(2) == b"ab"
    assert ref.export(2).value is None
    read.assert_called_once_with(2)
    assert ref.export(4).value == b"abcd"


def test_ext_external_inode_is_not_an_empty_attribute():
    from analizator.fs.ext_xattr import _export_entries, parse_entries
    from tests.test_ext_xattr import entry

    block = entry(1, b"external", 0, 2048, inum=77) + bytes(8)
    attr = _export_entries(block, 0, 0)["user.external"]
    assert attr.value is None and attr.size == 2048 and "external" in attr.error
    assert parse_entries(block, 0, 0) == {"user.external": b""}  # existing preview interface


def test_xattrs_of_selected_directory_and_missing_records(tmp_path):
    class Fs:
        fs_type = "ext4"

        def stat(self, path):
            return FileEntry(path, 1, "dir", 0)

        def direct_children(self, path):
            return iter((FileEntry("/a/dir", 2, "dir", 0), FileEntry("/a/gone", 3, "file", 0, False),
                         FileEntry("/a/link", 4, "symlink", 0)))

        def export_xattrs(self, entry, maximum):
            assert maximum == MAX_XATTR_EXPORT
            yield ExportXattr("user.label/../x", 0, b"")
            if entry.path == "/a/dir":
                yield ExportXattr("user.unreadable", 123, None, "external xattr value inode is not supported")

    fs = Fs()
    entries = task.export_entries(fs, "/a", False, include_xattrs=True)
    writer = RecoveryWriter(str(tmp_path / "out"), 2 << 20, 2 << 20, keep_empty=True)
    errors = []
    for artifact in export_messages(fs, entries, 2 << 20, errors, include_xattrs=True):
        writer.feed(artifact)
    first, second, skipped = writer.records
    assert errors == []
    assert (first["path"], first["xattr_name"], first["file"]) == ("/a", "user.label/../x", "xattrs/000001.bin")
    assert (tmp_path / "out" / first["file"]).read_bytes() == b""
    assert first["source_entry"] == {"path": "/a", "inode": 1} and first["read_status"] == "complete"
    assert second["path"] == skipped["path"] == "/a/dir"
    assert skipped["file"] is None and skipped["xattr_size"] == 123 and skipped["error"]
    assert skipped["sha256"] is None and skipped["read_status"] == "unavailable"
    assert skipped["source_entry"] == {"path": "/a/dir", "inode": 2}
    assert not (tmp_path / "out" / "xattrs" / "000003.bin").exists()


def test_writer_rejects_mixed_and_changed_metadata(tmp_path):
    writer = RecoveryWriter(str(tmp_path / "out"), 100, 100, keep_empty=True)
    with pytest.raises(RecoveryError, match="metadata"):
        writer.feed(msg(1, "/doc:stream", 0, stream_name="stream", xattr_name="user.x", xattr_size=1))
    writer.feed(msg(1, "/doc", 0, b"x", xattr_name="user.x", xattr_size=1))
    try:
        with pytest.raises(RecoveryError, match="inconsistent"):
            writer.feed(msg(1, "/doc", 1, last=True, xattr_name="user.x", xattr_size=2))
    finally:
        writer.close()
    assert writer.records[0]["error"]


def test_xattr_export_flag_worker_and_unsupported_filesystem():
    assert task.validate({"op": "export", "size": 1, "include_xattrs": True})["include_xattrs"]
    for op, value in (("export", 1), ("read", True)):
        with pytest.raises(task.TaskParamsError):
            task.validate({"op": op, "size": 1, "include_xattrs": value})
    errors = []
    assert list(export_messages(object(), (), 100, errors, include_xattrs=True)) == []
    assert errors == ["xattr export is not supported on unknown"]


@pytest.mark.parametrize(("fixture", "module", "source", "name", "expected"), [
    ("ext4.raw.gz", "pytsk3", "/a_directory/a_file", "user.myxattr", b"My extended attribute"),
    ("apfs.raw.gz", "pyfsapfs", "/a_directory/a_resourcefork", "com.apple.ResourceFork", b"My resource fork\n"),
    ("hfsplus.raw.gz", "pytsk3", "/a_directory/a_file", "myxattr", b"My extended attribute"),
    ("hfsplus.raw.gz", "pytsk3", "/a_directory/a_resourcefork", "com.apple.ResourceFork", b"My resource fork\n"),
])
@pytest.mark.integration
@pytest.mark.parametrize("native", [False, pytest.param(True, marks=pytest.mark.skipif(
    os.environ.get("ANALIZATOR_TEST_XATTR_SANDBOX") != "1", reason="requires host with an active OS sandbox"
))], ids=["loopback", "sandbox"])
def test_cli_export_xattrs_from_reference_image(tmp_path, capsys, monkeypatch, fixture, module, source, name,
                                                expected, native):
    if importlib.util.find_spec(module) is None:
        pytest.skip(f"missing {module}")
    from analizator import commands_fs
    from analizator.audit import verify
    from analizator.casedb import CaseDB
    from analizator.cli import main
    from analizator.partitions import scan
    from analizator.worker import supervisor

    image = tmp_path / "evidence.raw"
    image.write_bytes(gzip.decompress((Path(__file__).parent / "data" / fixture).read_bytes()))
    before = hashlib.sha256(image.read_bytes()).digest()
    if not native:
        monkeypatch.setattr(commands_fs, "select_partition",
                            lambda img, index, **kw: commands_fs.resolve_partition(img, index, scan(img).partitions))
        monkeypatch.setattr(supervisor, "run_worker", _loopback)
    case = tmp_path / "case.noindex"
    args = ["export", str(image), "--case", str(case), "--path", source, "--keep-names", "--json"]
    assert main(args) == 0
    assert not any("xattr_name" in a for a in json.loads(capsys.readouterr().out)["files"])
    assert main([*args, "--include-xattrs"]) == 0
    result = json.loads(capsys.readouterr().out)
    dest = case / result["out"]
    row, = [r for r in result["files"] if r.get("xattr_name") == name]
    if fixture == "hfsplus.raw.gz":
        assert {r["xattr_name"] for r in result["files"] if "xattr_name" in r} == {name}
    assert row["path"] == source and row["xattr_size"] == len(expected)
    owner, = [r for r in result["files"] if r["path"] == source and "xattr_name" not in r]
    assert row["source_entry"] == {"path": source, "inode": owner["inode"]}
    assert row["source_record_seq"] == owner["seq"] and row["read_status"] == "complete"
    assert row["error"] is None and row["sha256"] == hashlib.sha256(expected).hexdigest()
    assert Path(row["file"]).parent == Path("xattrs") and (dest / row["file"]).read_bytes() == expected
    assert json.loads((dest / "manifest.json").read_text(encoding="utf-8"))["files"] == result["files"]
    assert hashlib.sha256(image.read_bytes()).digest() == before
    assert verify(str(case / "audit.jsonl")).ok
    db = CaseDB(str(case / "case.db"))
    try:
        assert any(a["data"].get("xattr_name") == name for a in db.artifacts("exported_file"))
    finally:
        db.close()


def test_apfs_snapshot_exports_original_attributes():
    from analizator.fs.apfs_snapfs import ApfsSnapshotFileSystem
    from tests.apfs_fixture import SNAP, Blocks

    src = Blocks()
    fs = ApfsSnapshotFileSystem(src, 0, src.size, 0, SNAP)
    path = "/Users/jdoe/Downloads/raport_Q3.zip"
    attrs = {a.name: a for a in fs.export_xattrs(fs.stat(path), MAX_XATTR_EXPORT)}
    quarantine = attrs["com.apple.quarantine"]
    assert quarantine.value == fs.xattrs(path)["com.apple.quarantine"]
    assert quarantine.size == len(quarantine.value)
    limited = {a.name: a for a in fs.export_xattrs(fs.stat(path), 1)}
    assert limited[quarantine.name].value is None and "larger" in limited[quarantine.name].error


def test_manifest_keeps_partition_volume_and_snapshot_separate(noindex_dir, monkeypatch, capsys):
    from contextlib import contextmanager

    from analizator import commands_recover
    from analizator.cli import main
    from analizator.contracts.types import Partition

    class Fs:
        def export(self, _path, _recursive, _limit, sink, **flags):
            assert flags["include_xattrs"]
            sink(msg(1, "/doc", 0, last=True, inode=77, xattr_name="user.empty", xattr_size=0))
            return []

    @contextmanager
    def opened(args):
        assert (args.partition, args.volume, args.snapshot) == (3, 2, "revision")
        yield None, Fs(), Partition(3, 4096, 8192, "gpt", "apfs")

    monkeypatch.setattr(commands_recover, "opened", opened)
    image = noindex_dir / "image.raw"
    case = noindex_dir / "case.noindex"
    assert main(["export", str(image), "--case", str(case), "--partition", "3", "--volume", "2",
                 "--snapshot", "revision", "--include-xattrs", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    manifest = json.loads((case / result["out"] / "manifest.json").read_text())
    assert manifest["source_view"] == {
        "image_path": str(image), "partition_index": 3, "partition_offset": 4096,
        "partition_length": 8192, "volume_index": 2, "snapshot": "revision", "shadow": None,
    }
    rec, = manifest["files"]
    assert rec["source_entry"] == {"path": "/doc", "inode": 77}
    assert rec["source_record_seq"] is None and rec["read_status"] == "complete"
