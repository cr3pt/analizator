"""T-064: opt-in alternate streams, with a generated NTFS volume and test-only worker channel."""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from analizator.contracts.types import FileEntry
from analizator.export_names import KeepNames
from analizator.recover import RecoveryError, RecoveryWriter, export_messages
from analizator.worker.tasks import fs as task
from tests.test_recover import msg


def test_colon_on_other_filesystems_is_not_an_ads(tmp_path):
    class Fs:
        fs_type = "ext4"

        def stat(self, path):
            return FileEntry(path, 1, "file", 3)

        def read(self, path, offset, length):
            return b"ext"[offset:offset + length]

    fs = Fs()
    writer = RecoveryWriter(str(tmp_path / "out"), 100, 100, KeepNames())
    entries = task.export_entries(fs, "/colon:name", False, include_ads=True)
    for artifact in export_messages(fs, entries, 100, []):
        writer.feed(artifact)
    rec = writer.records[0]
    assert rec["file"] == "files/colon_name"
    assert "stream_name" not in rec


def test_ads_short_os_write_hashes_only_bytes_actually_saved(tmp_path, monkeypatch):
    writer = RecoveryWriter(str(tmp_path / "out"), 100, 100, KeepNames())
    write = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: write(fd, data[:2]))
    writer.feed(msg(1, "/doc.txt:zone", 0, b"abcdef", stream_name="zone"))
    rec = writer.feed(msg(1, "/doc.txt:zone", 6, last=True, stream_name="zone"))
    assert rec["file"] == "streams/000001.bin"
    assert rec["source_file"] == "/doc.txt" and rec["stream_name"] == "zone"
    assert (tmp_path / "out" / rec["file"]).read_bytes() == b"abcdef"
    assert rec["sha256"] == hashlib.sha256(b"abcdef").hexdigest()
    assert writer.total == 6


def test_ads_metadata_must_match_source_and_remain_constant(tmp_path):
    writer = RecoveryWriter(str(tmp_path / "out"), 100, 100, KeepNames())
    with pytest.raises(RecoveryError, match="metadata"):
        writer.feed(msg(1, "/doc.txt:zone", 0, stream_name="other"))
    writer.feed(msg(1, "/doc.txt:zone", 0, b"x", stream_name="zone"))
    try:
        with pytest.raises(RecoveryError, match="inconsistent"):
            writer.feed(msg(1, "/doc.txt:zone", 1, last=True))
    finally:
        writer.close()
    assert writer.records[0]["error"]


def test_only_export_accepts_boolean_ads_option():
    assert task.validate({"op": "export", "size": 0})["include_ads"] is False
    assert task.validate({"op": "export", "size": 0, "include_ads": True})["include_ads"] is True
    for op, value in (("export", 1), ("recover", True)):
        with pytest.raises(task.TaskParamsError):
            task.validate({"op": op, "size": 0, "include_ads": value})


def _fixture(tmp_path):
    for tool in ("mkntfs", "ntfscp"):
        if not shutil.which(tool):
            pytest.skip(f"missing {tool}")
    image = tmp_path / "ntfs.img"
    with image.open("xb") as file:
        file.truncate(16 << 20)
    subprocess.run(["mkntfs", "-q", "-F", "-f", str(image)], check=True, capture_output=True)
    contents = {"/doc.txt": b"document", "/doc.txt:zone": b"origin" * 100_000, "/doc.txt:empty": b""}
    for path, data in contents.items():
        name, sep, stream = path.lstrip("/").partition(":")
        src = tmp_path / "source"
        src.write_bytes(data)
        flags = ["-N", stream] if sep else []
        subprocess.run(["ntfscp", "-f", *flags, str(image), str(src), name], check=True, capture_output=True)
    return image, contents


def _loopback(module, limits, on_read, *, params, sandbox, on_artifact, **kwargs):
    """Run the actual worker task with a local channel on the generated image, not OS isolation."""
    from analizator.ipc.messages import WORKER_TO_PARENT, ArtifactMsg, ReadRequest, decode, encode
    from analizator.worker.supervisor import WorkerResult

    assert sandbox and module == "analizator.worker.tasks.fs"
    errors = []

    class LocalChannel:
        def read(self, offset, length, file=0):
            return on_read(ReadRequest(1, offset, length, file))

        def artifact(self, artifact):
            message = decode(encode(ArtifactMsg(artifact)), WORKER_TO_PARENT)
            assert isinstance(message, ArtifactMsg)
            on_artifact(message.artifact)

        def error(self, detail):
            errors.append(detail)

    task.run(LocalChannel(), task.validate(params))
    return WorkerResult("ok", errors=tuple(errors))


@pytest.mark.integration
@pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")
@pytest.mark.parametrize("native", [False, pytest.param(True, marks=pytest.mark.skipif(
    os.environ.get("ANALIZATOR_TEST_ADS_SANDBOX") != "1", reason="requires host with an active OS sandbox"
))], ids=["loopback", "sandbox"])
def test_export_cli_ads_from_ntfs(tmp_path, capsys, monkeypatch, native):
    from analizator.audit import verify
    from analizator.casedb import CaseDB
    from analizator.cli import main
    from analizator.worker import supervisor

    image, contents = _fixture(tmp_path)
    before = hashlib.sha256(image.read_bytes()).digest()
    if not native:
        from analizator import commands_fs

        # The synthetic fixture is a bare volume; bypass only the partition discovery worker.
        monkeypatch.setattr(commands_fs, "select_partition",
                            lambda img, index, **kw: commands_fs.resolve_partition(img, index, ()))
        monkeypatch.setattr(supervisor, "run_worker", _loopback)
    case = tmp_path / "case.noindex"

    def run(*opts):
        assert main(["export", str(image), "--case", str(case), "--json", "--keep-names", *opts]) == 0
        result = json.loads(capsys.readouterr().out)
        dest = case / result["out"]
        rows = {r["path"]: r for r in result["files"] if r["path"] in contents}
        manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["files"] == result["files"]
        return rows, dest

    rows, _ = run()
    assert set(rows) == {"/doc.txt"}
    rows, _ = run("--include-ads")
    assert set(rows) == set(contents)
    rows, dest = run("--path", "/doc.txt", "--include-ads")
    assert set(rows) == set(contents)
    for path, data in contents.items():
        row = rows[path]
        assert (dest / row["file"]).read_bytes() == data
        assert [row[n] for n in ("md5", "sha1", "sha256")] == [
            hashlib.new(kind, data).hexdigest() for kind in ("md5", "sha1", "sha256")
        ]
        if ":" in path:
            assert row["source_file"] == "/doc.txt"
            assert row["stream_name"] == path.split(":")[1]
            assert Path(row["file"]).parent == Path("streams") and row["file"].endswith(".bin")
        else:
            assert row["file"] == "files/doc.txt"
            assert "stream_name" not in row
    rows, dest = run("--path", "/doc.txt:zone")
    row = rows["/doc.txt:zone"]
    assert set(rows) == {"/doc.txt:zone"}
    assert (dest / row["file"]).read_bytes() == contents["/doc.txt:zone"]
    rows, _ = run("--path", "/doc.txt", "--include-ads", "--max-size", "10")
    assert rows["/doc.txt:zone"]["file"] is None and rows["/doc.txt:zone"]["error"]
    assert rows["/doc.txt:empty"]["file"] and rows["/doc.txt:empty"]["error"] is None
    assert hashlib.sha256(image.read_bytes()).digest() == before
    assert verify(str(case / "audit.jsonl")).ok
    db = CaseDB(str(case / "case.db"))
    try:
        assert any(a["data"].get("stream_name") == "zone" for a in db.artifacts("exported_file"))
    finally:
        db.close()
