"""Integrity checks for the parent-side unpacker with ordinary synthetic archives."""
import base64
import gzip
import hashlib
import io
import json
import os
import stat
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from analizator.contracts.types import Artifact
from analizator.ipc.messages import ReadRequest
from analizator.unpack import UnpackError, unpack_archive
from analizator.unpack.writer import UnpackWriter

PAYLOAD = b"synthetic disk data"


def _member(payload):
    return Artifact("unpack", "unpack_data", "disk.raw", None, {
        "offset": 0, "seq": 1, "b64": base64.b64encode(payload).decode(), "last": True,
    })


def _loopback(task, limits, on_read, *, params, on_artifact, **kwargs):
    raw = on_read(ReadRequest(1, 0, params["size"]))
    if params["format"] == "zip":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            decoded = archive.read("disk.raw")
    else:
        decoded = gzip.decompress(raw)
    on_artifact(_member(decoded))
    return SimpleNamespace(status="ok", errors=[])


@pytest.mark.parametrize("kind", ["zip", "gz"])
def test_unpack_manifest_matches_archive_and_saved_file(tmp_path, kind):
    archive = tmp_path / f"disk.raw.{kind}"
    if kind == "zip":
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("disk.raw", PAYLOAD)
    else:
        archive.write_bytes(gzip.compress(PAYLOAD))
    with patch("analizator.worker.supervisor.run_worker", _loopback):
        result = unpack_archive(str(archive))
    manifest = json.loads(Path(result.manifest).read_text(encoding="utf-8"))
    saved = Path(result.unpacked[0]).read_bytes()
    assert saved == PAYLOAD
    assert manifest["status"] == "complete"
    assert manifest["archive_digest_scope"] == "container_file"
    assert manifest["file_digest_scope"] == "output_file"
    assert manifest["archive_sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert manifest["files"][0]["size"] == len(saved)
    assert manifest["files"][0]["sha256"] == hashlib.sha256(saved).hexdigest()


def test_single_unpack_cli_distinguishes_container_and_written_bytes(tmp_path, capsys):
    from analizator.cli import main

    archive = tmp_path / "disk.raw.gz"
    archive.write_bytes(gzip.compress(PAYLOAD))
    case = tmp_path / "case.noindex"
    with patch("analizator.worker.supervisor.run_worker", _loopback):
        assert main(["unpack", str(archive), "--case", str(case), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["archive_digest_scope"] == "container_file"
    assert data["archive_sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert data["file_digest_scope"] == "output_file"
    output, = data["files"]
    assert output["sha256"] == hashlib.sha256(PAYLOAD).hexdigest() != data["archive_sha256"]
    event = json.loads((case / "audit.jsonl").read_text().splitlines()[-1])["event"]
    assert event["details"]["digest_scope"] == "container_file"
    assert event["details"]["file_digest_scope"] == "output_file"


def test_source_changed_status_is_not_certified(tmp_path):
    archive = tmp_path / "disk.raw.gz"
    archive.write_bytes(gzip.compress(PAYLOAD))
    stamps = [(1,), (2,)]
    with (patch("analizator.worker.supervisor.run_worker", _loopback),
          patch("analizator.unpack.run._source_stamp", side_effect=stamps),
          pytest.raises(UnpackError, match="archive changed")):
        unpack_archive(str(archive))
    assert not list(tmp_path.rglob("*.unpack*.json"))


@pytest.mark.parametrize(("field", "changed"), [
    ("st_ctime_ns", False), ("st_ino", True), ("st_dev", True), ("st_size", True),
    ("st_mtime_ns", True), ("st_birthtime_ns", True), ("st_file_attributes", True),
])
def test_windows_path_stamp_does_not_compare_distinct_ctime_fields(field, changed):
    from analizator.unpack.run import _same_source_path

    fields = dict(st_dev=7, st_ino=4, st_size=16, st_mtime_ns=20, st_ctime_ns=30,
                  st_birthtime_ns=10, st_mode=stat.S_IFREG, st_file_attributes=0)
    alternate = stat.FILE_ATTRIBUTE_REPARSE_POINT if field == "st_file_attributes" else fields[field] + 1
    assert _same_source_path(SimpleNamespace(**fields), SimpleNamespace(**(fields | {field: alternate})),
                             windows=True) is not changed


@pytest.mark.parametrize("fail", [False, True])
def test_parent_handles_short_and_failed_writes(tmp_path, fail):
    write = os.write
    calls = 0

    def short(fd, data):
        nonlocal calls
        calls += 1
        if fail and calls > 1:
            raise OSError("synthetic I/O failure")
        return write(fd, data[:3])

    writer = UnpackWriter(str(tmp_path), "unused")
    with patch("analizator.unpack.writer.os.write", short):
        writer.feed(_member(PAYLOAD))
    writer.close()
    info, = writer.files
    target = tmp_path / "disk.raw"
    if fail:
        assert not target.exists()
        assert "write failed" in info["error"] and info["size"] == 3 and "sha256" not in info
    else:
        assert target.read_bytes() == PAYLOAD
        assert info["error"] is None and info["size"] == len(PAYLOAD)
        assert info["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory handle and permissions")
def test_private_default_output_and_nested_file(tmp_path):
    archive = tmp_path / "disk.raw.gz"
    archive.write_bytes(gzip.compress(PAYLOAD))

    def nested(*args, on_artifact, **kwargs):
        item = _member(PAYLOAD)
        on_artifact(Artifact(item.module, item.kind, "folder/disk.raw", None, item.data))
        return SimpleNamespace(status="ok", errors=[])

    with patch("analizator.worker.supervisor.run_worker", nested):
        result = unpack_archive(str(archive))
    root = Path(result.out_dir)
    assert root != archive.parent and not root.stat().st_mode & 0o077
    assert (root / "folder" / "disk.raw").read_bytes() == PAYLOAD
    assert not (root / "folder" / "disk.raw").stat().st_mode & 0o222


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory permissions")
def test_nonprivate_output_directory_is_refused(tmp_path):
    archive = tmp_path / "disk.raw.gz"
    archive.write_bytes(gzip.compress(PAYLOAD))
    folder = tmp_path / "output.noindex"
    folder.mkdir()
    folder.chmod(0o777)
    with (patch("analizator.worker.supervisor.run_worker") as worker,
          pytest.raises(UnpackError, match="not writable by others")):
        unpack_archive(str(archive), out_dir=str(folder))
    worker.assert_not_called()
    assert not list(folder.iterdir())


@pytest.mark.skipif(os.name != "posix", reason="POSIX atomic publication using directory handles")
def test_manifest_serialization_error_never_exposes_final_path(tmp_path):
    import time

    from analizator.unpack import run

    archive = tmp_path / "source.raw.gz"
    archive.write_bytes(gzip.compress(PAYLOAD))
    with patch("analizator.worker.supervisor.run_worker", _loopback):
        result = unpack_archive(str(archive))
    original = Path(result.manifest)
    prior = original.read_bytes()
    target = original.with_name("second.unpack.json")
    result.manifest = str(target)

    def interrupted_dump(body, handle, **kwargs):
        handle.write("{")
        raise OSError("synthetic write interruption")

    with (patch("analizator.unpack.run.json.dump", interrupted_dump),
          pytest.raises(OSError, match="synthetic write interruption")):
        run._write_manifest(result, False, time.time())
    assert not target.exists() and not list(original.parent.glob(".unpack-*.tmp"))
    assert original.read_bytes() == prior
