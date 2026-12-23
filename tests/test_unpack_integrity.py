"""Integrity checks for the parent-side unpacker with ordinary synthetic archives."""
import base64
import gzip
import hashlib
import io
import json
import os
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
    assert manifest["archive_sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert manifest["files"][0]["size"] == len(saved)
    assert manifest["files"][0]["sha256"] == hashlib.sha256(saved).hexdigest()


def test_source_changed_status_is_not_certified(tmp_path):
    archive = tmp_path / "disk.raw.gz"
    archive.write_bytes(gzip.compress(PAYLOAD))
    stamps = [(1,), (2,)]
    with (patch("analizator.worker.supervisor.run_worker", _loopback),
          patch("analizator.unpack.run._source_stamp", side_effect=stamps),
          pytest.raises(UnpackError, match="archive changed")):
        unpack_archive(str(archive))
    assert not list(tmp_path.rglob("*.unpack*.json"))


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
