"""Exercise the actual decoders on generated media using a local test channel."""
import gzip
import hashlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from analizator.imageio.ewf_writer import EwfWriter
from analizator.ipc.messages import ReadRequest
from analizator.worker.evidence import FileSetHandler
from analizator.worker.tasks import fs


@pytest.mark.integration
@pytest.mark.parametrize("encrypted", [False, True])
def test_probe_and_browse_ewf_ntfs(tmp_path, encrypted):
    pytest.importorskip("pyewf")
    pytest.importorskip("pytsk3")
    data = gzip.decompress(Path(__file__).with_name("data").joinpath("ntfs.raw.gz").read_bytes())
    if encrypted:
        pytest.importorskip("cryptography")
        from tests.bitlocker_build import build

        data = build(data, {"clear": ""}).image
    media = bytes(4096) + data
    path = str(tmp_path / "disk.E01")
    writer = EwfWriter(path, len(media), 512, segment_size=1 << 20)
    writer.write(media)
    writer.finish(hashlib.md5(media).hexdigest(), hashlib.sha1(media).hexdigest())
    handler = FileSetHandler("e01", path)
    try:
        for op in ("probe", "browse"):
            entries, artifacts, errors = [], [], []
            channel = SimpleNamespace(stat=handler.stat, artifact=artifacts.append, error=errors.append,
                                      entry=entries.append,
                                      read=lambda off, n, idx=0: handler(ReadRequest(1, off, n, idx)))
            params = fs.validate({"op": op, "size": len(data), "container": "e01",
                                  "window": [4096, len(data)], "progress": True})
            with patch("analizator.unlock.take_from_env", return_value=None):
                fs.run(channel, params)
            stages = [a.data["stage"] for a in artifacts if a.kind == "open_stage"]
            expected = ["container", "volume"]
            if encrypted:
                expected.extend(["metadata", "unlock"])
            assert stages == [*expected, "filesystem", "root"]
            assert not errors
            assert any(a.kind == "fs_info" and a.data["fs_type"] == "ntfs" for a in artifacts)
            assert bool(entries) == (op == "browse")
    finally:
        handler.close()
