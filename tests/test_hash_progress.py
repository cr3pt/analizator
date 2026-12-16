"""Hash progress counts decoded bytes only and leaves all three digests intact."""
import hashlib
import os
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from analizator import isolated
from analizator.contracts.types import Artifact
from analizator.gui.jobs import hash_job
from analizator.hashing import hash_chunks, hash_image
from analizator.imageio.raw import RawImage
from analizator.ipc.messages import ReadRequest
from analizator.worker.tasks import image


def test_raw_hash_and_cli(tmp_path, capsys):
    from analizator.cli import main

    data = os.urandom(2 << 20)
    path = tmp_path / "test.dd"
    path.write_bytes(data)
    updates = []
    with RawImage(str(path)) as src:
        assert hash_image(src, progress=updates.append) == hash_chunks([data])
    assert updates == [1 << 20, len(data)]
    assert main(["hash", str(path), "--progress", "--json"]) == 0
    out, err = capsys.readouterr()
    assert "progress:" not in out
    assert hashlib.sha256(data).hexdigest() in out
    assert "100.00%" in err and "MiB/s" in err


def test_bounded_progress_and_single_result():
    def simulate(*args, on_artifact, **kwargs):
        for count in (1, -1, 0, "x", True, 2, 2, 999, 3):
            on_artifact(Artifact("worker.image", "hash_progress", "/", None, {"done": count}))
        on_artifact(Artifact("worker.image", "image_digests", "/", None, {"size": 3}))
        return SimpleNamespace(status="ok")

    updates = []
    with patch("analizator.worker.supervisor.run_worker", simulate):
        result = isolated._run(None, {"op": "hash"}, True, isolated.IMAGE_LIMITS, progress=updates.append, total=3)
    assert result == {"size": 3} and updates == [1, 2, 3]


def test_native_multisegment_hash_with_progress(tmp_path):
    pytest.importorskip("pyewf")
    from analizator.imageio.ewf_writer import EwfWriter

    media = os.urandom(4 << 20)
    path = str(tmp_path / "multi.E01")
    writer = EwfWriter(path, len(media), 512, segment_size=1 << 20)
    writer.write(media)
    assert len(writer.finish(hashlib.md5(media).hexdigest(), hashlib.sha1(media).hexdigest())) > 1

    def simulate(task, limits, handler, *, params, on_artifact=None, **kwargs):
        artifacts = []
        channel = SimpleNamespace(stat=handler.stat, artifact=on_artifact or artifacts.append,
                                  read=lambda off, n, idx=0: handler(ReadRequest(1, off, n, idx)))
        image.run(channel, image.validate(params))
        return SimpleNamespace(status="ok", artifacts=artifacts)

    updates = []
    with patch("analizator.worker.supervisor.run_worker", simulate), isolated.IsolatedImage(path, "e01") as src:
        assert isolated.media_digests(src, updates.append) == hash_chunks([media])
    assert updates[-1] == len(media)


def test_progress_bar_preserves_partial_value_on_failure():
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from analizator.gui.runner import JobDialog

    app = QApplication.instance() or QApplication([])
    job = hash_job("case", "disk.E01")
    assert "--progress" in job.args
    dialog = JobDialog(None, job)
    dialog._line("progress: 45.67%  1/2 GiB  12 MiB/s")
    assert dialog.bar.value() == 4567
    dialog._done(1)
    assert dialog.bar.value() == 4567
    dialog.close()
    app.processEvents()
