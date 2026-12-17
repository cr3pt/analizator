"""Both GUI launchers use the installed package with independent cwd and import paths."""
import hashlib
import os
import sys
from pathlib import Path

import pytest

from analizator.gui import jobs


@pytest.mark.parametrize("background", [False, True])
def test_installed_job(tmp_path, monkeypatch, background):
    pytest.importorskip("PySide6")
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    from analizator.gui.background import BackgroundJob
    from analizator.gui.runner import JobDialog

    app = QApplication.instance() or QApplication([])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.setenv(jobs.SECRET_VAR, "unused")
    Path("evidence.dd").write_bytes(b"fixture")
    job = jobs.hash_job("test.noindex", "evidence.dd")
    assert job.argv()[:4] == [sys.executable, "-I", "-m", "analizator"]
    timer = QTimer()
    if background:
        bg = BackgroundJob(None, job)
        bg.start()
        assert bg.proc.waitForFinished(15000)
        proc, code, output = bg.proc, bg.code, bg.output
    else:
        dlg = JobDialog(None, job)
        timer.timeout.connect(dlg._cancel)
        timer.start(15000)
        code = dlg.run()
        timer.stop()
        proc, output = dlg.proc, dlg.output
    assert code == 0, output
    assert Path(proc.workingDirectory()).resolve() != tmp_path.resolve()
    env = proc.processEnvironment()
    assert not env.contains("PYTHONPATH") and not env.contains(jobs.SECRET_VAR)
    assert os.path.isfile("test.noindex/case.db")
    assert any(hashlib.sha256(b"fixture").hexdigest() in line for line in output)
    app.processEvents()


def test_code_roots(tmp_path):
    from analizator.unpack.code_roots import check_output

    check_output(str(tmp_path))
    with pytest.raises(ValueError):
        check_output(str(Path(jobs.__file__).parent / "unpacked"))
    with pytest.raises(ValueError):
        check_output(str(Path(sys.executable).parent))
