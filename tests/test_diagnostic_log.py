import os
import stat

import pytest

from analizator import cli, diagnostics
from analizator.gui import jobs


def test_private_verbose_log(tmp_path, capsys, monkeypatch):
    folder = tmp_path / "test.noindex"
    folder.mkdir()
    path = folder / "debug.log"
    monkeypatch.setenv("ANALIZATOR_DATA_DIR", str(folder))
    assert cli.main(["scan", "secret.vdi", "--case", "private.noindex", "--yara", "installed",
                     "--log-file", str(path), "-v"]) == 1
    text = path.read_text()
    out, err = capsys.readouterr()
    assert not out and "[verbose]" in err
    assert "start command=scan" in text and "failure kind=ValueError" in text and "yara=True" in text
    assert "secret" not in text and "private.noindex" not in text
    assert not diagnostics.enabled()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert cli.main(["--log-file", str(path), "rules", "list"]) == 1
    assert path.read_text() == text


def test_json_output_unchanged(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("ANALIZATOR_DATA_DIR", str(tmp_path))
    assert cli.main(["rules", "list", "--json"]) == 0
    expected = capsys.readouterr().out
    assert cli.main(["-v", "rules", "list", "--json"]) == 0
    out, err = capsys.readouterr()
    assert out == expected and "finish code=0" in err


@pytest.mark.parametrize("background", [False, True])
def test_gui_log(tmp_path, monkeypatch, background):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QPlainTextEdit, QWidget

    from analizator.gui.background import BackgroundJob
    from analizator.gui.diagnostic_log import DiagnosticLog
    from analizator.gui.runner import JobDialog

    app = QApplication.instance() or QApplication([])
    parent = QWidget()
    panel = DiagnosticLog(QPlainTextEdit())
    parent.diagnostic_log = panel
    panel.verbose.setChecked(True)
    case = tmp_path / "test.noindex"
    case.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANALIZATOR_DATA_DIR", str(tmp_path / "secret-data"))
    panel.log.appendPlainText("secret case note")
    job = jobs.Job("test", ("rules", "list", "--json"), env={jobs.SECRET_VAR: "secret password"})
    if background:
        bg = BackgroundJob(parent, job)
        bg.start()
        assert bg.proc.waitForFinished(15000)
        assert bg.code == 0
        output = bg.output
    else:
        dlg = JobDialog(parent, job)
        assert dlg.run() == 0
        output = dlg.output
    assert "finish code=0" in panel.log.toPlainText()
    assert "diag-" not in "".join(output) and "secret-data" in "".join(output)
    assert not panel.failed_scan(case, 1)
    assert not list(case.iterdir())
    panel.automatic.setChecked(True)
    assert panel.failed_scan(case, 1)
    saved, = case.glob("*.log")
    text = saved.read_text()
    assert "secret" not in text and "job_failure code=1" in text and "command=rules" in text
    assert "diag-" not in text
    with pytest.raises(FileExistsError):
        panel.dump(str(saved))
    app.processEvents()
