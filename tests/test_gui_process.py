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


@pytest.mark.parametrize("selector", ["installed", "installed:yara-forge-core"])
def test_gui_rule_selectors_and_paths(tmp_path, selector):
    from analizator.cli import _resolve_gui_paths, build_parser

    parser = build_parser()
    args = parser.parse_args(["scan", "installed", "--yara", selector, "--hashdb", "installed", "--clamav", "system"])
    _resolve_gui_paths(args, str(tmp_path))
    assert (args.yara, args.hashdb, args.clamav) == (selector, "installed", "system")
    assert args.image == str(tmp_path / "installed")
    args = parser.parse_args(["scan", "ubuntu.vdi", "--yara", "system", "--hashdb", "h.db", "--clamav", "sigs"])
    _resolve_gui_paths(args, str(tmp_path))
    assert [args.yara, args.hashdb, args.clamav] == [str(tmp_path / n) for n in ("system", "h.db", "sigs")]
    args = parser.parse_args(["sigma-match", "--rules", "installed:sigma-core"])
    _resolve_gui_paths(args, str(tmp_path))
    assert args.rules == "installed:sigma-core"
    args = parser.parse_args(["rules", "path", "yara-forge-core"])
    _resolve_gui_paths(args, str(tmp_path))
    assert args.source == "yara-forge-core"


def test_gui_installed_yara_uses_verified_store(tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    from PySide6.QtCore import QProcess
    from PySide6.QtWidgets import QApplication

    from analizator.gui.process import start_job
    from analizator.rules.build import YARC
    from analizator.rules.store import DATA_ENV, Store

    app = QApplication.instance() or QApplication([])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(DATA_ENV, "test-data")
    store = Store()
    name = "yara-forge-core"
    with store.staging(name) as staged:
        (staged / YARC).write_bytes(b"fixture")
        store.commit(name, staged, {})
    # A tampered file must fail verification before opening evidence, without falling
    # back to a directory named "installed" or silently skipping the detector.
    (store.path(name) / YARC).write_bytes(b"changed")
    job = jobs.scan_job("test.noindex", jobs.Target("ubuntu.vdi"), [], yara="installed")
    proc = QProcess()
    start_job(proc, job)
    assert proc.waitForFinished(15000)
    error = bytes(proc.readAllStandardError()).decode(errors="replace")
    assert proc.exitCode() == 1 and f"{name}/{YARC} is missing or differs" in error, error
    assert not Path("test.noindex").exists()
    app.processEvents()
