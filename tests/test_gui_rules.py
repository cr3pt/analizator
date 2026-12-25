# FILE: tests/test_gui_rules.py
"""T-042f: Analysis > Rules and databases... (offscreen; jobs run in-process with a patched network)."""
import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton

from analizator.gui import jobs, runner
from analizator.gui.rules_model import installed_kind, large_selected, rows
from analizator.rules.catalog import SOURCES
from analizator.rules.store import Store

pytestmark = pytest.mark.integration
needs_yara = pytest.mark.skipif(__import__("importlib").util.find_spec("yara_x") is None,
                                reason="yara-x not installed")


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_jobs_validate_sources():
    assert jobs.rules_update_job(["sigma-core"]).args == ("rules", "update", "sigma-core")
    assert jobs.rules_verify_job().args == ("rules", "verify")
    with pytest.raises(ValueError):
        jobs.rules_update_job([])
    with pytest.raises(ValueError, match="unknown source"):
        jobs.rules_update_job(["--all; rm"])


def test_model_defaults_and_nsrl():
    r = {x.name: x for x in rows()}
    assert all(x.checked for x in r.values())  # default = everything (Marcin 2026-12-13)
    assert r["nsrl-modern-minimal"].large and not r["clamav"].large
    assert all(not x.version for x in r.values())
    assert large_selected(["sigma-core", "nsrl-ios-minimal"]) == ["nsrl-ios-minimal"]
    assert not installed_kind("yara")


@needs_yara
def test_dialog_updates_and_refreshes(qapp, tmp_path, monkeypatch):
    from test_rules import install_yara

    from analizator.gui.rules_dialog import RulesDialog

    calls = []

    def run(job):
        calls.append(job.args)
        install_yara(monkeypatch, tmp_path)  # what `rules update` would have done
        return 0

    dlg = RulesDialog(None, run=run)
    assert dlg.selected() == [s.name for s in SOURCES]
    dlg.set_selected(["yara-forge-core"])
    assert dlg.update_selected() == 0 and calls == [("rules", "update", "yara-forge-core")]
    row = [s.name for s in SOURCES].index("yara-forge-core")
    assert dlg.table.item(row, 3).text() == "20261206" and installed_kind("yara")
    assert dlg.verify() == 0 and calls[-1] == ("rules", "verify")


def test_dialog_nsrl_needs_confirmation(qapp, monkeypatch):
    from analizator.gui.rules_dialog import RulesDialog

    calls = []
    dlg = RulesDialog(None, run=lambda job: calls.append(job.args) or 0)
    dlg.set_selected(["nsrl-ios-minimal"])
    monkeypatch.setattr(QMessageBox, "exec", lambda self: QMessageBox.StandardButton.No)
    assert dlg.update_selected() == 1 and calls == []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: QMessageBox.StandardButton.Yes)
    assert dlg.update_selected() == 0 and calls == [("rules", "update", "nsrl-ios-minimal")]
    dlg.set_selected([])
    monkeypatch.setattr(QMessageBox, "information", lambda *a: None)
    assert dlg.update_selected() == 1


def test_menu_entry_runs_verify_through_cli(qapp, monkeypatch):
    """The real path: main window menu -> RulesDialog -> CLI job (in-process) -> exit code."""
    from analizator.gui.app import MainWindow
    from analizator.gui.rules_dialog import RulesDialog

    monkeypatch.setattr(runner, "IN_PROCESS", True)
    win = MainWindow()
    try:
        assert win.actions_by_name["rules"].isEnabled()  # no case needed
        seen = {}
        monkeypatch.setattr(RulesDialog, "exec", lambda self: seen.setdefault("code", self.verify()))
        win.actions_by_name["rules"].trigger()
        assert seen["code"] == 0
        assert "OK: 0 source(s)" in win.log.toPlainText()
    finally:
        win.close()


@needs_yara
def test_scan_dialog_offers_installed(qapp, tmp_path, monkeypatch):
    from test_rules import install_yara

    from analizator.gui.scan_dialog import ScanDialog

    install_yara(monkeypatch, tmp_path)
    dlg = ScanDialog(None, "x")
    assert dlg.yara_path() == "installed"
    buttons = [b for b in dlg.findChildren(QPushButton) if b.text() == "Installed"]
    assert len(buttons) == 1  # YARA only: no NSRL installed
    buttons[0].click()
    assert dlg.yara_path() == "installed"


def _local_sources(*names):
    store = Store()
    for name in names:
        with store.staging(name) as staged:
            (staged / "test-resource").write_text("fixture")
            store.commit(name, staged, {"version": "fixture"})


@pytest.mark.parametrize("names,expected", [
    ((), (None, None, None)),
    (("yara-forge-core", "sigma-core"), (None, "installed", None)),
    (("nsrl-modern-minimal", "yara-forge-core", "clamav"), ("installed",) * 3),
])
def test_disk_scan_defaults_use_only_local_catalogue(qapp, monkeypatch, names, expected):
    from analizator.gui import scan_dialog

    # Even available system ClamAV is a separate, explicit choice.
    monkeypatch.setattr(scan_dialog, "host_clamav", lambda: True)
    _local_sources(*names)
    dlg = scan_dialog.ScanDialog(None, "disk.E01")
    try:
        assert (dlg.hashdb_path(), dlg.yara_path(), dlg.clamav_db()) == expected
        assert all(edit.isClearButtonEnabled() for edit in (dlg.hashdb, dlg.yara, dlg.clamav))
        dlg.hashdb.clear()
        dlg.yara.setText("/local/custom.yar")
        dlg.clamav.clear()
        assert (dlg.hashdb_path(), dlg.yara_path(), dlg.clamav_db()) == (None, "/local/custom.yar", None)
    finally:
        dlg.close()


def test_wizard_preselects_disk_bases_and_preserves_cleared_values(qapp, monkeypatch):
    from analizator.gui.scan_dialog import ScanDialog
    from analizator.gui.wizard import OpenWizard

    _local_sources("nsrl-modern-minimal", "yara-forge-core", "clamav")
    wiz = OpenWizard(None, "examiner", None)
    try:
        wiz.plan.image = "disk.E01"
        wiz.plan.memory = "memory.raw"
        # Finishing the wizard without opening the detector picker uses the defaults.
        scan = wiz.plan.scan_job()
        assert scan is not None
        for flag in ("--hashdb", "--yara", "--clamav"):
            assert scan.args[scan.args.index(flag) + 1] == "installed"
        mem = wiz.plan.memory_job()
        assert mem is not None and "--yara" not in mem.args

        options = wiz.page(wiz.options_id)
        options.initializePage()
        assert all(text in options.chosen.text() for text in
                   ("NSRL: Installed", "YARA: Installed", "ClamAV: Installed"))

        def customise(dialog):
            assert dialog.clamav_db() == "installed"
            dialog.clamav.clear()
            dialog.yara.setText("/local/custom.yar")
            return 1

        monkeypatch.setattr(ScanDialog, "exec", customise)
        options._choose()
        options.initializePage()
        scan = wiz.plan.scan_job()
        assert "--clamav" not in scan.args and "/local/custom.yar" in scan.args
        assert "ClamAV" not in options.chosen.text()

        def reopen(dialog):
            assert dialog.clamav_db() is None and dialog.yara_path() == "/local/custom.yar"
            dialog.yara.clear()
            return 0

        monkeypatch.setattr(ScanDialog, "exec", reopen)
        options._choose()
        assert wiz.plan.yara == "/local/custom.yar"
    finally:
        wiz.close()


def test_preliminary_option_requires_a_hash_list(qapp, monkeypatch):
    from analizator.gui import scan_dialog

    monkeypatch.setattr(scan_dialog, "installed_scan_defaults", lambda: {})
    monkeypatch.setattr(scan_dialog, "host_clamav", lambda: False)
    dlg = scan_dialog.ScanDialog(None, "evidence.E01")
    try:
        assert not dlg.preliminary.isEnabled() and not dlg.preliminary_mode()
        dlg.hashdb.setText("installed")
        assert dlg.preliminary.isEnabled() and not dlg.preliminary_mode()
        dlg.preliminary.click()
        assert dlg.preliminary_mode()
        dlg.hashdb.clear()
        assert not dlg.preliminary.isEnabled() and not dlg.preliminary_mode()
    finally:
        dlg.close()


def test_preliminary_results_become_visible_while_recognized_files_continue(qapp, tmp_path, monkeypatch):
    from contextlib import closing

    from analizator.commands import Case
    from analizator.contracts.types import Artifact
    from analizator.gui import app, background
    from analizator.gui.i18n import tr

    folder = tmp_path / "case.noindex"
    with closing(Case(str(folder), "examiner", False)):
        pass
    win = app.MainWindow()

    def start(bg):
        with closing(Case(str(folder), "examiner", False)) as case:
            case.db.add_artifact(Artifact("detect.yara", "yara_match", "/unknown.txt", 1, {}))
        bg._line("progress: preliminary: recognized files")

    monkeypatch.setattr(background.BackgroundJob, "start", start)
    try:
        assert win.open_case(str(folder), load_evidence=False)
        assert not win.artifacts.all_rows
        assert win.run_background(jobs.Job("fixture", ("scan", "--preliminary"))) == 0
        assert win.scan_job.running and not win.scan_status.show_btn.isHidden()
        assert tr("preliminary: recognized files") in win.scan_status.text.text()
        assert win.artifacts.all_rows[0]["path"] == "/unknown.txt"
        win.scan_job._done(0)
    finally:
        if win.scan_job is not None:
            win.scan_job.code = 0
        win.close()
