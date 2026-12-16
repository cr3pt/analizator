"""Wizard preview stays separate from case registration and background analysis."""
import unittest
from unittest.mock import Mock

from analizator.gui.jobs import Unlock
from analizator.gui.wizard_plan import Plan
from analizator.gui.wizard_run import execute


def window():
    win = Mock(case=None, image="disk.E01", unlocks={})
    win.parts.currentIndex.return_value = 1
    win.parts.currentData.return_value = 7
    win.volume.value.return_value = 0
    win.files.session = win.session
    return win


class WizardPreview(unittest.TestCase):
    def test_preview_keeps_selected_partition_without_writing(self):
        plan = Plan(image="disk.E01", partition=7, auto_partition=False, preview_only=True,
                    unlock=Unlock("password", "private-value", "consent"))
        win = window()
        self.assertTrue(execute(win, plan))
        self.assertIsNone(win.planned_source)
        self.assertIsNone(plan.add_job())
        self.assertIsNone(plan.scan_job())
        self.assertNotIn("private-value", plan.summary())
        self.assertNotIn("analizator hash", plan.summary())
        win.load_image.assert_called_once_with(plan.image)
        win._partition_changed.assert_not_called()
        win.new_case.assert_not_called()
        win.open_case.assert_not_called()
        win.add_image.assert_not_called()
        win.run_scan.assert_not_called()

    def test_preview_rejects_case_or_memory(self):
        plan = Plan(image="disk.E01", partition=7, auto_partition=False, preview_only=True)
        win = window()
        win.case = object()
        self.assertFalse(execute(win, plan))
        win.case = None
        plan.memory = "dump.bin"
        self.assertFalse(execute(win, plan))
        win.load_image.assert_not_called()

    def test_registration_keeps_hash_and_stops_followups_after_switch(self):
        plan = Plan(image="disk.E01", partition=7, auto_partition=False, timeline=True)
        self.assertEqual(plan.add_job().args[0], "hash")
        win = window()
        win.case = object()
        win.run_scan.return_value = 0
        self.assertTrue(execute(win, plan))
        win.add_image.assert_called_once_with(plan.image)
        callback = win.run_scan.call_args.kwargs["then"]
        callback(1)
        win.ct.build_timeline.assert_not_called()
        win.target.return_value = object()
        callback(0)
        win.ct.build_timeline.assert_not_called()


def test_standalone_qt_preview(tmp_path, monkeypatch):
    import pytest

    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from analizator import commands_fs
    from analizator.gui import model
    from analizator.gui.app import MainWindow
    from analizator.gui.wizard import OpenWizard
    from tests.test_gui_flow import FakeFs
    from tests.test_gui_wizard import walk

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    monkeypatch.setattr(model, "scan_partitions", lambda img: Mock(partitions=()))
    image = tmp_path / "disk.dd"
    image.write_bytes(bytes(64 * 512))
    win = MainWindow()
    try:
        wiz = OpenWizard(win, "jan", None)
        opts, summary = walk(wiz, str(tmp_path / "unused"), str(image))
        assert not opts.preview.isChecked()
        opts.preview.setChecked(True)
        assert not opts.scan.isEnabled() and not opts.timeline.isEnabled()
        wiz.next()
        assert wiz.currentPage() is summary and wiz.plan.preview_only
        assert execute(win, wiz.plan)
        assert win.case is None and win.image == str(image)
        assert win.files.session is win.session and win.session.fs_type == "fake"
        assert not (tmp_path / "unused.noindex").exists()
    finally:
        win.close()
        app.processEvents()
