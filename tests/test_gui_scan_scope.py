"""The three preflight choices never silently start a different scan."""
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialog, QPushButton, QWidget

from analizator.gui import scan_scope
from analizator.gui.app import MainWindow
from analizator.gui.i18n import tr
from analizator.gui.jobs import Target, detector_help
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.scan_options import ScanOptions
from analizator.scan_scope import Scope


def options(*enabled, supplement=False):
    return ScanOptions(tuple(name for name in detector_help() if name not in enabled), None, None, None, False,
                       supplement)


@pytest.mark.parametrize(("button", "keeps_macho"), [
    ("Yes, scan anyway", True), ("No, skip listed stages", False), ("Back to scan settings", None),
])
def test_real_three_way_dialog_keeps_or_skips_only_listed(qtbot, button, keeps_macho):
    parent = QWidget()
    qtbot.addWidget(parent)

    def choose():
        dialog = QApplication.activeModalWidget()
        assert isinstance(dialog, QDialog)
        clicked = next(widget for widget in dialog.findChildren(QPushButton) if widget.text() == tr(button))
        assert clicked.isEnabled()
        clicked.click()

    QTimer.singleShot(0, choose)
    answer = scan_scope.review(parent, Scope("windows", "ntfs"), options("macho", "evtx", "signatures"))
    if keeps_macho is None:
        assert answer is None
    else:
        assert answer is not None
        assert ("macho" not in answer.disabled) == keeps_macho
        assert "evtx" not in answer.disabled and "signatures" not in answer.disabled


def test_skip_not_allowed_when_it_would_leave_empty_run(qtbot, monkeypatch):
    parent = QWidget()
    qtbot.addWidget(parent)

    def decide(_parent, _scope, flagged, can_skip):
        assert flagged == [("macho", "macos")]
        assert not can_skip
        return 2

    monkeypatch.setattr(scan_scope, "_prompt", decide)
    assert scan_scope.review(parent, Scope("windows", "ntfs"), options("macho")) is None


def test_tool_window_back_then_settings_changes_and_exact_resume(qtbot, monkeypatch):
    parent = QWidget()
    qtbot.addWidget(parent)
    parent.case = object()
    parent.target = lambda: Target("/test.E01", 7)
    parent.scanning = False
    parent.files = SimpleNamespace(session=object())
    parent.session = parent.files.session
    dialog = ScanDialog(parent, "test")
    desired = options("macho", "evtx", "signatures")
    dialog.restore_options(desired)
    calls = []

    def prompt(_parent, _scope, flagged, can_skip):
        calls.append(flagged)
        return 0

    def change():
        dialog.boxes["macho"].setChecked(False)
        return 1

    monkeypatch.setattr(scan_scope, "_prompt", prompt)
    monkeypatch.setattr(MainWindow, "_scan_layout", lambda *args: Scope("windows", "ntfs"))
    monkeypatch.setattr(dialog, "exec", change)
    result = MainWindow._review_scan_settings(parent, dialog, accepted=True)
    assert calls == [[("macho", "macos")]]
    assert result is not None and "macho" in result.disabled

    resumed = options("macho", "evtx", supplement=True)
    dialog.restore_options(resumed)
    assert MainWindow._review_scan_settings(parent, dialog, accepted=True, resume=resumed) == resumed
    assert len(calls) == 1


def test_wizard_back_preserves_settings_and_no_changes_only_wrong_stages(qtbot, monkeypatch):
    from analizator.gui.wizard import OpenWizard

    wizard = OpenWizard(None, "analyst", "UTC")
    qtbot.addWidget(wizard)
    page = wizard.pages[4]
    wizard.plan.image = "/disk.E01"
    wizard.plan.detector_scope = Scope("windows", "ntfs")
    page._apply_profile()  # Apply the profile first, then simulate an explicit cross-platform selection.
    wizard.plan.disabled = list(options("macho", "evtx", "signatures").disabled)
    before = wizard.plan.disabled.copy()
    page.full.setChecked(True)
    monkeypatch.setattr(scan_scope, "_prompt", lambda *_: 0)
    assert not page.validatePage()
    assert wizard.plan.disabled == before
    monkeypatch.setattr(scan_scope, "_prompt", lambda *_: 2)
    assert page.validatePage()
    assert set(wizard.plan.disabled) == set(before) | {"macho"}
    assert "--no-macho" in wizard.plan.scan_job().args
    assert "--no-evtx" not in wizard.plan.scan_job().args
