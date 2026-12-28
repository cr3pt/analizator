"""Named selections are explicit and preserve independent engine options."""
import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QSettings, QTimer
from PySide6.QtWidgets import QApplication, QDialogButtonBox, QWidget

from analizator.gui import actions, scan_presets
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.scan_preset_editor import PresetEditor, PresetsDialog
from analizator.gui.scan_presets import ScanPreset
from analizator.scan_scope import Scope


@pytest.fixture(autouse=True)
def prefs(tmp_path, monkeypatch):
    file = tmp_path / "qt.ini"
    monkeypatch.setattr(actions, "settings", lambda: QSettings(str(file), QSettings.Format.IniFormat))


def test_create_edit_and_find_uses_of_detector(qtbot):
    owner = QWidget()
    qtbot.addWidget(owner)
    manager = PresetsDialog(owner)

    def create():
        dialog = QApplication.activeModalWidget()
        assert isinstance(dialog, PresetEditor)
        dialog.name.setText("Serwer WWW")
        dialog.detectors["syslog"].setChecked(True)
        dialog.detectors["browsers"].setChecked(True)
        dialog.platforms["linux"].setChecked(True)
        dialog.buttons.button(QDialogButtonBox.StandardButton.Save).click()

    QTimer.singleShot(0, create)
    manager._edit()
    current = scan_presets.load()[0]
    assert current.name == "Serwer WWW" and current.platforms == ("linux",)
    assert set(current.detectors) == {"syslog", "browsers"}
    manager.membership.setCurrentIndex(manager.membership.findData("syslog"))
    assert manager.list.count() == 1
    manager.membership.setCurrentIndex(manager.membership.findData("evtx"))
    assert manager.list.count() == 0

    def change():
        dialog = QApplication.activeModalWidget()
        assert isinstance(dialog, PresetEditor)
        assert dialog.detectors["syslog"].isChecked()
        dialog.name.setText("Serwery")
        dialog.platforms["macos"].setChecked(True)
        dialog.buttons.button(QDialogButtonBox.StandardButton.Save).click()

    QTimer.singleShot(0, change)
    manager._edit(current)
    assert scan_presets.load()[0].name == "Serwery"
    assert set(scan_presets.load()[0].platforms) == {"linux", "macos"}


def test_preset_does_not_apply_until_chosen_does_not_change_engines(qtbot):
    scan_presets.save([
        ScanPreset("Analiza Windows", ("evtx", "macho"), ("windows",)),
        ScanPreset("Analiza Apple", ("macho",), ("macos",)),
        ScanPreset("Przeglądarki", ("browsers",), ()),
    ])
    dialog = ScanDialog(None, "/test.img")
    qtbot.addWidget(dialog)
    dialog.configure_scope(Scope("windows", "ntfs"))
    assert "signatures" not in dialog.disabled()
    assert dialog.preset_choice.findText("Analiza Apple") == -1
    assert dialog.preset_choice.findText("Przeglądarki") > 0
    dialog.hashdb.setText("test.db")
    dialog.yara.setText("signatures.yar")
    dialog.clamav.setText("my-signatures")
    dialog.preliminary.setChecked(True)
    index = dialog.preset_choice.findText("Analiza Windows")
    dialog.preset_choice.setCurrentIndex(index)
    dialog.preset_choice.activated.emit(index)
    assert dialog.other_systems.isChecked()
    assert set(dialog.boxes) - set(dialog.disabled()) == {"evtx", "macho"}
    assert (dialog.hashdb_path(), dialog.yara_path(), dialog.clamav_db(), dialog.preliminary_mode()) == (
        "test.db", "signatures.yar", "my-signatures", True)
    dialog.boxes["signatures"].setChecked(True)
    assert dialog.preset_choice.currentIndex() == 0
