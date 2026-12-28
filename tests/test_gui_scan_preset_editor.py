"""Named selections are explicit and preserve independent engine options."""
import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QSettings, QTimer
from PySide6.QtWidgets import QApplication, QDialogButtonBox, QWidget

from analizator.gui import actions, scan_presets
from analizator.gui.i18n import language, set_language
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
    def names():
        return [manager.list.item(index).text() for index in range(manager.list.count())]

    assert "Serwer WWW" in names()
    manager.membership.setCurrentIndex(manager.membership.findData("evtx"))
    assert "Serwer WWW" not in names()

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


WINDOWS_PRESETS = {"Windows DFIR", "Windows IIS Server", "Windows Exchange Server", "Windows AD Server"}
LINUX_PRESETS = {"Linux DFIR", "Linux web server", "Linux database server (MySQL/MariaDB)"}
MACOS_PRESETS = {"macOS DFIR"}


@pytest.mark.parametrize(("scope", "platform_presets", "server"), [
    (Scope("windows", "ntfs"), WINDOWS_PRESETS, {"iis", "exchange", "apache", "nginx", "mysql", "postgresql", "ssh", "evtx"}),
    (Scope("linux", "ext4"), LINUX_PRESETS, {"apache", "nginx", "mysql", "postgresql", "redis", "ssh", "authlog", "syslog", "journal"}),
    (Scope("macos", "apfs"), MACOS_PRESETS, {"apache", "nginx", "mysql", "postgresql", "redis", "ssh", "authlog", "syslog"}),
    (Scope("mixed", "unknown"), WINDOWS_PRESETS | LINUX_PRESETS | MACOS_PRESETS, {"apache", "nginx", "mysql", "postgresql", "ssh"}),
    (Scope("unknown", "unknown"), WINDOWS_PRESETS | LINUX_PRESETS | MACOS_PRESETS, {"apache", "nginx", "mysql", "postgresql", "ssh"}),
])
def test_builtin_presets_are_scope_safe_and_explicit(qtbot, scope, platform_presets, server):
    dialog = ScanDialog(None, "/test.img")
    qtbot.addWidget(dialog)
    dialog.configure_scope(scope)
    before = dialog.current_options()
    assert dialog.preset_choice.currentIndex() == 0
    assert dialog.groups["servers"].title() == "SERVERS"
    assert {"mysql", "postgresql", "iis", "redis", "ssh"} <= set(dialog.disabled())
    extra = {"PostgreSQL server", "SSH server"}
    if scope.platform != "windows":
        extra.add("Redis server")
    assert {dialog.preset_choice.itemData(index).name for index in range(1, dialog.preset_choice.count())} == (
        {"Server logs", "Quick triage scan"} | platform_presets | extra
    )
    for caption, expected in (("Quick triage scan", {"signatures", "ransomware"}), ("Server logs", server)):
        index = dialog.preset_choice.findText(f"{caption} (built-in)")
        dialog.preset_choice.setCurrentIndex(index)
        dialog.preset_choice.activated.emit(index)
        assert not dialog.other_systems.isChecked()
        assert set(dialog.boxes) - set(dialog.disabled()) == expected
        after = dialog.current_options()
        assert (after.hashdb, after.yara, after.clamav, after.preliminary) == (
            before.hashdb, before.yara, before.clamav, before.preliminary)
    assert scan_presets.load() == []


def test_builtin_language_read_only_and_copy_keeps_user_records(qtbot):
    lang = language()
    set_language("pl")
    try:
        # A new built-in with an existing user name is displayed separately and does not replace it.
        personal = ScanPreset("Logi serwerowe", ("browsers",))
        scan_presets.save([personal])
        owner = QWidget()
        qtbot.addWidget(owner)
        manager = PresetsDialog(owner)
        qtbot.addWidget(manager)
        for index in range(manager.list.count()):
            if manager.list.item(index).text() == "Logi serwerowe (wbudowany)":
                manager.list.setCurrentRow(index)
                break
        assert manager.copy.isEnabled() and not manager.edit.isEnabled() and not manager.remove.isEnabled()
        assert "IIS" in manager.details.toPlainText()

        def create_copy():
            dialog = QApplication.activeModalWidget()
            assert isinstance(dialog, PresetEditor)
            assert dialog.name.text() == "Logi serwerowe – kopia"
            assert dialog.detectors["apache"].isChecked()
            dialog.buttons.button(QDialogButtonBox.StandardButton.Save).click()

        QTimer.singleShot(0, create_copy)
        manager._copy()
        assert scan_presets.load()[0] == personal
        assert scan_presets.load()[1].name == "Logi serwerowe – kopia"
        assert manager.edit.isEnabled()
    finally:
        set_language(lang)


@pytest.mark.parametrize(("caption", "scope", "required", "excluded"), [
    ("Windows IIS Server", Scope("windows", "ntfs"), {"iis", "evtx", "mft", "winactivity"}, {"exchange", "journal"}),
    ("Windows Exchange Server", Scope("windows", "ntfs"),
     {"exchange", "iis", "mail", "evtx", "mft", "winactivity"}, {"apache", "journal"}),
    ("Windows AD Server", Scope("windows", "ntfs"),
     {"evtx", "mft", "usnjrnl", "winactivity"}, {"iis", "exchange", "evtx_rules", "journal"}),
    ("Windows AD Server", Scope("windows", "exfat"),
     {"evtx", "winactivity"}, {"mft", "usnjrnl", "logfile", "ntfsindex"}),
    ("Linux web server", Scope("linux", "ext4"),
     {"apache", "nginx", "authlog", "journal", "cron"}, {"iis", "exchange", "mysql", "mft"}),
    ("Linux database server (MySQL/MariaDB)", Scope("linux", "ext4"),
     {"mysql", "authlog", "journal", "cron"}, {"iis", "exchange", "apache", "nginx", "evtx"}),
])
def test_role_selection_membership(qtbot, caption, scope, required, excluded):
    dialog = ScanDialog(None, "role.img")
    qtbot.addWidget(dialog)
    dialog.configure_scope(scope)
    index = dialog.preset_choice.findText(f"{caption} (built-in)")
    assert index > 0
    dialog.preset_choice.setCurrentIndex(index)
    dialog.preset_choice.activated.emit(index)
    selected = set(dialog.boxes) - set(dialog.disabled())
    assert required | {"signatures", "ransomware"} <= selected
    assert not selected & excluded
    assert not dialog.other_systems.isChecked()
