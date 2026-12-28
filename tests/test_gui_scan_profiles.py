"""Platform profiles hide options by default, not their stable detector IDs."""
import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from analizator.gui import scan_supplement
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.scan_options import ScanOptions
from analizator.scan_scope import Scope, detector_group


@pytest.mark.parametrize(("scope", "native", "other"), [
    (Scope("windows", "ntfs"), "evtx", "macho"),
    (Scope("macos", "apfs"), "macho", "evtx"),
    (Scope("linux", "ext4"), "journal", "evtx"),
])
def test_profiles_filter_settings_but_leave_shared_applications(qtbot, scope, native, other):
    dlg = ScanDialog(None, "/test.img")
    qtbot.addWidget(dlg)
    dlg.configure_scope(scope)
    for name in (native, "browsers", "mail", "signatures"):
        assert not dlg.boxes[name].isHidden()
        assert name not in dlg.disabled()
    assert not dlg.boxes["mysql"].isHidden() and "mysql" in dlg.disabled()
    assert dlg.boxes[other].isHidden()
    assert other in dlg.disabled()
    dlg.set_all(True)
    assert other in dlg.disabled()
    dlg.other_systems.setChecked(True)
    assert not dlg.boxes[other].isHidden() and other in dlg.disabled()
    dlg.boxes[other].setChecked(True)
    assert other not in dlg.disabled()
    dlg.other_systems.setChecked(False)
    assert other in dlg.disabled()


def test_restore_keeps_explicit_cross_platform_choice_and_unknown_shows_all(qtbot):
    dlg = ScanDialog(None, "/test.img")
    qtbot.addWidget(dlg)
    dlg.restore_options(ScanOptions(("tcc",), None, None, None, False))
    dlg.configure_scope(Scope("windows", "ntfs"), preserve=True)
    assert dlg.other_systems.isChecked()
    assert dlg.disabled() == ["tcc"]
    dlg.configure_scope(Scope("mixed", "unknown"))
    assert not dlg.boxes["macho"].isHidden() and not dlg.boxes["evtx"].isHidden()
    assert list(dlg.boxes).count("mail") == 1
    assert detector_group("macho_recognized") == "macos"


@pytest.mark.parametrize(("scope", "omitted", "expected"), [
    (Scope("windows", "ntfs"), ["macho", "journal", "mysql", "apfsmeta"], {"macho", "journal", "mysql"}),
    (Scope("macos", "apfs"), ["evtx", "journal", "mft"], {"evtx", "journal"}),
    (Scope("linux", "ext4"), ["macho", "evtx", "mft", "apfsmeta"], {"macho", "evtx"}),
])
def test_supplement_offers_other_platforms_without_incompatible_filesystem_metadata(scope, omitted, expected):
    assert set(scan_supplement.missing(omitted, scope)) == expected
