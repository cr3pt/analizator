"""Preferences cannot inject detector IDs or force applying a saved preset."""
import json

import pytest

pytest.importorskip("PySide6.QtCore", exc_type=ImportError)
from PySide6.QtCore import QSettings

from analizator.gui import actions, scan_presets
from analizator.gui.scan_presets import ScanPreset
from analizator.scan_scope import Scope


@pytest.fixture
def prefs(tmp_path, monkeypatch):
    file = tmp_path / "analysis.ini"
    def settings():
        return QSettings(str(file), QSettings.Format.IniFormat)
    monkeypatch.setattr(actions, "settings", settings)
    return settings()


def test_presets_roundtrip_edit_and_remove(prefs):
    values = [
        ScanPreset("  Raport dzienny  ", ("mail", "evtx"), ("linux", "windows")),
        ScanPreset("Poczta", ("mail", "evtx")),
    ]
    scan_presets.save(values)
    result = scan_presets.load()
    assert [p.name for p in result] == ["Raport dzienny", "Poczta"]
    assert result[0].platforms == ("windows", "linux")
    assert result[0].detectors == tuple(n for n in scan_presets.detector_help() if n in ("evtx", "mail"))
    assert all("mail" in p.detectors for p in result)
    raw = json.loads(prefs.value(scan_presets.SETTINGS_KEY))
    assert set(raw[0]) == {"name", "detectors", "platforms"}
    scan_presets.save(result[1:])
    assert scan_presets.load() == result[1:]
    scan_presets.save([])
    assert not scan_presets.load()


@pytest.mark.parametrize("bad", [
    ScanPreset("", ("mail",)),
    ScanPreset("Bad\u202eName", ("mail",)),
    ScanPreset("Too long" * 100, ("mail",)),
    ScanPreset("Unsupported", ("example_log",)),
    ScanPreset("Wrong system", ("mail",), ("os2",)),
    ScanPreset("Empty", ()),
])
def test_bad_update_cannot_overwrite_saved_settings(prefs, bad):
    saved = [ScanPreset("Mail", ("mail",))]
    scan_presets.save(saved)
    with pytest.raises(ValueError):
        scan_presets.save([bad])
    assert scan_presets.load() == saved


def test_names_are_normalized_and_checked_case_insensitively(prefs):
    with pytest.raises(ValueError, match="already"):
        scan_presets.save([ScanPreset("  ŻÓŁĆ  ", ("mail",)), ScanPreset("żółc\u0301", ("evtx",))])
    assert not scan_presets.load()


@pytest.mark.parametrize("record", [
    "not-json", '[{"name":"injected","detectors":["example_log"],"platforms":[]}]',
    '[{"name":"injected","detectors":["mail"],"platforms":[],"credential":"hidden"}]',
    "[]" * (128 * 1024),
])
def test_corrupt_storage_is_not_used(prefs, record):
    prefs.setValue(scan_presets.SETTINGS_KEY, record)
    prefs.sync()
    assert not scan_presets.load()


def test_platforms_are_suggestions_for_known_volumes_only():
    specific = ScanPreset("Windows and Linux", ("evtx", "journal"), ("windows", "linux"))
    assert all(scan_presets.suitable(specific, scope) for scope in
               (None, Scope("windows", "ntfs"), Scope("linux", "ext4"), Scope("mixed", "unknown"), Scope()))
    assert not scan_presets.suitable(specific, Scope("macos", "apfs"))
    assert scan_presets.suitable(ScanPreset("any", ("mail",)), Scope("macos", "apfs"))
