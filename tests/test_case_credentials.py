"""Secure portable credential file and its GUI lifecycle (test worker)."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator.commands import Case
from analizator.contracts.types import ImageInfo
from analizator.gui import case_credentials as credentials
from analizator.gui.case_key_file import CaseKeyFile
from analizator.gui.casedata import CaseView
from analizator.gui.jobs import Unlock
from analizator.hashing import Digests

VOL = "db69174b-0404-4bd4-93b0-93e9deba659b"
KEY = "48637073-594f-4370-91e6-f58e499b5aaf"
SECRET = "fictional-test-value-never-in-a-case"
BASIS = "test fixture"
PASSWORD = "synthetic lengthy passphrase"
META = {"volume_guid": VOL, "metadata_crc_ok": True,
        "protectors": [{"type": "recovery password", "identifier": KEY}]}
OPENED = {**META, "unlocked_with": {"type": "recovery password", "identifier": KEY}, "metadata_validation": "ok"}


@pytest.fixture
def specimen(tmp_path):
    image = tmp_path / "source.E01"
    image.write_bytes(b"synthetic disk")
    folders = [tmp_path / f"{n}.noindex" for n in ("one", "two")]
    for folder in folders:
        case = Case(str(folder), "tester", False)
        try:
            case.db.add_evidence(ImageInfo(str(image), 14, "e01"), Digests("0"*32, "0"*40, "a"*64, 14))
        finally:
            case.close()
    return str(image), [CaseView(str(path)) for path in folders]


def test_exact_case_partition_image_and_volume_scope(specimen):
    path, (first, second) = specimen
    original = credentials.scope(first, path, None, 7, META)
    assert original is not None
    assert credentials.scope(first, path, None, 9, META) != original
    # Equal logical evidence can be re-registered on another OS. The two CASE FILES, not local
    # filesystem identities, carry the separate encrypted stores.
    assert credentials.scope(second, path, None, 7, META).account == original.account
    assert credentials.scope(first, path, None, 7, {**META, "volume_guid": KEY}) != original
    assert credentials.scope(first, path, None, 7, {**META, "metadata_crc_ok": False}) is None
    assert credentials.scope(first, path + "copy", None, 7, META) is None
    assert credentials.scope(None, path, None, 7, META) is None


def test_encrypted_file_roundtrip_requires_a_confirmed_protector(specimen):
    path, (first, _) = specimen
    target = credentials.scope(first, path, None, 7, META)
    key = Unlock("recovery", SECRET, BASIS)
    store = CaseKeyFile.create(first.dir, PASSWORD)
    assert credentials.confirmed(target, key, {**OPENED, "metadata_validation": "mismatch"}) is None
    assert not credentials.save(store, target, key)
    assert credentials.load(store, target) is None
    complete = credentials.confirmed(target, key, OPENED)
    assert complete and complete.key_id == KEY
    assert credentials.save(store, target, complete)
    loaded = credentials.load(CaseKeyFile.open(first.dir, PASSWORD), target)
    assert loaded == replace(key, key_id=KEY) and loaded.from_keyfile
    assert SECRET not in repr(loaded)
    for file in (first.db_path, store.path):
        assert SECRET.encode() not in file.read_bytes() and PASSWORD.encode() not in file.read_bytes()
    assert credentials.load(store, replace(target, recovery_ids=frozenset({VOL}))) is None
    assert credentials.forget(store, target) and credentials.load(store, target) is None


def test_open_partition_remembers_after_success_and_never_uses_key_on_other_partition(specimen, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui import app

    qt = widgets.QApplication.instance() or widgets.QApplication([])
    path, (first, second) = specimen
    def key_file(_parent, directory: Path, *, allow_create=False):
        if (directory / "bitlocker-keys.enc").exists():
            return CaseKeyFile.open(directory, PASSWORD)
        return CaseKeyFile.create(directory, PASSWORD) if allow_create else None

    monkeypatch.setattr(app, "open_case_keys", key_file)
    accepted, applied, entered = [], [], []
    monkeypatch.setattr(app, "ask_yes", lambda *_args: accepted.append(True) or True)
    monkeypatch.setattr(app, "ask_unlock", lambda *_args: entered.append(True) or Unlock("recovery", SECRET, BASIS))
    monkeypatch.setattr(app, "run_open", lambda _parent, _title, task, _log: task())

    def open_partition(index, _volume, _snap, **_kwargs):
        applied.append((index, session.unlock))
        if index == 7 and session.unlock != ("recovery", SECRET):
            raise RuntimeError("BitLocker volume is locked")
        session.partition_index = index
        session.fs = SimpleNamespace(bitlocker=OPENED if index == 7 else None)
        return "ntfs"

    session = SimpleNamespace(img=None, fs=None, partition_index=None, close=lambda: None,
                              open_partition=open_partition, bitlocker_metadata=lambda index: (index, META))
    win = app.MainWindow()
    try:
        win.image, win.session, win.case = path, session, first
        win.parts.blockSignals(True)
        win.parts.addItem("encrypted", 7)
        win.parts.addItem("plain", 9)
        assert win._open_partition() == "ntfs"
        assert (first.dir / "bitlocker-keys.enc").is_file() and accepted == entered == [True]
        win.parts.setCurrentIndex(1)
        assert win._open_partition() == "ntfs" and applied[-1] == (9, None)

        # Simulate fresh sessions, with no in-memory key.
        win._session_recovery.clear()
        win.key_file, win._key_file_prompted = None, False
        win.parts.setCurrentIndex(0)
        assert win._open_partition() == "ntfs" and applied[-1] == (7, ("recovery", SECRET))
        assert accepted == entered == [True]
        win._session_recovery.clear()
        win.case = second
        win.key_file, win._key_file_prompted = None, False
        assert win._open_partition() == "ntfs" and accepted == entered == [True, True]
        assert (second.dir / "bitlocker-keys.enc").is_file()
        assert not win.unlocks
        qt.processEvents()
    finally:
        win.close()
