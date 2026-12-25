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


@pytest.mark.parametrize("response", ["matching", "cancel", "different-volume"])
def test_open_case_prompts_for_file_before_opening_saved_partition(specimen, monkeypatch, response):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.case_index import Results
    from analizator.contracts.types import Partition
    from analizator.gui import app, case_key_dialog
    from analizator.gui.i18n import tr

    qt = widgets.QApplication.instance() or widgets.QApplication([])
    path, (case, _) = specimen
    original = credentials.scope(case, path, None, 7, META)
    store = CaseKeyFile.create(case.dir, PASSWORD)
    assert credentials.save(store, original, Unlock("recovery", SECRET, BASIS, KEY))
    ciphertext = store.path.read_bytes()
    Results(case.dir).put("case", "view", "", {"source": [path, 7, 0, None, None]})
    calls = []

    def prompt(_parent, title, *args, password=False):
        assert title == tr("Unlock case key file") and password
        calls.append("file password")
        return None if response == "cancel" else PASSWORD

    def manual(*_args):
        calls.append("manual BitLocker")
        return None

    def open_partition(index, _volume, _snap, **_kwargs):
        calls.append(("open", index, bool(session.unlock)))
        if session.unlock != ("recovery", SECRET):
            raise RuntimeError("BitLocker volume is locked")
        assert index == 7 and session.key_id == KEY
        session.partition_index = index
        session.fs = SimpleNamespace(bitlocker=OPENED)
        session.fs_type = "ntfs"
        return "ntfs"

    meta = {**META, "volume_guid": KEY} if response == "different-volume" else META
    session = SimpleNamespace(
        image_path=path, img=SimpleNamespace(info=lambda: SimpleNamespace(path=path)), fs=None, fs_type="",
        partition_index=None, close=lambda: None, reference=lambda: (None, ""), snapshots=lambda _: [],
        open_partition=open_partition, bitlocker_metadata=lambda index: (index, meta), tz=None, children=lambda _: [],
        partitions=(Partition(9, 0, 1000, "gpt", ""), Partition(7, 1000, 500, "gpt", "")),
    )
    monkeypatch.setattr(case_key_dialog, "ask_text", prompt)
    monkeypatch.setattr(app, "ask_unlock", manual)
    monkeypatch.setattr(app, "run_open", lambda _parent, _title, task, _log, *_args: task())
    monkeypatch.setattr(app.Volume, "current", lambda *_args: None)
    win = app.MainWindow()
    try:
        # Keep failure in the test window; never open a host memory probe or modal dialog.
        monkeypatch.setattr(win, "_open_session", lambda _path: session)
        monkeypatch.setattr(win.memory, "open_failed", lambda *_args: None)
        assert win.open_case(str(case.dir))
        assert win.parts.currentData() == 7
        assert calls == ["file password", ("open", 7, False),
                         ("open", 7, True) if response == "matching" else "manual BitLocker"]
        assert bool(win.target().unlock) is (response == "matching")
        assert store.path.read_bytes() == ciphertext
        qt.processEvents()
    finally:
        win.close()


@pytest.mark.parametrize("record", ["matching", "different-volume", "rejected"])
def test_wizard_only_prompts_for_a_missing_or_rejected_saved_key(specimen, monkeypatch, record):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.case_index import Results
    from analizator.contracts.types import Partition
    from analizator.gui import app, case_key_dialog, wizard, wizard_plan
    from analizator.gui.wizard_run import execute

    qt = widgets.QApplication.instance() or widgets.QApplication([])
    path, (case, _) = specimen
    original = credentials.scope(case, path, None, 7, META)
    store = CaseKeyFile.create(case.dir, PASSWORD)
    assert credentials.save(store, original, Unlock("recovery", SECRET, BASIS, KEY))
    cipher = store.path.read_bytes()
    Results(case.dir).put("case", "view", "", {"source": [path, 7, 0, None, None]})
    calls = []

    def prompt(_parent, _title, *args, password=False):
        assert password
        calls.append("file password")
        return PASSWORD

    class Demo:
        partitions = (Partition(9, 0, 1000, "gpt", ""), Partition(7, 1000, 500, "gpt", ""))
        catalog = None

        def __init__(self, path, tz=None, unlock=None, key_id=None):
            calls.append("open image")
            self.image_path, self.tz, self.unlock, self.key_id = path, tz, unlock, key_id
            self.img = SimpleNamespace(info=lambda: SimpleNamespace(path=path))
            self.fs = self.partition_index = None
            self.fs_type = ""

        def close(self):
            pass

        def reference(self):
            return None, ""

        def children(self, _path):
            return []

        def snapshots(self, _volume):
            return []

        def bitlocker_metadata(self, index):
            assert index == 7
            return index, {**META, "volume_guid": KEY} if record == "different-volume" else META

        def open_partition(self, index, _volume, _snapshot=None, **_kwargs):
            calls.append(("open partition", index, bool(self.unlock)))
            if self.unlock is None:
                raise RuntimeError("BitLocker volume is locked")
            assert index == 7 and self.unlock == ("recovery", SECRET) and self.key_id == KEY
            if record == "rejected":
                raise RuntimeError("wrong recovery password")
            self.partition_index, self.fs_type = index, "ntfs"
            self.fs = SimpleNamespace(bitlocker=OPENED)
            return "ntfs"

    monkeypatch.setattr(case_key_dialog, "ask_text", prompt)
    monkeypatch.setattr(wizard_plan, "check_image", lambda _path: "e01")
    monkeypatch.setattr(wizard, "Session", Demo)
    monkeypatch.setattr(app, "Session", Demo)
    for module in (app, wizard):
        monkeypatch.setattr(module, "run_open", lambda _parent, _title, task, _log, *_args: task())
    def manual(*_args):
        assert record != "matching", "never ask when the saved key works"
        calls.append("manual BitLocker")
        return None

    monkeypatch.setattr(wizard, "ask_unlock", manual)
    monkeypatch.setattr(app, "ask_unlock", lambda *_args: pytest.fail("unexpected prompt on execute"))
    monkeypatch.setattr(app.Volume, "current", lambda *_args: None)

    win = app.MainWindow()
    wiz = wizard.OpenWizard(win, "examiner", None)
    try:
        monkeypatch.setattr(win, "run_scan", lambda *_args, **_kw: pytest.fail("do not rescan existing evidence"))
        wiz.show()
        case_page, source, _encryption, part, options, summary = wiz.pages
        case_page.existing.setChecked(True)
        case_page.path.setText(str(case.dir))
        wiz.next()
        assert wiz.currentPage() is source and calls == ["file password"]
        wiz.next()
        assert wiz.currentPage() is part and wiz.plan.partition == 7
        wiz.next()
        if record != "matching":
            attempts = [("open partition", 7, False)]
            if record == "rejected":
                attempts.append(("open partition", 7, True))
            assert calls == ["file password", "open image", *attempts, "manual BitLocker"]
            assert wiz.currentPage() is part and wiz.plan.unlock is None
            assert store.path.read_bytes() == cipher
            return
        assert wiz.currentPage() is options and not options.scan.isChecked()
        wiz.next()
        assert wiz.currentPage() is summary and wiz.plan.unlock is None and not wiz.plan.scan
        assert execute(win, wiz.plan)
        assert win.target().unlock.from_keyfile and win.parts.currentData() == 7
        assert calls.count("file password") == 1
        assert calls.count(("open partition", 7, True)) == 2  # wizard probe and actual open
        assert store.path.read_bytes() == cipher
        note = win.log.toPlainText()
        assert SECRET not in note and PASSWORD not in note
    finally:
        wiz.close()
        win.close()
        qt.processEvents()


@pytest.mark.parametrize(("answers", "unlocked", "warned"), [
    ([PASSWORD], True, False),
    (["wrong", "wrong again", PASSWORD], True, False),
    (["wrong", "wrong again", "still wrong"], False, True),
    (["wrong", None], False, False),
])
def test_existing_key_file_has_at_most_three_password_attempts(specimen, monkeypatch, answers, unlocked, warned):
    pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui import case_key_dialog
    from analizator.gui.i18n import tr

    path, (case, _) = specimen
    original = credentials.scope(case, path, None, 7, META)
    store = CaseKeyFile.create(case.dir, PASSWORD)
    assert credentials.save(store, original, Unlock("recovery", SECRET, BASIS, KEY))
    ciphertext = store.path.read_bytes()
    remaining = iter(answers)
    labels, warnings = [], []

    def prompt(_parent, _title, label, *, password=False):
        assert password
        labels.append(label)
        return next(remaining)

    monkeypatch.setattr(case_key_dialog, "ask_text", prompt)
    monkeypatch.setattr(case_key_dialog, "message", lambda _parent, label: warnings.append(label))
    result = case_key_dialog.open_case_keys(None, case.dir)
    assert (result is not None) is unlocked
    assert len(labels) == len(answers) and bool(warnings) is warned
    for attempt, label in enumerate(labels, 1):
        assert tr("Attempt {attempt} of {total}").format(attempt=attempt, total=3) in label
    assert store.path.read_bytes() == ciphertext
    assert all(value not in label for label in labels + warnings for value in answers if value)
    if result is not None:
        assert credentials.load(result, original).secret == SECRET


def test_a_malformed_key_file_does_not_repeat_the_password_prompt(specimen, monkeypatch):
    pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui import case_key_dialog

    _, (case, _) = specimen
    dest = case.dir / "bitlocker-keys.enc"
    dest.write_bytes(b"not an encrypted store")
    prompts, warnings = [], []
    monkeypatch.setattr(case_key_dialog, "ask_text", lambda *_args, **_kw: prompts.append(True) or PASSWORD)
    monkeypatch.setattr(case_key_dialog, "message", lambda *_args: warnings.append(True))
    assert case_key_dialog.open_case_keys(None, case.dir) is None
    assert prompts == warnings == [True]
    assert dest.read_bytes() == b"not an encrypted store"
