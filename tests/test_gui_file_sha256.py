import hashlib
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QSignalBlocker, QTimer
from PySide6.QtWidgets import QApplication, QMenu

from analizator.contracts.types import FileEntry
from analizator.fsbackend import InProcessFs
from analizator.gui.app import MainWindow
from analizator.gui.i18n import tr
from analizator.gui.model import row_from_entry


def test_right_click_copies_exact_allocated_stream_only(qtbot, monkeypatch):
    entries = [FileEntry("/sample.pdf:other", 2, "file", 7), FileEntry("/folder", 3, "dir", 0),
               FileEntry("/deleted", 4, "file", 20, False)]
    reads = []
    errors = []

    def read(path, offset, length):
        reads.append((path, offset, length))
        return b"fixture"[offset:offset + length]

    fs = InProcessFs(SimpleNamespace(fs_type="ntfs", stat=lambda path: next(e for e in entries if e.path == path),
                                    read=read))
    session = SimpleNamespace(fs=fs, fs_type="ntfs", tz=None, close=lambda: None,
                              children=lambda _p: [row_from_entry(e) for e in entries])
    win = MainWindow()
    qtbot.addWidget(win)
    monkeypatch.setattr(win, "_error", errors.append)
    win.resize(1400, 800)
    win.central.setCurrentWidget(win.tabs)
    win.tabs.setCurrentWidget(win.files)
    win.show()
    win.session = win.files.session = session
    win.files.analysis_ready = lambda: True
    win.files._populate(None, "/")
    offered = []

    def right_click():
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        action = next((a for a in menu.actions() if a.text() == tr("Copy SHA-256")), None)
        offered.append(action is not None)
        menu.close()
        if action is not None:
            action.trigger()

    for i in range(len(entries)):
        item = win.files.tree.topLevelItem(i)
        with QSignalBlocker(win.files.tree):
            QTimer.singleShot(0, right_click)
            win.files._context_menu(win.files.tree.visualItemRect(item).center())
    assert offered == [True, False, False]
    assert reads == [("/sample.pdf:other", 0, 7)]
    expected = hashlib.sha256(b"fixture").hexdigest()
    assert QApplication.clipboard().text() == expected
    assert win.statusBar().currentMessage() == tr("SHA-256 copied.")

    win.copy_file_sha256("/sample.pdf:other", (22, 7))  # stale row
    assert errors == [tr("Could not calculate SHA-256 for the selected file.")]
    assert QApplication.clipboard().text() == expected
    assert reads == [("/sample.pdf:other", 0, 7)]


def _record_hash(folder, target, members, part, entry, digest, run_id):
    import json
    from contextlib import closing

    from analizator.casedb import CaseDB
    from analizator.file_scan_history import Record, begin, write
    from analizator.scan_resume import fingerprint

    # Independent reference: reproduce the exact full-scan source scope.
    source = [target.image, [fingerprint(m) for m in members], part.index, part.offset, part.length,
              target.volume, target.snapshot, target.shadow]
    source_id = hashlib.sha256(json.dumps(source).encode()).hexdigest()
    with closing(CaseDB(str(folder / "case.db"))) as db, db._db:
        begin(db._db, run_id=run_id, source_id=source_id, job_key="scan:test", detectors=("hashes",), origin={})
        write(db._db, run_id, [Record(entry, detector="hashes", state="checked", reason="digest_saved", sha256=digest)])


def test_copy_sha_reuses_durable_hash_without_worker_read_and_falls_back(qtbot, monkeypatch, tmp_path):
    from analizator.contracts.types import Partition
    from analizator.fsbackend import WorkerFs
    from analizator.gui.jobs import Target
    from analizator.imageio.raw import RawImage

    win = MainWindow()
    qtbot.addWidget(win)
    assert win.new_case(str(tmp_path / "test.noindex"))
    path = tmp_path / "disk.raw"
    path.write_bytes(bytes(1024))
    target = Target(str(path), 2)
    part = Partition(2, 128, 512, "raw", "")
    entry = FileEntry("/data.txt", 7, "file", 13, mtime_ns=9876543)
    digest = "a" * 64
    calls = []
    errors = []
    monkeypatch.setattr(win, "_error", errors.append)
    monkeypatch.setattr(win, "target", lambda: target)

    with RawImage(target.image) as image:
        backend = WorkerFs(image, part)
        win.session = win.files.session = SimpleNamespace(fs=backend, close=lambda: None)
        monkeypatch.setattr(backend, "file_sha256",
                            lambda path, identity: calls.append((path, identity)) or "c" * 64)
        _record_hash(win.case.dir, target, [target.image], part, entry, digest, "first")
        win.copy_file_sha256(entry.path, (entry.inode, entry.size))
        assert not calls and not errors
        assert QApplication.clipboard().text() == digest

        from contextlib import closing

        from analizator.casedb import CaseDB

        _record_hash(win.case.dir, target, [target.image], part, entry, "b" * 64, "conflict")
        win.copy_file_sha256(entry.path, (entry.inode, entry.size))
        with closing(CaseDB(str(win.case.dir / "case.db"))) as record, record._db:
            record._db.execute("DELETE FROM file_history_hashes")
        win.copy_file_sha256(entry.path, (entry.inode, entry.size))
        assert not calls and errors == [tr("SHA256_HISTORY_INTEGRITY").format(path=entry.path)] * 2
        assert QApplication.clipboard().text() == digest
        with closing(CaseDB(str(win.case.dir / "case.db"))) as record, record._db:
            record._db.execute("UPDATE file_history_routes SET reason=NULL WHERE detector='hashes'")
        win.copy_file_sha256(entry.path, (entry.inode, entry.size))  # legacy history did not promise a saved digest
        assert calls == [(entry.path, (entry.inode, entry.size))]
        assert QApplication.clipboard().text() == "c" * 64
        empty = FileEntry("/empty", 8, "file", 0)
        empty_hash = hashlib.sha256(b"").hexdigest()
        _record_hash(win.case.dir, target, [target.image], part, empty, empty_hash, "empty")
        win.copy_file_sha256(empty.path, (empty.inode, empty.size))
        assert len(calls) == 1 and len(errors) == 2
        assert QApplication.clipboard().text() == empty_hash


def test_segment_validation_rejects_replaced_member_even_with_saved_hash_for_replacement(tmp_path, monkeypatch):
    from dataclasses import replace

    from analizator.casedb import CaseDB
    from analizator.contracts.types import Partition
    from analizator.fsbackend import WorkerFs
    from analizator.gui.file_hash_cache import find
    from analizator.gui.jobs import Target
    from analizator.imageio import ewf
    from analizator.isolated import IsolatedImage

    case = tmp_path / "case"
    case.mkdir()
    CaseDB(str(case / "case.db")).close()
    paths = [tmp_path / name for name in ("disk.E01", "disk.E02")]
    for path in paths:
        path.write_bytes(bytes(1024))
    members = [str(path) for path in paths]
    monkeypatch.setattr(ewf, "load_pyewf", lambda: SimpleNamespace(glob=lambda _path: members))
    target = Target(members[0], 2, shadow=1)
    part = Partition(2, 128, 512, "ewf", "")
    entry = FileEntry("/data.txt", 7, "file", 13, mtime_ns=9876543)
    identity = (entry.inode, entry.size)
    with IsolatedImage(target.image, "e01") as image:
        backend = WorkerFs(image, part, shadow=1)
        _record_hash(case, target, members, part, entry, "a" * 64, "first")
        assert find(case, backend, target, entry.path, identity) == "a" * 64
        assert find(case, backend, replace(target, shadow=2), entry.path, identity) is None
        assert find(case, backend, replace(target, volume=1), entry.path, identity) is None
        assert find(case, backend, replace(target, partition=1), entry.path, identity) is None
        assert find(case, backend, target, entry.path, (8, 13)) is None
        # The old GUI still holds the original E02 descriptor.
        try:
            paths[1].rename(paths[1].with_suffix(".old"))
        except OSError:
            pytest.skip("platform does not allow rename of an open file")
        paths[1].write_bytes(bytes(1024))
        _record_hash(case, target, members, part, entry, "b" * 64, "replacement")
        assert find(case, backend, target, entry.path, identity) is None
    with IsolatedImage(target.image, "e01") as image:
        assert find(case, WorkerFs(image, part, shadow=1), target, entry.path, identity) == "b" * 64
