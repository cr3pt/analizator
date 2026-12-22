"""Offscreen AD1 routing and paged preview, using synthetic data only."""

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6.QtWidgets")
from PySide6.QtWidgets import QApplication, QWidget

from analizator.gui import ad1_view, app
from analizator.isolated_ad1 import LogicalItem


@pytest.fixture(scope="module")
def qt():
    return QApplication.instance() or QApplication([])


class Image:
    items = (
        LogicalItem(101, 0, "root", 5, 0),
        LogicalItem(102, 101, "../a\n<b>", 1, 16385),
        LogicalItem(103, 102, "extra", 0, 2),
        LogicalItem(104, 101, "../a\n<b>", 0, 0),
    )

    def read_at(self, key, offset, length):
        assert key == 102 and length == 16384
        return (b"A" * 16384 + b"B")[offset : offset + length]


def test_preview(qt, monkeypatch):
    parent = QWidget()
    dialog = ad1_view.AD1Files(parent, Image(), lambda _: None)
    root = dialog.tree.topLevelItem(0)
    dialog.tree.setCurrentItem(root)
    assert not dialog.preview.isEnabled()
    root.setExpanded(True)
    root.setExpanded(False)
    root.setExpanded(True)
    assert root.childCount() == 2
    node = root.child(0)
    assert node.text(0) == r"../a\u000a<b>"
    node.setExpanded(True)
    assert node.child(0).text(0) == "extra"
    dialog.tree.setCurrentItem(node)
    dialog.preview.click()
    assert dialog.hex.toPlainText().startswith("00000000  41")
    assert dialog.next_page.isEnabled()
    dialog.next_page.click()
    assert dialog.hex.toPlainText().startswith("00004000  42")
    assert not dialog.next_page.isEnabled()
    dialog.previous.click()
    assert dialog.offset == 0

    def fail(*args):
        raise OSError("sandbox")

    monkeypatch.setattr(ad1_view, "run_open", fail)
    dialog.next_page.click()
    assert dialog.hex.toPlainText() == "sandbox"
    dialog.tree.setCurrentItem(root.child(1))
    assert not dialog.preview.isEnabled() and not dialog.hex.toPlainText()
    dialog.close()
    parent.close()


@pytest.mark.parametrize("failure", [None, OSError("sandbox"), ad1_view.OpenCancelled("cancel")])
def test_browse_routes_by_signature(qt, tmp_path, monkeypatch, failure):
    path = tmp_path / "logical.bin"
    path.write_bytes(b"ADSEGMENTEDFILE" + bytes(500))
    win = app.MainWindow()
    monkeypatch.setattr(app, "pick_open", lambda *_: str(path))
    monkeypatch.setattr(win, "load_image", lambda *_: pytest.fail("disk fallback"))
    monkeypatch.setattr(win.memory, "take_evidence", lambda *_: pytest.fail("memory fallback"))
    errors = []
    calls = []
    monkeypatch.setattr(win, "_error", errors.append)

    def browse(parent, source, log):
        calls.append(source)
        if failure:
            raise failure

    monkeypatch.setattr(ad1_view, "browse", browse)
    win.browse_image()
    assert calls == [str(path)]
    assert errors == (["sandbox"] if isinstance(failure, OSError) else [])
    win.close()


def test_disk_still_uses_normal_session(qt, tmp_path, monkeypatch):
    path = tmp_path / "disk.ad1"
    path.write_bytes(bytes(1024))
    win = app.MainWindow()
    opened = []
    monkeypatch.setattr(app, "pick_open", lambda *_: str(path))
    monkeypatch.setattr(win, "load_image", opened.append)
    monkeypatch.setattr(win.memory, "take_evidence", lambda *_: None)
    win.browse_image()
    assert opened == [str(path)]
    win.close()


def test_hashes_follow_selection_and_clear_on_failure(qt, monkeypatch):
    class Hashed(Image):
        def hash_streams(self):
            return {
                102: ad1_view.Digests(16385, "0" * 32, "1" * 40, "2" * 64),
                104: ad1_view.Digests(0, "3" * 32, "4" * 40, "5" * 64),
            }

    parent = QWidget()
    dialog = ad1_view.AD1Files(parent, Hashed(), lambda _: None)
    root = dialog.tree.topLevelItem(0)
    root.setExpanded(True)
    dialog.tree.setCurrentItem(root.child(0))
    dialog.scan.click()
    assert "2" * 64 in dialog.hash_text.toPlainText()
    dialog.tree.setCurrentItem(root.child(1))
    assert "5" * 64 in dialog.hash_text.toPlainText()

    def fail(*args):
        raise OSError("timeout")

    monkeypatch.setattr(ad1_view, "run_open", fail)
    dialog.scan.click()
    assert dialog.hash_text.toPlainText() == "timeout"
    dialog.tree.setCurrentItem(root.child(0))
    assert not dialog.hash_text.toPlainText()
    dialog.close()
    parent.close()


def test_compare_db(qt, tmp_path, monkeypatch):
    from analizator.detect.hashlist import HashDB
    from analizator.hashing import hash_chunks

    first = hash_chunks([b"first"])
    second = hash_chunks([b"second"])

    class Hashed(Image):
        def hash_streams(self):
            return {102: first, 103: second, 104: hash_chunks([])}

    path = tmp_path / "test #1.sqlite"
    db = HashDB(str(path))
    try:
        db.import_lines("NSRL", "good", [first.md5, second.sha1])
        db.import_lines("IOC", "bad", [second.sha256 + " <sample>"])
        db.import_lines("Other", "info", [second.md5])
    finally:
        db.close()
    original = path.read_bytes()
    parent = QWidget()
    dialog = ad1_view.AD1Files(parent, Hashed(), lambda _: None)
    assert not dialog.compare.isEnabled()
    monkeypatch.setattr(ad1_view, "pick_open", lambda *_: str(path))
    dialog.scan.click()
    dialog.compare.click()
    assert dialog.selected.key == 103
    assert [m.disposition for m in dialog.hits[103]] == ["bad", "info", "good"]
    assert "bad · sha256 · IOC · <sample>" in dialog.hash_text.toPlainText()
    assert "2 / 3" in dialog.status.text()
    dialog.next_hit.click()
    assert dialog.selected.key == 102
    assert "IOC" not in dialog.hash_text.toPlainText()
    assert path.read_bytes() == original
    dialog.scan.click()
    assert not dialog.hits and not dialog.next_hit.isEnabled()
    assert "NSRL" not in dialog.hash_text.toPlainText()
    dialog.compare.click()
    monkeypatch.setattr(ad1_view, "pick_open", lambda *_: str(tmp_path / "missing.db"))
    dialog.compare.click()
    assert not dialog.hits and dialog.status.text()
    assert not (tmp_path / "missing.db").exists()
    dialog.close()
    parent.close()


def test_no_schema_initialization(tmp_path):
    import sqlite3

    path = tmp_path / "unrelated.db"
    path.touch()
    with pytest.raises(sqlite3.Error):
        ad1_view.compare_streams(str(path), {})
    assert path.read_bytes() == b""


def test_readonly_and_cancel(tmp_path):
    import sqlite3
    from contextlib import closing

    from analizator.detect.hashlist import HashDB
    from analizator.hashing import hash_chunks
    from analizator.worker.open_progress import OpenProgress

    path = str(tmp_path / "index.sqlite")
    digest = hash_chunks([b"abc"])
    with closing(HashDB(path)) as db:
        db.import_lines("source", "info", [digest.sha1])
    with closing(HashDB(path, readonly=True)) as db:
        assert db.lookup("bad-input") == []
        assert db.lookup_digests(digest)[0].list == "source"
        with pytest.raises(sqlite3.OperationalError):
            db.import_lines("forbidden", "bad", [digest.sha256])
    progress = OpenProgress()
    with progress.track(), pytest.raises(ad1_view.OpenCancelled):
        progress.cancel()
        ad1_view.compare_streams(path, {1: digest})


def test_case_ad1_offline(qt, tmp_path, monkeypatch):
    from contextlib import closing

    from analizator.commands import Case
    from analizator.hashing import hash_chunks

    folder = tmp_path / "case.noindex"
    path = tmp_path / "offline.ad1"
    with closing(Case(str(folder), "Examiner", False)) as case:
        case.db.store_ad1(
            str(path),
            hash_chunks([b"container"]),
            Image.items,
            {item.key: hash_chunks([bytes(item.size)]) for item in Image.items if item.kind != 5},
        )
    win = app.MainWindow()
    monkeypatch.setattr(win, "load_image", lambda *_: pytest.fail("disk fallback"))
    assert win.open_case(str(folder))
    assert win.evidence.count() == 1
    assert win.session is None and win.image is None
    assert not win.actions_by_name["scan"].isEnabled()
    assert not win.actions_by_name["rescan"].isEnabled()
    assert len(win.artifacts.all_rows) == 4
    assert win.tabs.currentWidget() is win.artifacts
    win.close()


def test_add_ad1_selects_artifacts(qt, tmp_path, monkeypatch):
    from contextlib import closing

    from analizator.commands import Case
    from analizator.hashing import hash_chunks

    folder = tmp_path / "case.noindex"
    path = tmp_path / "logical.bin"
    path.write_bytes(b"ADSEGMENTEDFILE" + bytes(500))
    with closing(Case(str(folder), "Examiner", False)) as case:
        win = app.MainWindow()
        assert win.open_case(str(folder))

        def run(job):
            assert job.args[0] == "add-ad1"
            case.db.store_ad1(
                str(path.resolve()),
                hash_chunks([path.read_bytes()]),
                Image.items,
                {i.key: hash_chunks([bytes(i.size)]) for i in Image.items if i.kind != 5},
            )
            return 0

        monkeypatch.setattr(win, "run", run)
        monkeypatch.setattr(win, "load_image", lambda *_: pytest.fail("disk fallback"))
        assert win.add_image(str(path))
        assert win.tabs.currentWidget() is win.artifacts
        assert len(win.artifacts.all_rows) == 4
        win.close()


def test_match_case_action_offline(qt, tmp_path, monkeypatch):
    from contextlib import closing

    from analizator.cli import main
    from analizator.commands import Case
    from analizator.detect.hashlist import HashDB
    from analizator.hashing import hash_chunks

    folder = tmp_path / "case.noindex"
    index = str(tmp_path / "local.db")
    digest = hash_chunks([b"abc"])
    with closing(HashDB(index)) as db:
        db.import_lines("Test", "bad", [digest.sha256])
    with closing(Case(str(folder), "Examiner", False)) as case:
        case.db.store_ad1(
            "offline", hash_chunks([b"segment"]), [LogicalItem(1, 0, "item", 0, 3)], {1: digest}
        )
    win = app.MainWindow()
    assert not win.actions_by_name["match_ad1"].isEnabled()
    assert win.open_case(str(folder))
    assert win.actions_by_name["match_ad1"].isEnabled()
    monkeypatch.setattr(app, "pick_open", lambda *_: index)
    monkeypatch.setattr(win, "run", lambda job: main(list(job.args)))
    win.actions_by_name["match_ad1"].trigger()
    assert win.tabs.currentWidget() is win.artifacts
    assert win.artifacts.all_rows[0]["kind"] == "ad1_hash_match"
    assert win.artifacts.all_rows[0]["severity"] == "high"
    win.close()


def test_hit_in_very_deep_tree_does_not_expand_it(qt):
    # The nesting depth comes from the evidence: expanding 20k levels froze the window for minutes.
    class Deep:
        items = tuple(LogicalItem(k, k - 1, "d", 5 if k < 20000 else 1, 0 if k < 20000 else 1)
                      for k in range(1, 20001))

    parent = QWidget()
    dialog = ad1_view.AD1Files(parent, Deep(), lambda _: None)
    dialog.digests = {20000: ad1_view.Digests(1, "0" * 32, "1" * 40, "2" * 64)}
    dialog.hit_keys, dialog.hit_index = [20000], -1
    dialog._jump()
    assert len(dialog.nodes) == 1
    assert "2" * 64 in dialog.hash_text.toPlainText() and "ID 20000" in dialog.status.text()
    dialog.close()
    parent.close()
