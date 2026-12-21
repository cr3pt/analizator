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
