"""E01 partition chooser: a real two-partition container with test-only I/O."""
import hashlib
import struct
from pathlib import Path

import pytest

from analizator import commands, commands_fs
from analizator.imageio import open_image
from analizator.imageio.ewf_writer import EwfWriter
from analizator.partitions import scan
from tests.test_gui_flow import FakeFs, qapp  # noqa: F401


def _ewf(path, marker=0):
    data = bytearray(256 * 512)
    for entry, offset, length in ((446, 8, 24), (462, 64, 128)):
        data[entry + 4] = 0x83
        struct.pack_into("<II", data, entry + 8, offset, length)
    data[510:512] = b"\x55\xaa"
    data[-1] = marker
    writer = EwfWriter(str(path), len(data))
    writer.write(bytes(data))
    writer.finish(hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest())


@pytest.fixture
def ewf_case(qapp, tmp_path, monkeypatch):  # noqa: F811
    pytest.importorskip("pyewf")
    from analizator.gui import app, model, runner

    path = tmp_path / "test.E01"
    _ewf(path)
    monkeypatch.setattr(commands, "open_evidence", lambda name, **_: open_image(name))
    monkeypatch.setattr(model, "open_evidence", lambda name, **_: open_image(name))
    monkeypatch.setattr(model, "scan_partitions", scan)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    opens = []
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda _img, part: opens.append(part.index) or FakeFs())
    monkeypatch.setattr(app, "pick_open", lambda *_: str(path))
    win = app.MainWindow()
    problems = []
    monkeypatch.setattr(win, "_error", problems.append)
    try:
        assert win.new_case(str(tmp_path / "case"))
        win.actions_by_name["add"].trigger()
        assert win.target().partition == 2  # initial default is the largest
        assert opens == [2] and len(win.case.evidence()) == 1 and not problems
        yield win, path, opens, problems
    finally:
        win.close()


def test_add_existing_ewf_asks_and_opens_exact_partition_without_registering_again(ewf_case, monkeypatch):
    from PySide6.QtWidgets import QDialog

    from analizator.gui.partition_dialog import PartitionDialog

    win, _, opens, problems = ewf_case
    audit = Path(win.case.dir) / "audit.jsonl"
    before = audit.read_bytes()
    old = win.session

    def choose(dialog):
        assert dialog.parts.count() == 2 and not dialog.open_button.isEnabled()
        assert "Currently open" in dialog.parts.item(1).text()
        dialog.parts.setCurrentRow(0)
        assert dialog.open_button.isEnabled()
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(PartitionDialog, "exec", choose)
    win.actions_by_name["add"].trigger()
    assert opens == [2, 1] and win.target().partition == 1
    assert win.session is not old and win.tabs.currentWidget() is win.files
    assert len(win.case.evidence()) == 1 and audit.read_bytes() == before and not problems

    keep = win.session
    monkeypatch.setattr(PartitionDialog, "exec", lambda _: QDialog.DialogCode.Rejected)
    win.actions_by_name["add"].trigger()
    assert win.session is keep and win.target().partition == 1 and opens == [2, 1]
    assert len(win.case.evidence()) == 1 and audit.read_bytes() == before


def test_replaced_ewf_must_match_case_hash_before_partition_switch(ewf_case, monkeypatch):
    from PySide6.QtWidgets import QDialog

    from analizator.gui import app
    from analizator.gui.partition_dialog import PartitionDialog

    win, path, opens, problems = ewf_case
    old = win.session
    replacement = path.with_name("replacement.E01")
    _ewf(replacement, marker=1)
    replacement.replace(path)

    def choose(dialog):
        dialog.parts.setCurrentRow(0)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(PartitionDialog, "exec", choose)
    asked = []
    monkeypatch.setattr(app, "ask_yes", lambda *_: asked.append(True) or True)
    win.actions_by_name["add"].trigger()
    assert asked and problems == ["This image no longer matches the case SHA-256. No partition was opened."]
    assert win.session is old and win.target().partition == 2 and opens == [2]
    assert len(win.case.evidence()) == 1


def test_reverified_unchanged_ewf_can_reuse_verification_on_next_choice(ewf_case, monkeypatch):
    import os

    from PySide6.QtWidgets import QDialog

    from analizator.gui import app
    from analizator.gui.partition_dialog import PartitionDialog

    win, path, opens, problems = ewf_case
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    choices = iter((0, 1))

    def choose(dialog):
        dialog.parts.setCurrentRow(next(choices))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(PartitionDialog, "exec", choose)
    asked = []
    monkeypatch.setattr(app, "ask_yes", lambda *_: asked.append(True) or True)
    for _ in range(2):
        win.actions_by_name["add"].trigger()
    assert asked == [True] and not problems and opens == [2, 1, 2]
    assert len(win.case.evidence()) == 1
