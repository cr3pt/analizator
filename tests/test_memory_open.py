# FILE: tests/test_memory_open.py
"""T-059h: memory dumps opened as evidence go to memory analysis; a file with no file system gets a plain
message instead of the Sleuth Kit error."""
import time

import pytest

from analizator import cli
from analizator.gui import memory_open as mo
from analizator.gui import wizard_plan as wp
from analizator.memory.probe import disk_layout, maybe_memory, memory_kind
from tests import memory_build as mb
from tests.test_memory_minidump import LSASS

TSK = ("cannot open filesystem: offset 0: FS_Info_Con: (tsk3.cpp:335) Unable to open the image as a filesystem "
       "at offset: 0x00000000 with error: Cannot determine file system type")
RAM = mb.page(b"\0", b"https://exfil.example.net/up") * 4


def _write(path, data):
    path.write_bytes(data)
    return str(path)


def _mbr() -> bytes:
    disk = bytearray(64 * 512)
    disk[510:512] = b"\x55\xaa"
    return bytes(disk)


def test_memory_kind_by_header_whatever_the_name(tmp_path):
    assert memory_kind(_write(tmp_path / "a.dd", mb.lime([(0x1000, RAM)]))) == "lime"
    assert memory_kind(_write(tmp_path / "b", mb.elf_core([(0x1000, RAM)]))) == "elfcore"
    assert memory_kind(_write(tmp_path / "c.img", mb.minidump(LSASS, [(0x10000, RAM)]))) == "minidump"
    assert memory_kind(_write(tmp_path / "d.raw", b"AVML" + bytes(100))) == "avml"


def test_headerless_dump_needs_extension_and_no_disk_layout(tmp_path):
    for ext in (".mem", ".vmem", ".raw", ".lime", ".dmp", ".core", ".MEM"):
        assert memory_kind(_write(tmp_path / f"ram{ext}", RAM)) == "raw", ext
    assert memory_kind(_write(tmp_path / "ram.bin", RAM)) is None  # unknown name: not guessed up front
    assert maybe_memory(str(tmp_path / "ram.bin"))  # but offered once no file system opens
    assert memory_kind(_write(tmp_path / "disk.raw", _mbr())) is None
    assert not maybe_memory(str(tmp_path / "disk.raw"))
    gpt = bytearray(_mbr())
    gpt[512:520] = b"EFI PART"
    assert disk_layout(bytes(gpt)) == "GPT"
    apfs = bytearray(4096)
    apfs[32:36] = b"NXSB"
    assert memory_kind(_write(tmp_path / "apfs.raw", bytes(apfs))) is None
    assert memory_kind(_write(tmp_path / "e.mem", b"")) is None
    assert memory_kind(str(tmp_path)) is None
    assert not maybe_memory(str(tmp_path / "missing.mem"))
    zip_ = _write(tmp_path / "x.raw", b"PK\x03\x04" + bytes(100))
    assert memory_kind(zip_) is None and not maybe_memory(zip_)


@pytest.mark.parametrize("name", ["apfs", "ext4", "fat12", "hfsplus", "ntfs", "exfat_macos"])
def test_real_file_systems_are_not_dumps(tmp_path, name):
    import gzip
    from pathlib import Path

    from analizator.memory.probe import PROBE_BYTES

    with gzip.open(Path(__file__).parent / "data" / f"{name}.raw.gz") as fh:
        path = _write(tmp_path / f"{name}.raw", fh.read(PROBE_BYTES))
    assert memory_kind(path) is None and not maybe_memory(path)


def test_messages(tmp_path):
    dump = _write(tmp_path / "ram.bin", RAM)
    assert mo.is_no_fs_error(TSK) and not mo.is_no_fs_error("wrong password")
    text = mo.no_fs_text(dump, TSK)
    assert text.startswith("No file system was recognised in ram.bin") and "Memory dump..." in text
    assert text.endswith(TSK)
    assert mo.offer_memory(dump, TSK) and not mo.offer_memory(dump, "wrong password")
    assert "(LiME)" in mo.detected_text("/x/r.lime", "lime")
    assert "avml-convert" in mo.detected_text("/x/r.avml", "avml")


def test_check_memory_and_plan(tmp_path):
    dump = _write(tmp_path / "ram.mem", RAM)
    disk = _write(tmp_path / "disk.raw", _mbr())
    assert wp.check_memory(dump) == dump
    with pytest.raises(ValueError, match="not a memory dump"):
        wp.check_memory(disk)
    with pytest.raises(ValueError, match="not a file"):
        wp.check_memory(str(tmp_path / "missing"))
    case = str(tmp_path / "c.noindex")
    only = wp.Plan(case=case, examiner="jan", source=wp.MEMORY, memory=dump)
    text = only.summary()
    assert "Memory dump: " + dump + " (RAW)" in text and "analizator memory scan" in text and "hash" not in text
    both = wp.Plan(case=case, examiner="jan", image=disk, kind="raw", memory=dump)
    text = both.summary()
    assert text.index("analizator scan") < text.index("analizator memory scan") < text.index("memory correlate")


@pytest.fixture
def gui(monkeypatch):
    pytest.importorskip("PySide6.QtWidgets")
    from PySide6.QtWidgets import QApplication, QMessageBox

    app = QApplication.instance() or QApplication([])
    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    return app, shown


def _wait(app, win):
    deadline = time.monotonic() + 60
    while win.scanning and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.05)
    assert not win.scanning


def _empty_case(tmp_path):
    case = tmp_path / "case.noindex"
    assert cli.main(["memory", "scan", str(tmp_path / "none"), "--case", str(case)]) == 1  # creates the case
    return str(case)


def test_add_image_sends_a_dump_to_memory_scan(gui, tmp_path):
    from analizator.gui.app import MainWindow

    app, shown = gui
    dump = _write(tmp_path / "ram.lime", mb.lime([(0x1000, RAM)]))
    win = MainWindow()
    try:
        assert win.open_case(_empty_case(tmp_path))
        assert win.add_image(dump)
        _wait(app, win)
        assert "memory dump (LiME)" in shown[0] and win.image is None and win.evidence.count() == 0
        assert win.tabs.indexOf(win.memory.view) > 0
        assert "$ analizator hash" not in win.log.toPlainText()
    finally:
        win.close()


def test_failed_open_offers_memory_and_hides_the_dump(gui, tmp_path, monkeypatch):
    from analizator.gui import memory_tab
    from analizator.gui.app import MainWindow

    app, shown = gui
    dump = _write(tmp_path / "ram.bin", RAM)  # unknown name: recognised only after the failed open
    case = _empty_case(tmp_path)
    assert cli.main(["hash", "--case", case, dump]) == 0  # added earlier as a disk image
    answers: list[bool] = [False, True]
    asked: list[str] = []
    monkeypatch.setattr(memory_tab, "ask_yes", lambda _p, _t, text: asked.append(text) or answers.pop(0))
    win = MainWindow()
    try:
        assert win.open_case(case) and win.evidence.count() == 1  # load_image ran: first answer is No
        assert "no partition table or file system" in asked[0]
        assert shown[-1].startswith("No file system was recognised in ram.bin") and "tsk3.cpp" in shown[-1]
        win.load_image(dump)  # Yes: memory scan
        _wait(app, win)
        assert win.tabs.indexOf(win.memory.view) > 0
        assert win.open_case(case) and win.evidence.count() == 0  # scanned as memory: not in Files any more
    finally:
        win.close()


def test_no_fs_without_case_or_with_layout_is_a_plain_message(gui, tmp_path, monkeypatch):
    from analizator.gui import memory_tab
    from analizator.gui.app import MainWindow

    _app, shown = gui
    monkeypatch.setattr(memory_tab, "ask_yes", lambda *a: pytest.fail("must not ask"))
    win = MainWindow()
    try:
        win.memory.open_failed(_write(tmp_path / "ram.bin", RAM), TSK)  # no case: nowhere to scan it
        assert shown[-1].startswith("No file system was recognised")
        win.memory.open_failed(str(tmp_path / "x"), "wrong password")
        assert shown[-1] == "wrong password"
        assert win.memory.take_evidence(_write(tmp_path / "r.lime", mb.lime([(0, RAM)]))) is False
        assert "open or create one" in shown[-1]
    finally:
        win.close()
