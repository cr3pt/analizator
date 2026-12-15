"""GUI Memory tab (T-059d): rows without Qt, jobs, tab appears after a memory scan (offscreen)."""
import pytest

from analizator import cli
from analizator.gui import jobs
from analizator.gui.casedata import CaseView
from analizator.gui.memory_model import describe, dumps, memory_rows
from tests import memory_build as mb
from tests.test_memory_minidump import LSASS


def _case_with_dump(tmp_path):
    dump = tmp_path / "lsass.dmp"
    dump.write_bytes(mb.minidump(LSASS, [(0x10000, mb.page(b"\0", b"http://c2.example.org/x"))]))
    case = tmp_path / "case.noindex"
    assert cli.main(["memory", "scan", str(dump), "--case", str(case)]) == 0
    return case, dump


def test_rows_and_descriptions(tmp_path):
    case, dump = _case_with_dump(tmp_path)
    rows = memory_rows(CaseView(str(case)))
    kinds = {r["kind"]: r for r in rows}
    assert kinds["dump"]["what"].startswith("minidump") and "LSASS" in kinds["dump"]["what"]
    assert kinds["dump"]["severity"] == "high" and kinds["dump"]["attack"] == "T1003.001"
    assert kinds["URL"]["what"] == "http://c2.example.org/x" and kinds["URL"]["address"] == hex(0x10000 + 100)
    assert dumps(rows) == [str(dump)]
    assert describe("memory_backed_image", {"type": "elf", "id": "ab", "paths": ["/bin/a"], "count": 2}) == \
        "elf ab /bin/a (x2)"


def test_jobs():
    j = jobs.memory_scan_job("/c", "/d/ram.lime", "ex", "installed")
    assert j.args == ("memory", "scan", "--case", "/c", "--examiner", "ex", "/d/ram.lime", "--progress",
                      "--yara", "installed")
    c = jobs.memory_correlate_job("/c", "/d/ram.lime", jobs.Target("/d/disk.E01", 2))
    assert c.args == ("memory", "correlate", "--case", "/c", "/d/ram.lime", "/d/disk.E01", "--partition", "2")


@pytest.fixture(scope="module")
def qapp():
    qtw = pytest.importorskip("PySide6.QtWidgets")
    return qtw.QApplication.instance() or qtw.QApplication([])


def test_memory_tab_shows_after_scan(qapp, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    from analizator.gui.app import MainWindow

    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    case, _ = _case_with_dump(tmp_path)
    win = MainWindow()
    assert win.tabs.indexOf(win.memory.view) < 0
    assert win.open_case(str(case))
    index = win.tabs.indexOf(win.memory.view)
    assert index > 0 and win.tabs.tabText(index).endswith("(1)")
    assert win.actions_by_name["memory"].isEnabled() and not win.actions_by_name["correlate"].isEnabled()
    assert win.memory.correlate() == 1 and "Files" in shown[-1]  # no disk image open in Files
    win.close()


def test_add_dump_runs_in_background(qapp, tmp_path):
    import time

    from analizator.gui.app import MainWindow

    case = tmp_path / "case.noindex"
    assert cli.main(["memory", "scan", str(tmp_path / "none"), "--case", str(case)]) == 1  # creates the case
    dump = tmp_path / "ram.lime"
    dump.write_bytes(mb.lime([(0x1000, mb.page(b"\0", b"https://exfil.example.net/up"))]))
    win = MainWindow()
    assert win.open_case(str(case)) and win.tabs.indexOf(win.memory.view) < 0
    assert win.memory.add_dump(str(dump)) == 0
    deadline = time.monotonic() + 60
    while win.scanning and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.05)
    assert not win.scanning and win.tabs.indexOf(win.memory.view) > 0
    assert any(r["what"] == "https://exfil.example.net/up" for r in win.memory.rows)
    win.close()
