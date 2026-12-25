# FILE: tests/test_gui_wizard.py
"""T-040e: "Open evidence" wizard: field checks (Qt-free), page validation, plan run in the window."""
import os
import time

import pytest

from analizator.gui import jobs
from analizator.gui import wizard_plan as wp


def test_check_case_new_and_existing(tmp_path):
    assert wp.check_case(str(tmp_path / "s1"), new=True) == str(tmp_path / "s1.noindex")
    with pytest.raises(ValueError, match="choose"):
        wp.check_case("  ", new=True)
    assert wp.check_case(str(tmp_path / "missing" / "s"), new=True) == str(tmp_path / "missing" / "s.noindex")
    (tmp_path / "file").write_text("x")
    with pytest.raises(ValueError, match="not a folder"):
        wp.check_case(str(tmp_path / "file" / "s"), new=True)
    full = tmp_path / "full.noindex"
    full.mkdir()
    (full / "x").write_text("x")
    with pytest.raises(ValueError, match="not empty"):
        wp.check_case(str(full), new=True)
    (full / "case.db").write_text("")
    with pytest.raises(ValueError, match="already a case"):
        wp.check_case(str(tmp_path / "full"), new=True)
    assert wp.check_case(str(full), new=False) == str(full)
    with pytest.raises(ValueError, match="no case database"):
        wp.check_case(str(tmp_path), new=False)


def test_existing_case_without_noindex_refused_on_macos(tmp_path, monkeypatch):
    case = tmp_path / "plain"
    case.mkdir()
    (case / "case.db").write_text("")
    monkeypatch.setattr(wp.sys, "platform", "darwin")
    with pytest.raises(ValueError, match="Spotlight"):
        wp.check_case(str(case), new=False)


def test_check_image_device_tz_examiner(tmp_path):
    img = tmp_path / "d.dd"
    img.write_bytes(bytes(1024))
    assert wp.check_image(str(img)) == "raw"
    (tmp_path / "e.dd").write_bytes(b"")
    for bad, msg in (("", "choose"), (str(tmp_path / "no"), "does not exist"), (str(tmp_path), "directory"),
                     (str(tmp_path / "e.dd"), "empty")):
        with pytest.raises(ValueError, match=msg):
            wp.check_image(bad)
    assert wp.check_device(str(img), str(tmp_path / "out"), "e01") == str(tmp_path / "out.E01")
    for src, out, fmt, msg in ((str(img), str(img), "raw", "never overwritten"),
                               (str(tmp_path / "nodev"), str(tmp_path / "o"), "raw", "cannot see"),
                               (str(img), str(tmp_path / "x" / "o"), "raw", "does not exist"),
                               (str(img), str(tmp_path / "o"), "aff", "raw or e01")):
        with pytest.raises(ValueError, match=msg):
            wp.check_device(src, out, fmt)
    assert wp.check_tz("UTC") is None and wp.check_tz(" Europe/Warsaw ") == "Europe/Warsaw"
    with pytest.raises(ValueError, match="time zone"):
        wp.check_tz("Mars/Olympus")
    with pytest.raises(ValueError, match="audit log"):
        wp.check_examiner(" ")


def test_plan_summary_and_jobs_never_show_the_secret(tmp_path):
    plan = wp.Plan(case=str(tmp_path / "c.noindex"), examiner="jan", source="device", device="/dev/sdz",
                   image=str(tmp_path / "x.E01"), acq_format="e01", e01_meta={"case-number": "7", "notes": ""},
                   unlock=jobs.Unlock("recovery", "tajny-klucz-123", "nakaz 1/26"), tz="Europe/Warsaw",
                   disabled=["signatures"])
    text = plan.summary()
    assert "tajny-klucz" not in text and "recovery key, legal basis: nakaz 1/26" in text
    assert "analizator acquire --case" in text and "--case-number 7" in text and "--notes" not in text
    assert "--no-signatures" in text and "--tz Europe/Warsaw" in text and "largest partition" in text
    assert plan.add_job() is None and plan.scan_job(2).args.count("2") == 1
    with pytest.raises(ValueError, match="E01 header"):
        jobs.acquire_job("c", "/dev/sdz", "o", meta={"bogus": "1"})


# -- Qt ---------------------------------------------------------------------------------------
qt = pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from analizator import commands_fs  # noqa: E402
from analizator.gui import runner  # noqa: E402
from analizator.gui.app import MainWindow  # noqa: E402
from analizator.gui.wizard import OpenWizard  # noqa: E402
from analizator.gui.wizard_run import execute  # noqa: E402
from tests.test_gui_flow import FakeFs  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def fake(monkeypatch, tmp_path):
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    img = tmp_path / "disk.dd"
    img.write_bytes(bytes(64 * 512))
    return str(img), shown


def set_case(case, case_path, new=True):
    (case.new if new else case.existing).setChecked(True)
    if new:
        parent, name = os.path.split(case_path)
        case.fields.location.setText(parent)
        case.fields.name.setText(name)
    else:
        case.path.setText(case_path)


def walk(wiz, case_path, image, new=True):
    case, source, unlock, part, opts, summary = wiz.pages
    wiz.restart()
    set_case(case, case_path, new)
    assert wiz.validateCurrentPage() and wiz.next() is None
    if image is not None:
        source.kinds.button(1).setChecked(True)
        source.image.setText(image)
    assert wiz.validateCurrentPage(), source.error.text()
    wiz.next()
    assert not unlock.enabled.isChecked() and unlock.enabled.isEnabled()
    assert wiz.validateCurrentPage()
    wiz.next()
    assert part.parts.count() == 1 and part.parts.currentItem().text() == "whole image"
    assert wiz.validateCurrentPage(), part.error.text()
    assert part.info.text() == "File system: fake"
    wiz.next()
    return opts, summary


def test_wizard_pages_refuse_bad_fields(qapp, fake, tmp_path):
    img, _ = fake
    wiz = OpenWizard(None, "jan", None)
    case, source = wiz.pages[0], wiz.pages[1]
    wiz.restart()
    assert case.fields.location.text() == str(wp.default_case_root())
    assert case.fields.name.text().startswith("case-")
    case.fields.name.setText("")
    assert not wiz.validateCurrentPage() and "name" in case.error.text()
    case.fields.name.setText("a/b")
    assert not wiz.validateCurrentPage() and "cannot be a folder name" in case.error.text()
    case.existing.setChecked(True)
    assert case.stack.currentIndex() == 1
    assert not wiz.validateCurrentPage() and "choose a case directory" in case.error.text()
    set_case(case, str(tmp_path / "c"))
    assert case.stack.currentIndex() == 0
    assert case.fields.preview.text() == str(tmp_path / "c.noindex")
    case.examiner.setText("")
    assert not wiz.validateCurrentPage() and "examiner" in case.error.text()
    case.examiner.setText("jan")
    assert wiz.validateCurrentPage() and wiz.plan.case == str(tmp_path / "c.noindex")
    wiz.next()
    assert not source.kinds.button(0).isEnabled() and source.kinds.checkedId() == 1  # new case: no evidence
    source.image.setText(str(tmp_path / "nope.dd"))
    assert not wiz.validateCurrentPage() and "does not exist" in source.error.text()
    source.kinds.button(2).setChecked(True)
    source.device.setText(img)
    source.out.setText(img)
    assert not wiz.validateCurrentPage() and "never overwritten" in source.error.text()
    source.kinds.button(1).setChecked(True)
    source.image.setText(img)
    source._sniff()
    assert source.detected.text() == "RAW / dd" and wiz.validateCurrentPage()
    wiz.next()
    unlock = wiz.pages[2]
    unlock.enabled.setChecked(True)
    assert not wiz.validateCurrentPage() and "empty password" in unlock.error.text()
    unlock.secret.setText("pw")
    assert not wiz.validateCurrentPage() and "legal basis" in unlock.error.text()


def test_wizard_new_case_image_scan_runs_in_window(qapp, fake, tmp_path):
    img, shown = fake
    win = MainWindow()
    try:
        wiz = OpenWizard(win, "jan", None)
        opts, summary = walk(wiz, str(tmp_path / "sprawa"), img)
        opts.tz.setCurrentText("Mars/Olympus")
        assert not wiz.validateCurrentPage() and "time zone" in opts.error.text()
        opts.tz.setCurrentText("Europe/Warsaw")
        opts.full.click()
        opts.timeline.setChecked(True)
        assert wiz.validateCurrentPage()
        wiz.next()
        text = summary.text.toPlainText()
        assert "analizator hash --case" in text and "--partition" not in text and "--tz Europe/Warsaw" in text
        assert execute(win, wiz.plan), shown
        assert win.case.name == "sprawa.noindex" and win.examiner == "jan" and win.tz == "Europe/Warsaw"
        assert win.image == img and win.artifacts.model.rows
        log = win.log.toPlainText()
        assert "$ analizator scan" in log and "$ analizator timeline" in log and "exit 1" not in log
        # second run: the same evidence, now picked from the case
        wiz2 = OpenWizard(win, "jan", None)
        opts2, _ = walk(wiz2, str(tmp_path / "sprawa.noindex"), None, new=False)
        assert wiz2.plan.source == "case" and wiz2.plan.image == img
        opts2.quick.click()
        assert wiz2.validateCurrentPage()
        assert execute(win, wiz2.plan) and win.image == img and not shown
    finally:
        win.close()


def test_wizard_acquires_a_device_then_scans(qapp, fake, tmp_path, monkeypatch):
    img, shown = fake
    monkeypatch.setattr("analizator.acquire.require_worker_sandbox", lambda: None)
    plan = wp.Plan(case=wp.check_case(str(tmp_path / "a"), True), examiner="jan", source="device", device=img,
                   image=wp.check_device(img, str(tmp_path / "copy.dd"), "raw"), disabled=["signatures"])
    win = MainWindow()
    try:
        assert execute(win, plan), shown
        assert win.image == str(tmp_path / "copy.dd") and win.evidence.count() == 1
        assert "$ analizator acquire" in win.log.toPlainText() and win.artifacts.model.rows
    finally:
        win.close()


def test_wizard_memory_dump_as_evidence_skips_disk_pages(qapp, fake, tmp_path):
    from tests import memory_build as mb

    _img, shown = fake
    dump = tmp_path / "ram.lime"
    dump.write_bytes(mb.lime([(0x1000, mb.page(b"\0", b"https://exfil.example.net/up"))]))
    win = MainWindow()
    try:
        wiz = OpenWizard(win, "jan", None)
        case, source, _unlock, _part, opts, summary = wiz.pages
        wiz.restart()
        set_case(case, str(tmp_path / "m"))
        assert wiz.validateCurrentPage()
        wiz.next()
        source.image.setText(str(dump))
        source._sniff()
        assert source.detected.text() == "Memory dump (RAM): LiME"
        assert wiz.validateCurrentPage() and wiz.plan.source == wp.MEMORY and wiz.plan.memory == str(dump)
        wiz.next()
        assert wiz.currentPage() is opts and opts.full.isHidden() and not opts.timeline.isEnabled()
        assert wiz.validateCurrentPage()
        wiz.next()
        assert "analizator memory scan" in summary.text.toPlainText()
        assert execute(win, wiz.plan), shown
        deadline = time.monotonic() + 60
        while win.scanning and time.monotonic() < deadline:
            qapp.processEvents()
        assert win.tabs.indexOf(win.memory.view) > 0 and win.evidence.count() == 0
        assert "$ analizator hash" not in win.log.toPlainText()
    finally:
        win.close()


def test_wizard_disk_with_memory_dump_scans_then_links(qapp, fake, tmp_path):
    from tests import memory_build as mb

    img, shown = fake
    dump = tmp_path / "ram.mem"
    dump.write_bytes(mb.page(b"\0", b"https://exfil.example.net/up") * 4)
    win = MainWindow()
    try:
        wiz = OpenWizard(win, "jan", None)
        source = wiz.pages[1]
        source.memory.setText(str(tmp_path / "disk-as-dump.raw"))
        (tmp_path / "disk-as-dump.raw").write_bytes(bytes(510) + b"\x55\xaa")
        wiz.restart()
        set_case(wiz.pages[0], str(tmp_path / "d"))
        assert wiz.validateCurrentPage()
        wiz.next()
        source.kinds.button(1).setChecked(True)
        source.image.setText(img)
        assert not wiz.validateCurrentPage() and "not a memory dump" in source.error.text()
        source.memory.setText(str(dump))
        assert wiz.validateCurrentPage() and wiz.plan.memory == str(dump) and wiz.plan.image == img
        wiz.next()
        assert wiz.validateCurrentPage()
        wiz.next()
        assert wiz.validateCurrentPage()
        wiz.next()
        assert wiz.validateCurrentPage()
        wiz.pages[4].full.click()
        assert wiz.validateCurrentPage()
        assert execute(win, wiz.plan), shown
        log = win.log.toPlainText()
        assert log.index("$ analizator scan") < log.index("$ analizator memory scan") < \
            log.index("$ analizator memory correlate")
    finally:
        win.close()


def test_bitlocker_partition_round_trip(qapp, monkeypatch):
    from analizator.contracts.types import Partition
    from analizator.gui import wizard

    guid = "abcdef01-2222-3333-4444-123456789abc"

    class Demo:
        partitions = (Partition(7, 0, 500, "none", ""), Partition(9, 500, 450, "none", ""))

        def __init__(self, *args):
            pass

        def close(self):
            pass

        def bitlocker_ids(self, index):
            assert index == 9
            return f"recovery password Identifier {{{guid}}}"

    monkeypatch.setattr(wizard, "Session", Demo)
    wiz = OpenWizard(None, "demo", None)
    wiz.setStartId(wiz.pageIds()[2])
    wiz.show()
    try:
        unlock, part = wiz.pages[2:4]
        wiz.next()
        part.parts.setCurrentRow(1)
        part.ids.click()
        assert wiz.currentPage() is unlock and unlock.enabled.isChecked()
        assert unlock.fields.chosen_id() == guid
        unlock.fields.key_id.setEditText("ABCDEF01")
        unlock.secret.setText("test")
        unlock.basis.setText("test")
        wiz.next()
        assert part.parts.currentRow() == 1 and wiz.plan.unlock.key_id == guid
        unlock.fields.set_protectors(f"recovery password Identifier {{{guid}}}; "
                                     "recovery password Identifier {abcdef01-1234-5678-abcd-000000000000}")
        unlock.fields.key_id.setEditText("abcdef01")
        with pytest.raises(ValueError):
            unlock.fields.chosen_id()
    finally:
        wiz.close()


def test_wizard_existing_case_with_an_image_requires_scan_opt_in(qapp):
    wiz = OpenWizard(None, "analyst", None)
    try:
        opts = wiz.pages[4]
        wiz.plan.case, wiz.plan.source, wiz.plan.image = "/case.noindex", "image", "/image.E01"
        wiz.plan.new_case = False
        opts.initializePage()
        assert opts.quick.isChecked()
        opts.check()
        assert not wiz.plan.scan
        opts.full.click()
        opts.check()
        assert wiz.plan.scan
        opts.initializePage()
        assert opts.full.isChecked()  # Back/Next keeps an explicit choice.
        wiz.plan.image = "/other.E01"
        opts.initializePage()
        assert opts.quick.isChecked()
    finally:
        wiz.close()


@pytest.mark.parametrize(("choice", "scan", "preliminary", "register"), [
    ("quick", False, False, False),
    ("quick", False, False, True),
    ("preliminary", True, True, True),
    ("full", True, False, True),
])
def test_visible_wizard_modes_configure_exactly_one_action(qapp, choice, scan, preliminary, register):
    from analizator.gui.i18n import tr

    wiz = OpenWizard(None, "analyst", None)
    opts, summary = wiz.pages[4:]
    wiz.plan.case = "/unused.noindex"
    wiz.plan.image, wiz.plan.kind = "/source.E01", "e01"
    wiz.plan.partition, wiz.plan.auto_partition = 7, False
    wiz.plan.hashdb = "installed"
    wiz.setStartId(wiz.options_id)
    wiz.show()
    try:
        assert wiz.currentPage() is opts
        assert opts.quick.isChecked()
        for button, label in ((opts.quick, "Quick preview"), (opts.preliminary, "Preliminary scan"),
                              (opts.full, "Full scan")):
            assert button.isVisible() and button.text() == tr(label)
        getattr(opts, choice).click()
        if register and not scan:
            opts.register_preview.click()
        assert sum(button.isChecked() for button in opts.modes.buttons()) == 1
        wiz.next()
        assert wiz.currentPage() is summary
        plan = wiz.plan
        assert (plan.scan, plan.preliminary, plan.preview_only) == (scan, preliminary, not register)
        assert bool(plan.add_job()) is register
        job = plan.scan_job()
        assert bool(job) is scan
        if job is not None:
            assert ("--preliminary" in job.args) is preliminary
        text = summary.text.toPlainText()
        assert ("--preliminary" in text) is preliminary
        assert ("analizator scan " in text) is scan
    finally:
        wiz.close()


def test_preliminary_mode_stays_visible_when_the_hash_database_is_missing(qapp):
    wiz = OpenWizard(None, "analyst", None)
    opts = wiz.pages[4]
    wiz.plan.hashdb = None
    wiz.setStartId(wiz.options_id)
    wiz.show()
    try:
        assert opts.preliminary.isVisible() and not opts.preliminary.isEnabled()
        assert opts.detectors.isEnabled()
        assert opts.quick.isChecked() and opts.full.isEnabled()
    finally:
        wiz.close()
