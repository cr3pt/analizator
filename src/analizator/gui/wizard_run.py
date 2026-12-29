# FILE: src/analizator/gui/wizard_run.py
"""Runs a finished wizard plan through the main window (T-040e).

Each step uses the window's own methods, so it runs as the same CLI command (gui/jobs.py) with the
same audit log, progress and error handling as the toolbar. The scan runs in the background. The chain stops at the first
failure; what was done so far stays in the case.
"""
from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from typing import TYPE_CHECKING

from analizator.gui.case_vault import check_output, prepare_new_case
from analizator.gui.i18n import tr
from analizator.gui.scan_options import ScanOptions
from analizator.gui.wizard_plan import MEMORY, Plan

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

EVIDENCE_ROLE = 0x0100  # Qt.ItemDataRole.UserRole, as in gui/app.py


def execute(win: MainWindow, plan: Plan) -> bool:
    if not plan.auto_partition and plan.source != MEMORY:
        win.planned_source = (plan.image, plan.partition, plan.volume)
    try:
        if plan.vault_mount is not None:
            if not plan.new_case or plan.preview_only:
                raise ValueError("Encrypted destination is only for a new case.")
            if plan.source == "device":
                plan.image = check_output(plan.image, plan.vault_mount)
        protect = prepare_new_case(plan.case, plan.vault_mount) if plan.vault_mount is not None else nullcontext()
        with protect as expected:
            return _execute(win, plan, expected)
    except (OSError, ValueError) as exc:
        if plan.vault_mount is None:
            raise
        win._error(tr(str(exc)))
        return False
    finally:
        win.planned_source = None
        plan.key_file = None
        plan.key_file_checked = None
        if plan.unlock and plan.unlock.kind == "recovery" and win.unlocks.get(plan.image) is plan.unlock:
            win.unlocks.pop(plan.image, None)


def _execute(win: MainWindow, plan: Plan, expected: tuple[int, int] | None = None) -> bool:
    if plan.preview_only and (not plan.can_preview() or win.case is not None):
        win._error(tr("PREVIEW_ONLY"))
        return False
    win.examiner = plan.examiner
    win.ct.set_tz(plan.tz or "UTC")
    if plan.unlock:
        win.unlocks[plan.image] = plan.unlock
    if plan.preview_only:
        # Same standalone reader as Browse image. Never attach unaudited data to a case.
        if not plan.unlock:
            win.unlocks.pop(plan.image, None)
        win.load_image(plan.image)
        if win.image != plan.image or not _select_partition(win, plan):
            return False
        win.tabs.setCurrentWidget(win.files)
        win.status.setText(f"{tr('PREVIEW_ONLY')} · {win.status.text()}")
        return True
    if not plan.new_case and plan.key_file is not None and plan.key_file.directory == Path(plan.case).resolve():
        # No password is retained by the plan. The unlocked file is scoped to the current case.
        win.key_file, plan.key_file = plan.key_file, None
    if expected is not None:
        opened = win.new_case(plan.case, expected_directory=expected)
    elif plan.new_case:
        opened = win.new_case(plan.case)
    else:
        opened = win.open_case(plan.case, key_file_checked=plan.key_file_checked == Path(plan.case).resolve())
    if not opened:
        return False
    if plan.source == MEMORY:  # a memory dump alone: memory scan in the background (T-059h)
        return win.memory.add_dump(plan.memory) == 0
    if not _evidence(win, plan):
        return False
    if not _select_partition(win, plan):
        return False
    if plan.scan:  # in the background; the timeline needs its artifacts, so it follows the scan
        if plan.source == "device":
            # The acquired filesystem was not available on the wizard's settings page.
            approved = win.acquired_scan_options(ScanOptions(tuple(plan.disabled), plan.hashdb, plan.yara,
                                                             plan.clamav, plan.preliminary, hashdb_last=plan.hashdb_last))
            if approved is None:
                return False
            plan.disabled, plan.hashdb, plan.yara = list(approved.disabled), approved.hashdb, approved.yara
            plan.clamav, plan.preliminary = approved.clamav, approved.preliminary
            plan.hashdb_last = approved.hashdb_last
            plan.detector_scope = getattr(win.files.session, "_scan_scope", None)
        case, session, target = win.case, win.session, win.target()

        def complete(code: int) -> None:
            if win.case is case and win.session is session and win.target() == target:
                _after_scan(win, plan, code)

        options = {"preliminary": True} if plan.preliminary else {}
        if plan.hashdb_last:
            options = {**options, "hashdb_last": True}
        if plan.detector_scope is not None:
            options = {**options, "detector_scope": plan.detector_scope}
        return win.run_scan(plan.disabled, plan.hashdb, plan.yara, plan.clamav, then=complete, **options) == 0
    if plan.timeline and win.ct.build_timeline() != 0:
        return False
    return _memory(win, plan) == 0


def _after_scan(win: MainWindow, plan: Plan, code: int) -> None:
    if code != 0 or (plan.timeline and win.ct.build_timeline() != 0):
        return
    _memory(win, plan)


def _memory(win: MainWindow, plan: Plan) -> int:
    """The memory dump given next to the disk image: scanned, then linked with the open partition (T-059f)."""
    if not plan.memory:
        return 0
    dump = plan.memory
    case, session, target = win.case, win.session, win.target()

    def complete(code: int) -> None:
        if not code and win.case is case and win.session is session and win.target() == target:
            win.memory.correlate(dump)

    return win.memory.add_dump(dump, then=complete)


def _evidence(win: MainWindow, plan: Plan) -> bool:
    assert win.case is not None
    if plan.source == "image":
        return win.add_image(plan.image) and win.image is not None
    if plan.source == "device":
        job = plan.acquire_job()
        assert job is not None
        if win.run(job) != 0 or not win.open_case(str(win.case.dir)):
            return False
    for row in range(win.evidence.count()):
        if win.evidence.item(row).data(EVIDENCE_ROLE) == plan.image:
            if win.evidence.currentRow() != row:
                win.evidence.setCurrentRow(row)
            elif win.image != plan.image:
                win.load_image(plan.image)
            return win.image == plan.image
    win._error(f"{plan.image} is not evidence of this case")
    return False


def _select_partition(win: MainWindow, plan: Plan) -> bool:
    if win.session is None:
        return False
    if (win.planned_source and win.image == plan.image and win.parts.currentIndex() >= 0
            and win.parts.currentData() == plan.partition and win.volume.value() == plan.volume):
        return win.files.session is win.session
    win.volume.blockSignals(True)
    win.volume.setValue(plan.volume)
    win.volume.blockSignals(False)
    if not plan.auto_partition:
        index = win.parts.findData(plan.partition)
        if index < 0:
            win._error(f"partition {plan.partition} is not in {plan.image}")
            return False
        win.parts.blockSignals(True)
        win.parts.setCurrentIndex(index)
        win.parts.blockSignals(False)
    win._partition_changed()
    return win.session.fs is not None
