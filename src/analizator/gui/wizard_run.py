# FILE: src/analizator/gui/wizard_run.py
"""Runs a finished wizard plan through the main window (T-040e).

Each step uses the window's own methods, so it runs as the same CLI command (gui/jobs.py) with the
same audit log, progress and error handling as the toolbar. The scan runs in the background. The chain stops at the first
failure; what was done so far stays in the case.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from analizator.gui.wizard_plan import Plan

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

EVIDENCE_ROLE = 0x0100  # Qt.ItemDataRole.UserRole, as in gui/app.py


def execute(win: MainWindow, plan: Plan) -> bool:
    win.examiner = plan.examiner
    win.ct.set_tz(plan.tz or "UTC")
    if plan.unlock:
        win.unlocks[plan.image] = plan.unlock
    if not (win.new_case(plan.case) if plan.new_case else win.open_case(plan.case)):
        return False
    if not _evidence(win, plan):
        return False
    if not _select_partition(win, plan):
        return False
    if plan.scan:  # in the background; the timeline needs its artifacts, so it follows the scan
        then = (lambda code: code == 0 and win.ct.build_timeline()) if plan.timeline else None
        return win.run_scan(plan.disabled, plan.hashdb, plan.yara, then=then) == 0
    return not plan.timeline or win.ct.build_timeline() == 0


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
