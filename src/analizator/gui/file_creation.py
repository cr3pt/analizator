"""Locate a file's birth time without building or exporting a disk-wide timeline."""
from functools import partial
from typing import TYPE_CHECKING

from PySide6.QtCore import QSignalBlocker
from PySide6.QtWidgets import QAbstractItemView

from analizator.cli_output import printable
from analizator.gui.casedata import _basis_columns, _clock_columns
from analizator.gui.file_tabs import ERRORS
from analizator.gui.i18n import tr
from analizator.gui.open_task import OpenCancelled, run_open
from analizator.timeline import from_entries
from analizator.timeutil import to_iso

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow
    from analizator.gui.jobs import Target


def locate(win: MainWindow, target: Target, path: str) -> None:
    session, case = win.session, win.case
    if session is None or case is None or session.fs is None:
        return
    backend = session.fs
    events = []
    error = ""
    try:
        entry, _ = run_open(win, tr("Reading source metadata…"), partial(backend.stat, path), win._log)
        if entry.path == path and entry.allocated:
            events = from_entries([entry])
    except OpenCancelled:
        return
    except ERRORS as exc:
        error = str(exc)
    if (case is not win.case or session is not win.session or session.fs is not backend
            or win._vm_open_target() != target):
        return

    if win.ct.archive_pending:
        win.ct._events()
    table = win.ct.timeline
    event = next((e for e in events if "B" in e.macb), None)
    birth = event is not None
    selected = None
    if not birth:
        event = min(events, key=lambda e: e.ts_ns, default=None)
        # Compare only raw paths from the same registered evidence and volume.
        # An arbitrary loaded timeline JSON has no verified partition identity.
        scope = win.finding_menus.scope(target)
        last_origin = last_scope = None
        for row in table.all_rows:
            if row.get("_source_path") != path or type(row.get("ts_ns")) is not int:
                continue
            origin = row.get("_source_origin")
            if not isinstance(origin, dict) or scope is None:
                continue
            if origin != last_origin:
                last_origin, last_scope = origin, win.finding_menus._result_scope(row)
            if last_scope == scope and (selected is None or row["ts_ns"] < selected["ts_ns"]):
                selected = row
        if selected is not None and (event is None or selected["ts_ns"] <= event.ts_ns):
            event = None
    note = (tr("File creation (filesystem birth time)") if birth
            else tr("Creation time unavailable. Showing the earliest recorded trace."))
    if event is not None:
        stamp = event.ts_ns
        selected = {**_clock_columns(stamp, None), **_basis_columns("filesystem_metadata", None, None),
                    "ts_ns": stamp, "time": to_iso(stamp, win.tz), "path": printable(path),
                    "source": tr("Open volume"), "origin": tr("File system"), "kind": "macb",
                    "macb": event.macb, "detail": note, "_file_jump": True}
    if selected is None:
        win._error(tr("No dated trace of this file on the selected volume.") + ("\n" + error if error else ""))
        return

    # Keep one transient row from the opened volume. Never edit the case or timeline export.
    rows = [r for r in table.all_rows if not r.get("_file_jump")]
    if selected.get("_file_jump"):
        rows.append(selected)
        rows.sort(key=lambda r: r["ts_ns"])
    if win.ct.range_pred is not None and not win.ct.range_pred(selected):
        win.ct.dates.clear()
    with QSignalBlocker(table.filter):
        table.filter.clear()
    table._debounce.stop()
    table.model.filters.clear()
    table.model.order = None
    table.set_rows(rows)
    table.model.headerDataChanged.emit(table.view.horizontalHeader().orientation(), 0, table.model.columnCount() - 1)
    win.tabs.setCurrentWidget(table)
    for i, row in enumerate(table.model.rows):
        if row is selected:
            table.view.selectRow(i)
            table.view.scrollTo(table.model.index(i, 0), QAbstractItemView.ScrollHint.PositionAtCenter)
            win.statusBar().showMessage(note, 15000)
            return
    win._error(tr("Event hidden by timeline filters."))
