"""Read-only, evidence-scoped history of an exact path."""
from contextlib import closing
from pathlib import Path

from PySide6.QtWidgets import QDialog, QDialogButtonBox, QPlainTextEdit, QVBoxLayout, QWidget

from analizator.casedb import CaseDB
from analizator.cli_output import printable
from analizator.file_scan_history import file_history, sources
from analizator.gui.finding_menu import path_key
from analizator.gui.i18n import tr
from analizator.gui.jobs import Target
from analizator.timeutil import to_iso


def rows_for(case: Path, target: Target, path: str) -> list[dict]:
    origin = {"path_key": path_key(target.image), "partition": target.partition, "volume": target.volume,
              "snapshot": target.snapshot, "shadow": target.shadow}
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as case_db:
        scope_ids = sources(case_db._db, path, origin=origin)
        rows = [row for scope in scope_ids for row in file_history(case_db._db, source_id=scope, path=path, limit=25)]
    return sorted(rows, key=lambda row: row["file_id"], reverse=True)[:50]


def _run_status(status: str) -> str:
    # "running" is only the last persisted state. A killed CLI cannot
    # write its terminal status, and another active scan may have the
    # same title, evidence scope and settings. Do not infer liveness.
    return tr({
        "complete": "Completed",
        "partial": "partial results",
        "cancelled": "cancelled",
        "failed": "failed",
    }.get(status, "Scan end not confirmed"))


def show(parent: QWidget, case: Path, target: Target, path: str) -> None:
    import sqlite3

    try:
        rows = rows_for(case, target, path)
        lines = [printable(path), ""]
        for row in rows:
            started = to_iso(row["started_ns"])
            file_type = row["file_type"] or "—"
            lines.append(f"{started}  |  {tr('Run status')}: {_run_status(row['status'])}")
            lines.append(f"{tr('Header type')}: {file_type}")
            if row.get("sha256"):
                lines.append(f"SHA-256: {row['sha256']}")
            for route in row["routes"]:
                state = tr("Assigned, not confirmed") if route["state"] == "assigned" else route["state"]
                lines.append(f"  {route['detector']}: {state}" + (f" ({route['reason']})" if route["reason"] else ""))
            lines.append("")
        if not rows:
            lines.append(tr("No saved file history for this source."))
    except (ValueError, sqlite3.Error, OSError):
        lines = [tr("File scan history error")]

    dialog = QDialog(parent)
    dialog.setWindowTitle(tr("File scan history…"))
    dialog.resize(720, 440)
    layout = QVBoxLayout(dialog)
    view = QPlainTextEdit(dialog)
    view.setReadOnly(True)
    view.setPlainText("\n".join(lines))
    layout.addWidget(view)
    close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, parent=dialog)
    close.rejected.connect(dialog.reject)
    layout.addWidget(close)
    dialog.exec()
    dialog.deleteLater()
