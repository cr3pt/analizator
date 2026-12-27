"""Browse retained interrupted-scan previews without mixing them into saved artifacts."""
import sqlite3
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QDialog, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from analizator import interrupted_scan
from analizator.cli_output import printable
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso


def browse(directory: Path, parent: QWidget, *, alerts: bool = False) -> None:
    dialog = QDialog(parent)
    dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    dialog.setWindowTitle(tr("Interrupted scans…"))
    dialog.resize(1000, 620)
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(tr("These previews belong to interrupted scans. They are not verified case results "
                              "and are not included in reports.")))
    toolbar = QHBoxLayout()
    runs = QComboBox()
    toolbar.addWidget(runs, 1)
    older = QPushButton(tr("Older scans"))
    newer = QPushButton(tr("Newer scans"))
    toolbar.addWidget(newer)
    toolbar.addWidget(older)
    layout.addLayout(toolbar)
    table = FilterTable([(key, tr(title)) for key, title in (
        ("severity", "Severity"), ("kind", "Kind"), ("path", "Path"), ("summary", "Summary"),
        ("detail", "Detail"))])
    layout.addWidget(table)
    pages = QHBoxLayout()
    counter = label()
    previous = QPushButton(tr("Previous page"))
    following = QPushButton(tr("Next page"))
    pages.addWidget(counter, 1)
    pages.addWidget(previous)
    pages.addWidget(following)
    layout.addLayout(pages)
    run_offset = hit_offset = 0

    def load_hits(offset: int = 0) -> None:
        nonlocal hit_offset
        hit_offset = offset
        try:
            run = runs.currentData()
            rows = interrupted_scan.page(directory, run, alerts=alerts, offset=offset) if run is not None else []
            display = [{k: printable(v) for k, v in row.items()} for row in rows]
            table.set_rows(display)
            counter.setText(f"{offset + 1}–{offset + len(rows)}" if rows else tr("No previews on this page."))
            previous.setEnabled(offset > 0)
            following.setEnabled(len(rows) == interrupted_scan.PAGE)
        except (OSError, ValueError, sqlite3.Error) as exc:
            counter.setText(printable(str(exc)))

    def load_runs(offset: int = 0) -> None:
        nonlocal run_offset
        run_offset = offset
        try:
            entries = interrupted_scan.history(directory, alerts=alerts, offset=offset)
            runs.blockSignals(True)
            runs.clear()
            for ident, title, created in entries:
                runs.addItem(f"{to_iso(created)} · {printable(title)}", ident)
            runs.blockSignals(False)
            newer.setEnabled(offset > 0)
            older.setEnabled(len(entries) == interrupted_scan.PAGE)
            load_hits()
        except (OSError, ValueError, sqlite3.Error) as exc:
            counter.setText(printable(str(exc)))

    runs.currentIndexChanged.connect(lambda _: load_hits())
    previous.clicked.connect(lambda: load_hits(max(0, hit_offset - interrupted_scan.PAGE)))
    following.clicked.connect(lambda: load_hits(hit_offset + interrupted_scan.PAGE))
    newer.clicked.connect(lambda: load_runs(max(0, run_offset - interrupted_scan.PAGE)))
    older.clicked.connect(lambda: load_runs(run_offset + interrupted_scan.PAGE))
    load_runs()
    dialog.show()
