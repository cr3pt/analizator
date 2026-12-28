# FILE: src/analizator/gui/export_flow.py
"""GUI for T-064: export the selected file/folder and save a hash list (both run the CLI in the
background, so the disk stays browsable)."""
from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QInputDialog,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui import jobs
from analizator.gui.dialogs import pick_save
from analizator.gui.i18n import tr

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow


class ExportDialog(QDialog):
    def __init__(self, parent: QWidget, path: str, is_dir: bool) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Export files"))
        lay = QVBoxLayout(self)
        name = QLabel()
        name.setTextFormat(Qt.TextFormat.PlainText)  # evidence path: never rich text
        name.setText(printable(path))
        lay.addWidget(name)
        self.recursive = QCheckBox(tr("Include subfolders"))
        self.recursive.setChecked(True)
        self.recursive.setEnabled(is_dir)
        self.keep_names = QCheckBox(tr("Keep names (cleaned; default: numbered .bin files and a manifest)"))
        lay.addWidget(self.recursive)
        lay.addWidget(self.keep_names)
        self.include_ads = QCheckBox(tr("Include NTFS alternate data streams (ADS)"))
        lay.addWidget(self.include_ads)
        self.include_xattrs = QCheckBox(tr("Include extended attributes (ext2/3/4, APFS, HFS+)"))
        lay.addWidget(self.include_xattrs)
        lay.addWidget(QLabel(tr("Files are written read-only into the case folder, exported/.")))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)


def _selection(win: MainWindow) -> tuple[jobs.Target, str, bool] | None:
    target = win.target()
    if win.case is None or target is None:
        win._error(tr("Open a case and an image first."))
        return None
    path = win.files.current_path() or "/"
    return target, path, path == "/" or win.files.current_kind() == "dir"


def export_selected(win: MainWindow, *, selected: tuple[jobs.Target, str, bool] | None = None) -> int:
    sel = selected if selected is not None else _selection(win)
    if sel is None:
        return 1
    target, path, is_dir = sel
    dlg = ExportDialog(win, path, is_dir)
    if not dlg.exec():
        return 1
    assert win.case is not None
    job = jobs.export_job(str(win.case.dir), target, path, is_dir and dlg.recursive.isChecked(),
                          dlg.keep_names.isChecked(), win.examiner, include_ads=dlg.include_ads.isChecked(),
                          include_xattrs=dlg.include_xattrs.isChecked())
    return win.run_background(job)


def hash_list(win: MainWindow, out: str | None = None, *,
              selected: tuple[jobs.Target, str, bool] | None = None) -> int:
    sel = selected if selected is not None else _selection(win)
    if sel is None:
        return 1
    target, path, is_dir = sel
    out = out or pick_save(win, tr("Hash list (.csv)"), "CSV (*.csv)")
    if not out:
        return 1
    assert win.case is not None
    return win.run_background(jobs.hashlist_job(str(win.case.dir), target, out, path if is_dir else "/",
                                                win.examiner))


def convert_image(win: MainWindow, out: str | None = None, whole: bool | None = None) -> int:
    """T-065: the open image (or its selected partition, decrypted if unlocked) as a new RAW/E01."""
    sel = _selection(win)
    if sel is None:
        return 1
    target = sel[0]
    if whole is None:
        scopes = [tr("Whole image"), tr("Selected partition (decrypted if unlocked)")]
        choice, ok = QInputDialog.getItem(win, tr("Convert image"), tr("What to write:"), scopes, 0, False)
        if not ok:
            return 1
        whole = choice == scopes[0]
    out = out or pick_save(win, tr("New image (.dd or .E01)"), "RAW (*.dd *.raw);;E01 (*.E01)")
    if not out:
        return 1
    assert win.case is not None
    return win.run_background(jobs.convert_job(str(win.case.dir), target, out, whole, win.examiner))
