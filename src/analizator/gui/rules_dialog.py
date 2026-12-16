# FILE: src/analizator/gui/rules_dialog.py
"""Analysis > Rules and databases...: show installed content, update or verify it (T-042f).

Update and Verify run `analizator rules update/verify` in a child process (gui/runner.py), like every
other GUI action; this window only reads the local manifest.
"""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.gui import jobs, runner
from analizator.gui.i18n import tr
from analizator.gui.inspect_tools import PreviewTable
from analizator.gui.rules_model import large_selected, rows
from analizator.rules.store import Store

COLUMNS = ("Source", "Type", "Size", "Installed version", "Installed (UTC)", "Licence")


class RulesDialog(QDialog):
    def __init__(self, parent: QWidget | None, run=None) -> None:  # type: ignore[no-untyped-def]
        super().__init__(parent)
        self._run = run or (lambda job: runner.run_job(self, job)[0])
        self.setWindowTitle(tr("Rules and databases"))
        self.resize(900, 420)
        info = QLabel(tr("RULES_HINT") + "\n" + tr("Folder:") + f" {Store().root}")
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setWordWrap(True)
        info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.table = PreviewTable(0, [tr(c) for c in COLUMNS])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        self.update_btn = QPushButton(tr("Update selected"))
        self.verify_btn = QPushButton(tr("Verify"))
        buttons.addButton(self.update_btn, QDialogButtonBox.ButtonRole.ActionRole)
        buttons.addButton(self.verify_btn, QDialogButtonBox.ButtonRole.ActionRole)
        self.update_btn.clicked.connect(self.update_selected)
        self.verify_btn.clicked.connect(self.verify)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        for w in (info, self.table, buttons):
            lay.addWidget(w)
        self.refresh()

    def refresh(self) -> None:
        data = rows()
        self.table.setRowCount(len(data))
        for i, r in enumerate(data):
            first = QTableWidgetItem(r.name)
            first.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            first.setCheckState(Qt.CheckState.Checked if r.checked else Qt.CheckState.Unchecked)
            first.setToolTip(r.description)
            first.setData(Qt.ItemDataRole.UserRole, r.name)
            self.table.setItem(i, 0, first)
            values = (r.kind, r.size, r.version or tr("not installed"), r.installed_utc, r.license)
            for j, text in enumerate(values, start=1):
                item = QTableWidgetItem(text)
                item.setToolTip(r.description if j < 5 else text)
                self.table.setItem(i, j, item)
        self.table.apply_filters()

    def selected(self) -> list[str]:
        out = []
        for i in range(self.table.rowCount()):
            item = self.table.item(i, 0)
            if not self.table.isRowHidden(i) and item is not None and item.checkState() == Qt.CheckState.Checked:
                out.append(str(item.data(Qt.ItemDataRole.UserRole)))
        return out

    def set_selected(self, names: list[str]) -> None:
        for i in range(self.table.rowCount()):
            item = self.table.item(i, 0)
            if item is not None:
                on = item.data(Qt.ItemDataRole.UserRole) in names
                item.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)

    def _confirm_large(self, names: list[str]) -> bool:
        box = QMessageBox(QMessageBox.Icon.Warning, tr("Rules and databases"),
                          tr("NSRL_WARNING") + "\n\n" + ", ".join(names), parent=self)
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

    def update_selected(self) -> int:
        names = self.selected()
        if not names:
            QMessageBox.information(self, tr("Rules and databases"), tr("Select at least one source."))
            return 1
        big = large_selected(names)
        if big and not self._confirm_large(big):
            return 1
        code = self._run(jobs.rules_update_job(names))
        self.refresh()
        return code

    def verify(self) -> int:
        return self._run(jobs.rules_verify_job())
