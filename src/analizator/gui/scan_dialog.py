# FILE: src/analizator/gui/scan_dialog.py
"""Scan options: detector check boxes (from the CLI's --no-<name> options), hash DB, YARA (T-040b)."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.dialogs import pick_dir, pick_open
from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.gui.rules_model import installed_kind
from analizator.rules.installed import KEYWORD

COLUMNS = 3


class ScanDialog(QDialog):
    def __init__(self, parent: QWidget | None, target_label: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Scan"))
        info = QLabel(f"{tr('Scan')}: {target_label}")
        info.setTextFormat(Qt.TextFormat.PlainText)
        self.boxes: dict[str, QCheckBox] = {}
        grid = QGridLayout()
        for i, (name, text) in enumerate(detector_help().items()):
            box = QCheckBox(name)
            box.setChecked(True)
            box.setToolTip(text or name)
            self.boxes[name] = box
            grid.addWidget(box, i // COLUMNS, i % COLUMNS)
        toggles = QHBoxLayout()
        for text, state in (("All", True), ("None", False)):
            btn = QPushButton(tr(text))
            btn.clicked.connect(lambda _=False, s=state: self.set_all(s))
            toggles.addWidget(btn)
        toggles.addStretch()
        hash_row, self.hashdb = self._path_row("Hash database (hashdb-import):", False, "nsrl")
        yara_row, self.yara = self._path_row("YARA rules (file or directory):", True, "yara")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(info)
        lay.addLayout(toggles)
        lay.addLayout(grid)
        for row in (hash_row, yara_row):
            lay.addWidget(row)
        lay.addWidget(buttons)

    def _path_row(self, label: str, allow_dir: bool, kind: str) -> tuple[QWidget, QLineEdit]:
        row = QWidget()
        lay = QHBoxLayout(row)
        lay.setContentsMargins(0, 0, 0, 0)
        lbl = QLabel(tr(label))
        lbl.setTextFormat(Qt.TextFormat.PlainText)
        edit = QLineEdit()
        lay.addWidget(lbl)
        lay.addWidget(edit, 1)
        pick = QPushButton(tr("File..."))
        pick.clicked.connect(lambda: edit.setText(pick_open(self, label, start=edit.text()) or edit.text()))
        lay.addWidget(pick)
        if allow_dir:
            pick_d = QPushButton(tr("Folder..."))
            pick_d.clicked.connect(lambda: edit.setText(pick_dir(self, label, edit.text()) or edit.text()))
            lay.addWidget(pick_d)
        if installed_kind(kind):  # content from Analysis > Rules and databases (T-042f)
            inst = QPushButton(tr("Installed"))
            inst.setToolTip(tr("Use the content installed by Rules and databases"))
            inst.clicked.connect(lambda: edit.setText(KEYWORD))
            lay.addWidget(inst)
        return row, edit

    def set_all(self, state: bool) -> None:
        for box in self.boxes.values():
            box.setChecked(state)

    def disabled(self) -> list[str]:
        return [n for n, b in self.boxes.items() if not b.isChecked()]

    def hashdb_path(self) -> str | None:
        return self.hashdb.text().strip() or None

    def yara_path(self) -> str | None:
        return self.yara.text().strip() or None
