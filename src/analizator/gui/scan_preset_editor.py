"""Edit named selections of installed detector IDs. Never starts a scan."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from analizator.gui import scan_presets
from analizator.gui.detector_groups import detector_controls
from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.gui.scan_presets import ScanPreset
from analizator.gui.scan_progress import stage_label
from analizator.scan_scope import GROUP_LABELS, detector_group

SYSTEM_LABELS = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}


def _plain(text: str) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


class PresetEditor(QDialog):
    def __init__(self, parent: QWidget, preset: ScanPreset | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Edit scan preset" if preset else "New scan preset"))
        self.resize(690, 540)
        self.name = QLineEdit(preset.name if preset else "")
        self.name.setMaxLength(scan_presets.MAX_NAME)
        options = QHBoxLayout()
        self.platforms: dict[str, QCheckBox] = {}
        for system in scan_presets.PLATFORMS:
            box = QCheckBox(SYSTEM_LABELS[system])
            box.setChecked(preset is not None and system in preset.platforms)
            self.platforms[system] = box
            options.addWidget(box)
        options.addStretch()
        form = QFormLayout()
        form.addRow(tr("Preset name"), self.name)
        form.addRow(tr("Offer on these systems"), options)
        scroll, self.detectors, _ = detector_controls(checked=False)
        if preset:
            for name in preset.detectors:
                if name in self.detectors:
                    self.detectors[name].setChecked(True)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(_plain(tr("Leave systems unchecked to offer this preset on every system.")))
        layout.addWidget(scroll, 1)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

    def value(self) -> ScanPreset:
        return ScanPreset(self.name.text(), tuple(name for name, box in self.detectors.items() if box.isChecked()),
                          tuple(name for name, box in self.platforms.items() if box.isChecked()))


class PresetsDialog(QDialog):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Scan presets"))
        self.resize(690, 480)
        self.records = scan_presets.load()
        self.membership = QComboBox()
        self.membership.addItem(tr("All scan presets"), "")
        for name in detector_help():
            caption = stage_label(name)
            self.membership.addItem(f"{caption} ({name})" if caption != name else name, name)
        self.list = QListWidget()
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.add = QPushButton(tr("New scan preset"))
        self.edit = QPushButton(tr("Edit scan preset"))
        self.copy = QPushButton(tr("Copy built-in preset…"))
        self.remove = QPushButton(tr("Remove scan preset"))
        row = QHBoxLayout()
        for button in (self.add, self.edit, self.copy, self.remove):
            row.addWidget(button)
        row.addStretch()
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(_plain(tr("Find presets using a detector")))
        layout.addWidget(self.membership)
        layout.addWidget(self.list, 1)
        layout.addWidget(self.details, 1)
        layout.addLayout(row)
        layout.addWidget(close)
        self.add.clicked.connect(lambda: self._edit())
        self.edit.clicked.connect(lambda: self._edit(self._selected()))
        self.copy.clicked.connect(self._copy)
        self.list.itemDoubleClicked.connect(lambda _item: self._open_selected())
        self.remove.clicked.connect(self._remove)
        self.membership.currentIndexChanged.connect(lambda _: self._show())
        self.list.currentItemChanged.connect(lambda *_: self._show_details())
        self._show()

    def _selected(self) -> ScanPreset | None:
        item = self.list.currentItem()
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _show(self, selected: str = "") -> None:
        membership = self.membership.currentData()
        self.list.clear()
        for preset in [*scan_presets.builtin_presets(catalog_view=True), *self.records]:
            if membership and membership not in preset.detectors:
                continue
            item = QListWidgetItem(scan_presets.display_name(preset))
            item.setData(Qt.ItemDataRole.UserRole, preset)
            self.list.addItem(item)
            if type(preset) is ScanPreset and preset.name == selected:
                self.list.setCurrentItem(item)
        if self.list.currentItem() is None and self.list.count():
            self.list.setCurrentRow(0)
        self._show_details()

    def _show_details(self) -> None:
        preset = self._selected()
        builtin = isinstance(preset, scan_presets.BuiltinScanPreset)
        self.edit.setEnabled(preset is not None and not builtin)
        self.remove.setEnabled(preset is not None and not builtin)
        self.copy.setEnabled(builtin)
        if preset is None:
            self.details.clear()
            return
        systems = ", ".join(SYSTEM_LABELS[p] for p in preset.platforms) or tr("All systems")
        groups: dict[str, list[str]] = {}
        for name in preset.detectors:
            groups.setdefault(detector_group(name), []).append(stage_label(name))
        header = f"{tr('Offer on these systems')}: {systems}"
        if builtin:
            header += "\n" + tr("Built-in presets skip stages outside the volume's profile.")
        self.details.setPlainText(header + "\n\n" + "\n".join(
            f"{tr(label)}: {', '.join(groups[key])}" for key, label in GROUP_LABELS.items() if key in groups))

    def _commit(self, records: list[ScanPreset], selected: str = "") -> bool:
        try:
            records = scan_presets.validated(records)
            scan_presets.save(records)
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, tr("Scan presets"), tr(str(exc)))
            return False
        self.records = records
        self._show(selected.strip())
        return True

    def _copy(self) -> None:
        preset = self._selected()
        if isinstance(preset, scan_presets.BuiltinScanPreset):
            copy = ScanPreset(tr("{name} copy").format(name=preset.name), preset.detectors, preset.platforms)
            self._edit(template=copy)

    def _open_selected(self) -> None:
        preset = self._selected()
        if isinstance(preset, scan_presets.BuiltinScanPreset):
            self._copy()
        elif preset is not None:
            self._edit(preset)

    def _edit(self, old: ScanPreset | None = None, *, template: ScanPreset | None = None) -> None:
        if isinstance(old, scan_presets.BuiltinScanPreset):
            return
        editor = PresetEditor(self, old or template)
        editor.setWindowTitle(tr("Edit scan preset" if old else "New scan preset"))
        if not old and not template and (name := self.membership.currentData()) in editor.detectors:
            editor.detectors[name].setChecked(True)

        def save() -> None:
            preset = editor.value()
            records = list(self.records)
            if old is None:
                records.append(preset)
            else:
                records[records.index(old)] = preset
            if self._commit(records, preset.name):
                editor.accept()

        editor.buttons.accepted.connect(save)
        try:
            editor.exec()
        finally:
            editor.deleteLater()

    def _remove(self) -> None:
        preset = self._selected()
        if preset is None or isinstance(preset, scan_presets.BuiltinScanPreset):
            return
        answer = QMessageBox.question(self, tr("Remove scan preset"), tr("Remove the selected scan preset?"),
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                      QMessageBox.StandardButton.No)
        if answer == QMessageBox.StandardButton.Yes:
            self._commit([item for item in self.records if item != preset])


def show(parent: QWidget) -> None:
    dialog = PresetsDialog(parent)
    try:
        dialog.exec()
    finally:
        dialog.deleteLater()
