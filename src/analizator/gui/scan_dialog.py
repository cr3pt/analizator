# FILE: src/analizator/gui/scan_dialog.py
"""Scan options: detector check boxes (from the CLI's --no-<name> options), hash DB, YARA (T-040b), ClamAV (T-046)."""
from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from analizator.gui import scan_presets
from analizator.gui.detector_groups import detector_controls
from analizator.gui.dialogs import pick_dir, pick_open
from analizator.gui.i18n import tr
from analizator.gui.rules_model import installed_scan_defaults
from analizator.gui.scan_options import ScanOptions
from analizator.rules.clamav import SYSTEM
from analizator.rules.installed import KEYWORD
from analizator.scan_scope import Scope, detector_group, outside_profile


class ScanDialog(QDialog):
    def __init__(self, parent: QWidget | None, target_label: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Scan"))
        info = QLabel(f"{tr('Scan')}: {target_label}")
        info.setTextFormat(Qt.TextFormat.PlainText)
        self.scope: Scope | None = None
        self.outside: frozenset[str] = frozenset()
        self.other_systems = QCheckBox(tr("Show stages outside this volume's profile"))
        self.other_systems.hide()
        self.scope_summary = QLabel()
        self.scope_summary.setTextFormat(Qt.TextFormat.PlainText)
        self.scope_summary.setWordWrap(True)
        self.scope_summary.hide()
        self.other_systems.toggled.connect(self._show_profile)
        scroll, self.boxes, self.groups = detector_controls()
        self.preset_choice = QComboBox()
        self.preset_choice.activated.connect(self._choose_preset)
        self._applying_preset = False
        for box in self.boxes.values():
            box.toggled.connect(self._clear_preset)
        self.other_systems.toggled.connect(self._clear_preset)
        manage_presets = QPushButton(tr("Manage scan presets…"))
        manage_presets.clicked.connect(self._manage_presets)
        presets = QHBoxLayout()
        presets.addWidget(self.preset_choice, 1)
        presets.addWidget(manage_presets)
        self._refresh_presets()
        self.resize(690, 590)
        toggles = QHBoxLayout()
        for text, state in (("All", True), ("None", False)):
            btn = QPushButton(tr(text))
            btn.clicked.connect(lambda _=False, s=state: self.set_all(s))
            toggles.addWidget(btn)
        toggles.addStretch()
        installed = installed_scan_defaults()
        hash_row, self.hashdb = self._path_row("Hash database (hashdb-import):", False, "hashdb" in installed)
        yara_row, self.yara = self._path_row("YARA rules (file or directory):", True, "yara" in installed)
        clam_row, self.clamav = self._path_row("ClamAV signatures (folder):", True, "clamav" in installed,
                                              allow_file=False)
        if host_clamav():
            host = QPushButton(tr("Host"))
            host.setToolTip(tr("Signatures kept up to date by the host's own freshclam"))
            host.clicked.connect(lambda: self.clamav.setText(SYSTEM))
            row_lay = clam_row.layout()
            assert row_lay is not None
            row_lay.addWidget(host)
        self.preliminary = QCheckBox(tr("Preliminary scan"))
        self.preliminary.setToolTip(tr("Label this as a preliminary scan. With a hash database, both full and preliminary scans analyze unrecognized files before known files."))
        self.hashdb.textChanged.connect(lambda text: self.preliminary.setEnabled(bool(text.strip())))
        self.preliminary.setEnabled(bool(self.hashdb_path()))
        self.defer_known = QCheckBox(tr("Defer known files until after the first NSRL pass"))
        self.defer_known.setChecked(True)
        self.defer_known.setEnabled(bool(self.hashdb_path()))
        self.hashdb.textChanged.connect(lambda text: self.defer_known.setEnabled(bool(text.strip())))
        self.preliminary.toggled.connect(lambda checked: checked and self.defer_known.setChecked(True))
        self.defer_known.toggled.connect(lambda checked: not checked and self.preliminary.setChecked(False))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(info)
        self.previous_options = QLabel(tr("Restored options from the unfinished scan. Changing them may start a new scan."))
        self.previous_options.setTextFormat(Qt.TextFormat.PlainText)
        self.previous_options.setWordWrap(True)
        self.previous_options.hide()
        lay.addWidget(self.previous_options)
        lay.addLayout(presets)
        lay.addLayout(toggles)
        lay.addWidget(self.scope_summary)
        lay.addWidget(self.other_systems)
        lay.addWidget(scroll, 1)
        for row in (hash_row, yara_row, clam_row):
            lay.addWidget(row)
        lay.addWidget(self.preliminary)
        lay.addWidget(self.defer_known)
        lay.addWidget(buttons)

    def _refresh_presets(self) -> None:
        with QSignalBlocker(self.preset_choice):
            self.preset_choice.clear()
            self.preset_choice.addItem(tr("Choose a scan preset"), None)
            for preset in [*scan_presets.builtin_presets(self.scope), *scan_presets.load()]:
                if scan_presets.suitable(preset, self.scope):
                    self.preset_choice.addItem(scan_presets.display_name(preset), preset)
        self.preset_choice.setEnabled(self.preset_choice.count() > 1)

    def _choose_preset(self, index: int) -> None:
        preset = self.preset_choice.itemData(index)
        if not isinstance(preset, scan_presets.ScanPreset):
            return  # placeholder is not an instruction to reset current settings
        selected = set(preset.detectors)
        self._applying_preset = True
        try:
            self.other_systems.setChecked(bool(self.outside & selected))
            for name, box in self.boxes.items():
                box.setChecked(name in selected)
        finally:
            self._applying_preset = False

    def _clear_preset(self, *_args: object) -> None:
        if not self._applying_preset:
            self.preset_choice.setCurrentIndex(0)

    def _manage_presets(self) -> None:
        from analizator.gui.scan_preset_editor import show

        show(self)
        self._refresh_presets()

    def configure_scope(self, scope: Scope | None, *, preserve: bool = False) -> None:
        self.scope = scope
        self._refresh_presets()
        self.outside = outside_profile(scope, self.boxes)
        if not preserve:
            for name in self.outside:
                self.boxes[name].setChecked(False)
        reveal = preserve and any(self.boxes[name].isChecked() for name in self.outside)
        self.other_systems.setChecked(reveal)
        self.other_systems.setVisible(bool(self.outside))
        self.scope_summary.setText(tr("Default profile: {platform} · {filesystem}").format(
            platform={"windows": "Windows", "macos": "macOS", "linux": "Linux"}.get(
                scope.platform, tr("system not identified")), filesystem=scope.fs_type.upper()) if scope else "")
        self.scope_summary.setVisible(scope is not None)
        self._show_profile()

    def _available(self, name: str) -> bool:
        return self.other_systems.isChecked() or name not in self.outside

    def _show_profile(self) -> None:
        present = set()
        for name, box in self.boxes.items():
            visible = self._available(name)
            box.setVisible(visible)
            if visible:
                present.add(detector_group(name))
        for family, box in self.groups.items():
            box.setVisible(family in present)

    def current_options(self) -> ScanOptions:
        return ScanOptions(tuple(self.disabled()), self.hashdb_path(), self.yara_path(),
                           self.clamav_db(), self.preliminary_mode(), hashdb_last=self.hashdb_last())

    def restore_options(self, options: ScanOptions) -> None:
        for name, box in self.boxes.items():
            box.setChecked(name not in options.disabled)
        self.hashdb.setText(options.hashdb or "")
        self.yara.setText(options.yara or "")
        self.clamav.setText(options.clamav or "")
        self.defer_known.setChecked(not options.hashdb_last)
        self.preliminary.setChecked(options.preliminary)
        self.previous_options.show()

    def _path_row(self, label: str, allow_dir: bool, installed: bool, allow_file: bool = True) -> tuple[QWidget, QLineEdit]:
        row = QWidget()
        lay = QHBoxLayout(row)
        lay.setContentsMargins(0, 0, 0, 0)
        lbl = QLabel(tr(label))
        lbl.setTextFormat(Qt.TextFormat.PlainText)
        edit = QLineEdit(KEYWORD if installed else "")
        edit.setClearButtonEnabled(True)
        lay.addWidget(lbl)
        lay.addWidget(edit, 1)
        if allow_file:
            pick = QPushButton(tr("File..."))
            pick.clicked.connect(lambda: edit.setText(pick_open(self, label, start=edit.text()) or edit.text()))
            lay.addWidget(pick)
        if allow_dir:
            pick_d = QPushButton(tr("Folder..."))
            pick_d.clicked.connect(lambda: edit.setText(pick_dir(self, label, edit.text()) or edit.text()))
            lay.addWidget(pick_d)
        if installed:  # content from Analysis > Rules and databases (T-042f)
            inst = QPushButton(tr("Installed"))
            inst.setToolTip(tr("Use the content installed by Rules and databases"))
            inst.clicked.connect(lambda: edit.setText(KEYWORD))
            lay.addWidget(inst)
        return row, edit

    def set_all(self, state: bool) -> None:
        for name, box in self.boxes.items():
            if self._available(name):
                box.setChecked(state)

    def disabled(self) -> list[str]:
        return [n for n, b in self.boxes.items() if not self._available(n) or not b.isChecked()]

    def preliminary_mode(self) -> bool:
        return bool(self.hashdb_path() and self.preliminary.isChecked())

    def hashdb_last(self) -> bool:
        return bool(self.hashdb_path() and not self.defer_known.isChecked())

    def hashdb_path(self) -> str | None:
        return self.hashdb.text().strip() or None

    def yara_path(self) -> str | None:
        return self.yara.text().strip() or None

    def clamav_db(self) -> str | None:
        return self.clamav.text().strip() or None


def host_clamav() -> bool:
    """libclamav and freshclam-maintained signatures present on this host (no worker, no evidence)."""
    from analizator.detect.clamav_lib import ClamAVUnavailable, find_library
    from analizator.rules.clamav import system_db

    try:
        find_library()
        system_db()
    except (ClamAVUnavailable, ValueError):
        return False
    return True
