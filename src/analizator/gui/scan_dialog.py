# FILE: src/analizator/gui/scan_dialog.py
"""Scan options: detector check boxes (from the CLI's --no-<name> options), hash DB, YARA (T-040b), ClamAV (T-046)."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.dialogs import pick_dir, pick_open
from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.gui.rules_model import installed_scan_defaults
from analizator.gui.scan_options import ScanOptions
from analizator.rules.clamav import SYSTEM
from analizator.rules.installed import KEYWORD
from analizator.scan_scope import GROUP_LABELS, Scope, detector_group, outside_profile

COLUMNS = 3


class ScanDialog(QDialog):
    def __init__(self, parent: QWidget | None, target_label: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Scan"))
        info = QLabel(f"{tr('Scan')}: {target_label}")
        info.setTextFormat(Qt.TextFormat.PlainText)
        self.boxes: dict[str, QCheckBox] = {}
        self.scope: Scope | None = None
        self.outside: frozenset[str] = frozenset()
        self.other_systems = QCheckBox(tr("Show stages outside this volume's profile"))
        self.other_systems.hide()
        self.scope_summary = QLabel()
        self.scope_summary.setTextFormat(Qt.TextFormat.PlainText)
        self.scope_summary.setWordWrap(True)
        self.scope_summary.hide()
        self.other_systems.toggled.connect(self._show_profile)
        self.groups: dict[str, QGroupBox] = {}
        scope_pane = QWidget()
        group_list = QVBoxLayout(scope_pane)
        group_list.setContentsMargins(0, 0, 4, 0)
        help_by_detector = detector_help()
        for family, label in GROUP_LABELS.items():
            box_group = QGroupBox(tr(label))
            self.groups[family] = box_group
            grid = QGridLayout(box_group)
            names = [name for name in help_by_detector if detector_group(name) == family]
            for i, name in enumerate(names):
                box = QCheckBox(name)
                box.setChecked(True)
                box.setToolTip(help_by_detector[name] or name)
                self.boxes[name] = box
                grid.addWidget(box, i // COLUMNS, i % COLUMNS)
            box_group.setVisible(bool(names))
            group_list.addWidget(box_group)
        # Keep detector flags in the original CLI order, independent of presentation.
        self.boxes = {name: self.boxes[name] for name in help_by_detector}
        group_list.addStretch()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(scope_pane)
        scroll.setMinimumHeight(190)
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
        self.preliminary.setToolTip(tr("Check the hash database first. Scan unrecognized files before recognized files."))
        self.hashdb.textChanged.connect(lambda text: self.preliminary.setEnabled(bool(text.strip())))
        self.preliminary.setEnabled(bool(self.hashdb_path()))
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
        lay.addLayout(toggles)
        lay.addWidget(self.scope_summary)
        lay.addWidget(self.other_systems)
        lay.addWidget(scroll, 1)
        for row in (hash_row, yara_row, clam_row):
            lay.addWidget(row)
        lay.addWidget(self.preliminary)
        lay.addWidget(buttons)

    def configure_scope(self, scope: Scope | None, *, preserve: bool = False) -> None:
        self.scope = scope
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
                           self.clamav_db(), self.preliminary_mode())

    def restore_options(self, options: ScanOptions) -> None:
        for name, box in self.boxes.items():
            box.setChecked(name not in options.disabled)
        self.hashdb.setText(options.hashdb or "")
        self.yara.setText(options.yara or "")
        self.clamav.setText(options.clamav or "")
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
