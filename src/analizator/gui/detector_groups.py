"""One themed set of checkboxes for scan selection and preset editing."""
from PySide6.QtWidgets import QCheckBox, QGridLayout, QGroupBox, QScrollArea, QVBoxLayout, QWidget

from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.scan_scope import GROUP_LABELS, detector_group


def detector_controls(*, checked: bool = True) -> tuple[QScrollArea, dict[str, QCheckBox], dict[str, QGroupBox]]:
    boxes: dict[str, QCheckBox] = {}
    groups: dict[str, QGroupBox] = {}
    pane = QWidget()
    group_list = QVBoxLayout(pane)
    group_list.setContentsMargins(0, 0, 4, 0)
    help_by_detector = detector_help()
    for family, label in GROUP_LABELS.items():
        group = QGroupBox(tr(label))
        groups[family] = group
        grid = QGridLayout(group)
        names = [name for name in help_by_detector if detector_group(name) == family]
        for i, name in enumerate(names):
            box = QCheckBox(name)
            box.setChecked(checked)
            box.setToolTip(help_by_detector[name] or name)
            boxes[name] = box
            grid.addWidget(box, i // 3, i % 3)
        group.setVisible(bool(names))
        group_list.addWidget(group)
    group_list.addStretch()
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setWidget(pane)
    scroll.setMinimumHeight(190)
    # Keep detector flags in CLI order instead of changing checkpoint identity with the layout.
    return scroll, {name: boxes[name] for name in help_by_detector}, groups
