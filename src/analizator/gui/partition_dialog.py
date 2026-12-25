"""Explicit partition choice for opening another view of a registered disk image."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QListWidget,
    QListWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.contracts.types import Partition
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.gui.model import partition_label


class PartitionDialog(QDialog):
    def __init__(self, parent: QWidget, name: str, partitions: tuple[Partition, ...], current: int | None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Open a partition from this image"))
        self.setMinimumWidth(440)
        layout = QVBoxLayout(self)
        layout.addWidget(label(printable(name)))
        layout.addWidget(label(tr("This image is already in the case. Choose which partition to open.")))
        self.parts = QListWidget()
        for part in partitions:
            title = partition_label(part)
            if part.index == current:
                title += " · " + tr("Currently open")
            item = QListWidgetItem(title)
            item.setData(Qt.ItemDataRole.UserRole, part.index)
            self.parts.addItem(item)
        self.parts.setCurrentRow(-1)
        layout.addWidget(self.parts)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Open | QDialogButtonBox.StandardButton.Cancel)
        self.open_button = buttons.button(QDialogButtonBox.StandardButton.Open)
        self.open_button.setText(tr("Open partition"))
        self.open_button.setEnabled(False)
        self.parts.currentItemChanged.connect(lambda item, _old: self.open_button.setEnabled(item is not None))
        self.parts.itemDoubleClicked.connect(lambda _item: self.accept())
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def partition(self) -> int | None:
        item = self.parts.currentItem()
        return item.data(Qt.ItemDataRole.UserRole) if item else None
