"""Scan RAM status and navigation within the open evidence tree."""
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QLabel, QMenu, QProgressBar, QVBoxLayout, QWidget

from analizator.gui.i18n import tr


class RamBar(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.caption = QLabel()
        self.caption.setTextFormat(Qt.TextFormat.PlainText)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        layout.addWidget(self.caption)
        layout.addWidget(self.bar)
        self.hide()

    def display(self, event: dict[str, int] | None) -> None:
        self.setVisible(event is not None)
        if event is None:
            return
        used, capacity = event["ram_used"], event["ram_capacity"]
        name = tr("Image in RAM") if capacity == event["ram_size"] else tr("Rolling RAM cache")
        scale, unit = (1 << 30, "GiB") if capacity >= 1 << 30 else (1 << 20, "MiB")
        self.bar.setValue(100 * used // capacity)
        text = f"{name} · {used / scale:.2f} / {capacity / scale:.2f} {unit} · {self.bar.value()}%"
        if event["ram_failures"]:
            text += f" · {tr('Failed block reads')}: {event['ram_failures']}"
        self.caption.setText(text)
        self.bar.setAccessibleName(text)
        self.setToolTip(text)


def connect_path_menu(table: Any, reveal: Callable[[str], bool], error: Callable[[str], None]) -> None:
    def clicked(index: QModelIndex) -> None:
        if not index.isValid() or table.model.columns[index.column()][0] != "path":
            return
        row = table.model.rows[index.row()]
        path = row.get("_source_path") or row.get("path")
        if not isinstance(path, str) or not path:
            return

        def navigate() -> None:
            if not reveal(path):
                error(tr("File unavailable on the open volume."))

        menu = QMenu(table.view)
        menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        menu.addAction(tr("Go to file")).triggered.connect(navigate)
        menu.popup(table.view.viewport().mapToGlobal(table.view.visualRect(index).bottomLeft()))

    table.view.clicked.connect(clicked)
