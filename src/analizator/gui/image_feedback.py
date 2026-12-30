"""Scan RAM status."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QProgressBar, QVBoxLayout, QWidget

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
