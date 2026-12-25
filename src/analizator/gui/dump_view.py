# FILE: src/analizator/gui/dump_view.py
"""Paged hex / ASCII view of one evidence file (T-062a).

Shows `rows` lines of 16 bytes at a time: by default as many as fit the visible height, or a fixed
number picked in the spin box. The scroll bar on the right walks the whole file; bytes come from the
sandboxed worker in chunks (FileBytes keeps one chunk), so scrolling does not start a worker per step.
"""
from collections.abc import Callable

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QScrollBar,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.i18n import tr
from analizator.gui.model import hexdump

ROW = 16
FIRST_CHUNK = 64 << 10  # first read for a newly selected file
CHUNK = 1 << 20  # reads while scrolling (Session.preview caps a read at 1 MiB)
MAX_ROWS = 4096
WHEEL_ROWS = 3


def viewer() -> QPlainTextEdit:
    view = QPlainTextEdit()
    view.setReadOnly(True)
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
    view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    return view


def plain(text: str = "") -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


def ascii_dump(data: bytes, base: int = 0, width: int = ROW) -> str:
    """The ASCII column of hexdump with offsets: printable bytes as they are, the rest as '.'."""
    lines = []
    for i in range(0, len(data), width):
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[i : i + width])
        lines.append(f"{base + i:08x}  {text}")
    return "\n".join(lines)


def parse_offset(text: str) -> int | None:
    """'0x1f0', '1f0h' or '496' -> byte offset; None if not a number."""
    s = text.strip().lower().replace("_", "")
    try:
        if s.startswith("0x"):
            return int(s[2:], 16)
        if s.endswith("h"):
            return int(s[:-1], 16)
        return int(s, 10)
    except ValueError:
        return None


class FileBytes:
    """Read-through cache of one file: reader(offset, size) -> bytes, at most one chunk kept."""

    def __init__(self, reader: Callable[[int, int], bytes], size: int) -> None:
        self.reader = reader
        self.start, self.data = 0, reader(0, FIRST_CHUNK)
        # a short first read is the whole file; a stat size larger than that is trusted
        self.size = len(self.data) if len(self.data) < FIRST_CHUNK else max(size, len(self.data))

    def head(self, n: int) -> bytes:
        return self.data[:n]

    def read(self, offset: int, n: int) -> bytes:
        end = min(offset + n, self.size)
        if offset >= end:
            return b""
        if not (self.start <= offset and end <= self.start + len(self.data)):
            start = max(0, offset - CHUNK // 4) // ROW * ROW
            self.start, self.data = start, self.reader(start, max(CHUNK, end - start))
        return self.data[offset - self.start : end - self.start]


class DumpView(QWidget):
    """mode "hex" (offset, bytes, ASCII) or "ascii" (offset, ASCII column only)."""

    def __init__(self, mode: str = "hex", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.mode = mode
        self.src: FileBytes | None = None
        self._row = 0
        self._stride = 1
        self.text = viewer()
        self.bar = QScrollBar(Qt.Orientation.Vertical)
        self.rows = QSpinBox()
        self.rows.setRange(0, MAX_ROWS)
        self.rows.setSpecialValueText(tr("Fit window"))
        self.rows.setToolTip(tr("Rows shown at once; 0 = as many as fit the window"))
        self.goto = QLineEdit()
        self.goto.setPlaceholderText(tr("Go to offset"))
        self.goto.setToolTip(tr("Byte offset: 0x1f0, 1f0h or 496; Enter jumps there"))
        self.goto.setMaximumWidth(200)
        self.where = plain()
        self.controls = QWidget()  # TextPane moves this bar into its own row
        top = QHBoxLayout(self.controls)
        top.setContentsMargins(0, 0, 0, 0)
        for w in (plain(tr("Rows:")), self.rows, self.goto, self.where):
            top.addWidget(w)
        top.addStretch(1)
        body = QHBoxLayout()
        body.addWidget(self.text, 1)
        body.addWidget(self.bar)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.controls)
        lay.addLayout(body, 1)
        self.rows.valueChanged.connect(lambda _v: self.refresh())
        self.bar.valueChanged.connect(self._bar_changed)
        self.goto.returnPressed.connect(self._goto)
        self.text.viewport().installEventFilter(self)
        self.text.installEventFilter(self)

    def toPlainText(self) -> str:  # noqa: N802 (same name as QPlainTextEdit)
        return self.text.toPlainText()

    def clear(self, message: str = "") -> None:
        self.src = None
        self._row = 0
        self.bar.setRange(0, 0)
        self.where.clear()
        self.text.setPlainText(message)

    def set_source(self, src: FileBytes | None) -> None:
        self.src = src
        self._row = 0
        self.bar.blockSignals(True)
        self.bar.setValue(0)
        self.bar.blockSignals(False)
        self.refresh()

    def visible_rows(self) -> int:
        if self.rows.value():
            return self.rows.value()
        margin = 2 * int(self.text.document().documentMargin()) + 4
        return max(1, (self.text.viewport().height() - margin) // max(1, self.text.fontMetrics().lineSpacing()))

    def refresh(self) -> None:
        if self.src is None:
            return
        rows = self.visible_rows()
        last_row = self._last_row()
        # Qt scrollbars take signed 32-bit positions; file offsets do not.
        int_max = (1 << 31) - 1
        self._stride = max(1, -(-last_row // int_max))
        self._row = max(0, min(self._row, last_row))
        maximum = -(-last_row // self._stride)
        self.bar.blockSignals(True)
        self.bar.setRange(0, maximum)
        self.bar.setPageStep(max(1, -(-rows // self._stride)))
        self.bar.setValue(maximum if self._row == last_row else self._row // self._stride)
        self.bar.blockSignals(False)
        offset = self._row * ROW
        try:
            data = self.src.read(offset, rows * ROW)
        except (OSError, ValueError, RuntimeError) as exc:
            self.text.setPlainText(str(exc))
            return
        self.text.setPlainText(hexdump(data, offset) if self.mode == "hex" else ascii_dump(data, offset))
        last = offset + len(data)
        self.where.setText(f"0x{offset:x}-0x{max(offset, last - 1):x} / {self.src.size:,} B")

    def _last_row(self) -> int:
        return max(0, -(-self.src.size // ROW) - self.visible_rows()) if self.src else 0

    def _bar_changed(self, value: int) -> None:
        self._row = value * self._stride
        self.refresh()

    def scroll_rows(self, delta: int) -> None:
        self._row += delta
        self.refresh()

    def _goto(self) -> None:
        off = parse_offset(self.goto.text())
        if off is not None and self.src is not None:
            self._row = min(off, max(0, self.src.size - 1)) // ROW
            self.refresh()

    def resizeEvent(self, event) -> None:  # noqa: N802 (Qt override)
        super().resizeEvent(event)
        if not self.rows.value():
            self.refresh()

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802 (Qt override)
        """Wheel and Page Up/Down move through the file when every loaded row is already visible."""
        if self.text.verticalScrollBar().maximum() > 0:
            return False
        if event.type() == QEvent.Type.Wheel and obj is self.text.viewport():
            dy = event.angleDelta().y()  # type: ignore[attr-defined]
            self.scroll_rows(-WHEEL_ROWS if dy > 0 else WHEEL_ROWS if dy < 0 else 0)
            return True
        if event.type() == QEvent.Type.KeyPress and obj is self.text:
            step = {Qt.Key.Key_PageDown: 1, Qt.Key.Key_PageUp: -1}.get(event.key())  # type: ignore[attr-defined]
            if step:
                self.scroll_rows(step * self.visible_rows())
                return True
        return False
