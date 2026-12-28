"""Separate sort and filter hit targets for finding column headers."""
from collections.abc import Callable

from PySide6.QtCore import QRect, QSize, Qt, Signal
from PySide6.QtGui import QMouseEvent, QPainter
from PySide6.QtWidgets import QHeaderView, QStyle, QStyleOptionHeader, QTableView


class FindingHeader(QHeaderView):
    filter_clicked = Signal(int)
    _FILTER_WIDTH = 24
    _GRIP_WIDTH = 4

    def __init__(self, view: QTableView, filterable: Callable[[int], bool]) -> None:
        super().__init__(Qt.Orientation.Horizontal, view)
        self._filterable = filterable
        self._pressed_filter = -1
        self.setSectionsClickable(True)

    def _button(self, section: QRect) -> QRect:
        width = min(self._FILTER_WIDTH, max(0, section.width() // 2))
        return QRect(section.right() - self._GRIP_WIDTH - width + 1, section.y(), width, section.height())

    def filter_rect(self, column: int) -> QRect:
        return self._button(QRect(self.sectionViewportPosition(column), 0,
                                  self.sectionSize(column), self.height()))

    def sectionSizeFromContents(self, logicalIndex: int) -> QSize:  # noqa: N802
        size = super().sectionSizeFromContents(logicalIndex)
        if self._filterable(logicalIndex):
            size.setWidth(size.width() + self._FILTER_WIDTH + self._GRIP_WIDTH)
        return size

    def paintSection(self, painter: QPainter, rect: QRect, logicalIndex: int) -> None:  # noqa: N802
        if not self._filterable(logicalIndex):
            super().paintSection(painter, rect, logicalIndex)
            return
        painter.save()
        opt = QStyleOptionHeader()
        self.initStyleOption(opt)
        self.initStyleOptionForIndex(opt, logicalIndex)
        opt.rect = rect
        style = self.style()
        style.drawControl(QStyle.ControlElement.CE_HeaderSection, opt, painter, self)
        button = self._button(rect)
        text, _, marker = opt.text.rpartition(" ")
        if marker in {"▼", "✓"}:
            opt.text = text
        label = QRect(rect)
        label.setRight(button.left() - 1)
        opt.rect = label
        opt.text = self.fontMetrics().elidedText(opt.text, Qt.TextElideMode.ElideRight, max(0, label.width() - 8))
        style.drawControl(QStyle.ControlElement.CE_HeaderLabel, opt, painter, self)
        opt.rect = button
        opt.text = "✓" if marker == "✓" else "▼"
        opt.textAlignment = Qt.AlignmentFlag.AlignCenter
        style.drawControl(QStyle.ControlElement.CE_HeaderLabel, opt, painter, self)
        painter.restore()

    def _filter_at(self, event: QMouseEvent) -> int:
        point = event.position().toPoint()
        column = self.logicalIndexAt(point)
        return column if column >= 0 and self._filterable(column) and self.filter_rect(column).contains(point) else -1

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self._pressed_filter = self._filter_at(event)
            if self._pressed_filter >= 0:
                event.accept()
                return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton and self._pressed_filter >= 0:
            previous, self._pressed_filter = self._pressed_filter, -1
            if self._filter_at(event) == previous:
                self.filter_clicked.emit(previous)
            event.accept()
            return
        super().mouseReleaseEvent(event)
