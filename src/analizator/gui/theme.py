# FILE: src/analizator/gui/theme.py
"""Light / dark look with readable contrast on every OS (T-040g).

The Fusion style draws the same on macOS, Windows and Linux, so the palette below decides every
colour: the native Windows style ignores parts of a dark palette and leaves grey-on-black text.
"system" follows the OS colour scheme (Qt 6.5+). Nothing here touches evidence.
"""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

from analizator.gui.theme_style import style_sheet

MODES = ("system", "light", "dark")
MIN_POINT_SIZE = 10

_R = QPalette.ColorRole
_G = QPalette.ColorGroup
# role -> (light, dark); contrast of text on its background is >= 7:1 in both
COLORS = {
    _R.Window: ("#eceef2", "#1f2125"),
    _R.WindowText: ("#111827", "#f2f3f5"),
    _R.Base: ("#ffffff", "#2c2f35"),
    _R.AlternateBase: ("#eef2f7", "#353940"),
    _R.Text: ("#111827", "#f2f3f5"),
    _R.Button: ("#e5e7eb", "#383a40"),
    _R.ButtonText: ("#111827", "#f2f3f5"),
    _R.Highlight: ("#2563eb", "#2563eb"),
    _R.HighlightedText: ("#ffffff", "#ffffff"),
    _R.ToolTipBase: ("#111827", "#f2f3f5"),
    _R.ToolTipText: ("#f9fafb", "#111827"),
    _R.PlaceholderText: ("#6b7280", "#a1a1aa"),
    _R.Link: ("#1d4ed8", "#93c5fd"),
    _R.Mid: ("#d1d5db", "#4b4d55"),
    _R.Dark: ("#9ca3af", "#111214"),
    _R.Light: ("#ffffff", "#4e5058"),
}
# disabled text stays readable (>= 3:1), unlike the near-invisible default
DISABLED = {_R.WindowText: ("#6b7280", "#8b8d94"), _R.Text: ("#6b7280", "#8b8d94"),
            _R.ButtonText: ("#6b7280", "#8b8d94")}

def is_dark(app: QApplication, mode: str) -> bool:
    if mode in ("light", "dark"):
        return mode == "dark"
    return app.styleHints().colorScheme() == Qt.ColorScheme.Dark


def palette(dark: bool) -> QPalette:
    pal = QPalette()
    i = 1 if dark else 0
    for role, colors in COLORS.items():
        pal.setColor(role, QColor(colors[i]))
    for role, colors in DISABLED.items():
        pal.setColor(_G.Disabled, role, QColor(colors[i]))
    pal.setColor(_R.Midlight, QColor("#d7dbe2" if not dark else "#43454c"))
    return pal


def apply(app: QApplication, mode: str = "system") -> bool:
    """Fusion + palette + spacing; returns True when the dark palette was chosen."""
    mode = mode if mode in MODES else "system"
    dark = is_dark(app, mode)
    app.setStyle("Fusion")
    app.setPalette(palette(dark))
    font = QFont(app.font())
    size = max(font.pointSize(), MIN_POINT_SIZE)
    font.setPointSize(size)
    app.setFont(font)
    app.setStyleSheet(style_sheet(dark, size))
    app.setProperty("analizator_dark", dark)
    return dark
