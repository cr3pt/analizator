# FILE: src/analizator/gui/theme.py
"""Light / dark look with readable contrast on every OS (T-040g).

The Fusion style draws the same on macOS, Windows and Linux, so the palette below decides every
colour: the native Windows style ignores parts of a dark palette and leaves grey-on-black text.
"system" follows the OS colour scheme (Qt 6.5+). Nothing here touches evidence.
"""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

MODES = ("system", "light", "dark")
MIN_POINT_SIZE = 10

_R = QPalette.ColorRole
_G = QPalette.ColorGroup
# role -> (light, dark); contrast of text on its background is >= 7:1 in both
COLORS = {
    _R.Window: ("#f3f4f6", "#1e1f22"),
    _R.WindowText: ("#111827", "#f2f3f5"),
    _R.Base: ("#ffffff", "#2b2d31"),
    _R.AlternateBase: ("#f1f5f9", "#313338"),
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

STYLE = """
QToolBar { spacing: 4px; padding: 4px 6px; border: none; }
QToolBar QToolButton { padding: 5px 9px; border-radius: 6px; }
QToolBar QToolButton:hover { background: palette(midlight); }
QTabBar::tab { padding: 7px 16px; }
QDockWidget::title { padding: 8px; font-weight: bold; }
QHeaderView::section { padding: 5px 8px; font-weight: bold; }
QStatusBar QLabel { padding: 2px 8px; }
QLabel[role="heading"] { font-weight: bold; font-size: %(heading)dpt; }
QLabel[role="muted"] { color: palette(placeholder-text); }
QLabel[role="empty-title"] { font-size: %(title)dpt; font-weight: bold; }
QLabel[role="error"] { color: %(error)s; }
QPushButton { padding: 5px 14px; }
QPushButton[role="primary"] { padding: 8px 18px; font-weight: bold; }
QLineEdit, QComboBox, QSpinBox { padding: 4px 6px; }
QRadioButton, QCheckBox { spacing: 8px; }
QRadioButton::indicator, QCheckBox::indicator { width: 14px; height: 14px; background: palette(base);
    border: 2px solid %(outline)s; }
QRadioButton::indicator { border-radius: 9px; }
QCheckBox::indicator { border-radius: 4px; }
QRadioButton::indicator:checked { border-color: %(accent)s; background: qradialgradient(cx: 0.5, cy: 0.5,
    radius: 0.5, fx: 0.5, fy: 0.5, stop: 0 %(accent)s, stop: 0.55 %(accent)s, stop: 0.65 palette(base)); }
QCheckBox::indicator:checked { border-color: %(accent)s; background: %(accent)s; }
QRadioButton::indicator:disabled, QCheckBox::indicator:disabled { border-color: palette(mid); }
"""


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
    app.setStyleSheet(STYLE % {"heading": size + 1, "title": size + 5, "error": "#f87171" if dark else "#b91c1c",
                               "outline": "#a1a1aa" if dark else "#6b7280",
                               "accent": COLORS[_R.Highlight][1 if dark else 0]})
    app.setProperty("analizator_dark", dark)
    return dark
