# FILE: src/analizator/gui/theme_style.py
"""Style sheet for gui/theme.py (T-040g/h): layered surfaces so panes never blend together.

Each layer differs from the one under it (dark: about 1.3:1 or more), and every pane, table and
splitter has a visible border: chrome (menu, toolbar, status) < panel (side panel, tab pane) <
base (tables, editors) < header, with dialogs between panel and base.
"""

# name -> (light, dark)
SURFACES = {
    "chrome": ("#d6dbe3", "#111214"),
    "panel": ("#eceef2", "#1f2125"),
    "dialog": ("#f8f9fb", "#26282d"),
    "base": ("#ffffff", "#2c2f35"),
    "alt": ("#eef2f7", "#353940"),
    "header": ("#dde2ea", "#3d424b"),
    "tab": ("#cdd3dd", "#24272c"),
    "border": ("#98a1b0", "#565c68"),
    "hover": ("#cdd5e1", "#3a3f48"),
    "outline": ("#6b7280", "#a1a1aa"),
    "accent": ("#2563eb", "#2563eb"),
    "focus": ("#2563eb", "#60a5fa"),
    "error": ("#b91c1c", "#f87171"),
}

STYLE = """
QMainWindow, QMenuBar, QToolBar, QStatusBar { background: %(chrome)s; }
QMenuBar { border-bottom: 1px solid %(border)s; }
QMenu { background: %(dialog)s; border: 1px solid %(border)s; }
QMenu::item { padding: 6px 24px 6px 12px; }
QMenu::item:selected { background: %(accent)s; color: #ffffff; }
QToolBar { spacing: 4px; padding: 4px 6px; border: none; border-bottom: 1px solid %(border)s; }
QToolBar QToolButton { padding: 5px 9px; border-radius: 6px; }
QToolBar QToolButton:hover { background: %(hover)s; }
QStatusBar { border-top: 1px solid %(border)s; }
QStatusBar QLabel { padding: 2px 8px; }
QDialog, QWizard, QMessageBox { background: %(dialog)s; }
QWidget#panel { background: %(panel)s; border: 1px solid %(border)s; }
QDockWidget::title { background: %(header)s; padding: 8px; border: 1px solid %(border)s;
    border-bottom: 2px solid %(accent)s; }
QWidget#caseDockTitle { background: %(header)s; border-bottom: 1px solid %(border)s; }
QWidget#caseDockTitle QLabel { border: none; }
QTabWidget::pane { background: %(panel)s; border: 1px solid %(border)s; top: -1px; }
QTabBar::tab { background: %(tab)s; padding: 7px 16px; border: 1px solid %(border)s; border-bottom: none;
    margin-right: 2px; border-top-left-radius: 4px; border-top-right-radius: 4px; }
QTabBar::tab:hover { background: %(hover)s; }
QTabWidget#workspaceTabs::pane { border: none; border-top: 1px solid %(border)s; }
QTabWidget#workspaceTabs QTabBar::tab { background: %(chrome)s; padding: 8px 11px;
    border: none; border-bottom: 3px solid transparent; margin-right: 1px; border-radius: 0; }
QTabWidget#workspaceTabs QTabBar::tab:hover { background: %(hover)s; }
QTabWidget#workspaceTabs QTabBar::tab:selected { background: %(panel)s;
    border-bottom: 3px solid %(accent)s; font-weight: bold; }
QFrame[role="start-option"] { background: %(panel)s; border: 1px solid %(border)s; border-radius: 6px; }
QToolBar QToolButton[role="primary"] { background: %(panel)s; font-weight: bold;
    border: 1px solid %(border)s; }
QToolBar QToolButton[role="primary"]:hover { background: %(hover)s; }
QTabBar::tab:selected { background: %(panel)s; border-top: 3px solid %(accent)s; font-weight: bold; }
QTreeView, QTableView, QListView, QPlainTextEdit, QTextEdit { background: %(base)s;
    alternate-background-color: %(alt)s; border: 1px solid %(border)s;
    selection-background-color: %(accent)s; selection-color: #ffffff; }
QTreeView:focus, QTableView:focus, QListView:focus, QPlainTextEdit:focus,
QLineEdit:focus { border: 1px solid %(focus)s; }
QHeaderView::section { background: %(header)s; padding: 5px 8px; font-weight: bold; border: none;
    border-right: 1px solid %(border)s; border-bottom: 1px solid %(border)s; }
QTreeWidget#fileBrowserTree::item { padding: 3px 4px; }
QTreeWidget#fileBrowserTree QHeaderView::section { border-right: none; }
QSplitter::handle { background: %(border)s; }
QSplitter::handle:horizontal { width: 3px; }
QSplitter::handle:vertical { height: 3px; }
QMainWindow::separator { background: %(border)s; width: 3px; height: 3px; }
QFrame[frameShape="4"], QFrame[frameShape="5"] { color: %(border)s; }
QLabel[role="heading"] { font-weight: bold; font-size: %(heading)dpt; }
QLabel[role="muted"] { color: palette(placeholder-text); }
QLabel[role="empty-title"] { font-size: %(title)dpt; font-weight: bold; }
QLabel[role="error"] { color: %(error)s; }
QPushButton { padding: 5px 14px; }
QPushButton[role="primary"] { padding: 8px 18px; font-weight: bold; }
QComboBox, QSpinBox { padding: 4px 6px; }
QLineEdit { padding: 4px 6px; background: %(base)s; border: 1px solid %(border)s; border-radius: 3px; }
QRadioButton, QCheckBox { spacing: 8px; }
QRadioButton::indicator, QCheckBox::indicator { width: 14px; height: 14px; background: %(base)s;
    border: 2px solid %(outline)s; }
QRadioButton::indicator { border-radius: 9px; }
QCheckBox::indicator { border-radius: 4px; }
QRadioButton::indicator:checked { border-color: %(accent)s; background: qradialgradient(cx: 0.5, cy: 0.5,
    radius: 0.5, fx: 0.5, fy: 0.5, stop: 0 %(accent)s, stop: 0.55 %(accent)s, stop: 0.65 %(base)s); }
QCheckBox::indicator:checked { border-color: %(accent)s; background: %(accent)s; }
QRadioButton::indicator:disabled, QCheckBox::indicator:disabled { border-color: palette(mid); }
"""


def style_sheet(dark: bool, size: int) -> str:
    values: dict[str, object] = {k: v[1 if dark else 0] for k, v in SURFACES.items()}
    values.update(heading=size + 1, title=size + 5)
    return STYLE % values
