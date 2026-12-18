# FILE: tests/test_gui_theme.py
"""T-040g: theme, Polish labels, menus/toolbar and the start page (offscreen)."""
import ast
import os
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication

from analizator.gui import i18n, theme
from analizator.gui.i18n_pl import PL

GUI = Path(i18n.__file__).parent


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def _luminance(color) -> float:
    def ch(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * ch(color.redF()) + 0.7152 * ch(color.greenF()) + 0.0722 * ch(color.blueF())


def _contrast(a, b) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("dark", [False, True])
def test_palette_contrast(dark):
    pal = theme.palette(dark)
    r, g = QPalette.ColorRole, QPalette.ColorGroup
    assert _contrast(pal.color(r.Text), pal.color(r.Base)) >= 7
    assert _contrast(pal.color(r.WindowText), pal.color(r.Window)) >= 7
    assert _contrast(pal.color(r.HighlightedText), pal.color(r.Highlight)) >= 4.5
    assert _contrast(pal.color(g.Disabled, r.ButtonText), pal.color(r.Window)) >= 3


def test_apply_sets_fusion_and_readable_font(qapp):
    assert theme.apply(qapp, "dark") is True
    assert qapp.font().pointSize() >= theme.MIN_POINT_SIZE and qapp.property("analizator_dark") is True
    assert theme.apply(qapp, "light") is False
    theme.apply(qapp, "nonsense")  # falls back to the system scheme


def test_language_choice(monkeypatch):
    monkeypatch.delenv("ANALIZATOR_LANG", raising=False)
    assert i18n.choose(None, "pl_PL") == "pl" and i18n.choose(None, "en_US") == "en"
    assert i18n.choose("en", "pl_PL") == "en"
    monkeypatch.setenv("ANALIZATOR_LANG", "pl")
    assert i18n.choose(None, "de_DE") == "pl" and i18n.choose("system", "de_DE") == "pl"


def test_tr_falls_back_to_english():
    try:
        i18n.set_language("pl")
        assert i18n.tr("Open case...") == "Otwórz sprawę..." and i18n.tr("no such label") == "no such label"
        i18n.set_language("en")
        assert i18n.tr("Open case...") == "Open case..." and i18n.tr("START_HINT").startswith("Open evidence")
    finally:
        i18n.set_language("en")


def _literal_labels() -> set[str]:
    """Every string literal passed to tr() in gui/*.py."""
    found = set()
    for path in GUI.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "tr"
                    and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                found.add(node.args[0].value)
    return found


def test_every_label_has_polish_and_keys_exist():
    missing = sorted(k for k in _literal_labels() if k not in PL)
    assert not missing
    assert set(i18n.EN) <= set(PL)


def test_main_window_menus_toolbar_and_start_page(qapp, monkeypatch, tmp_path):
    from PySide6.QtWidgets import QToolBar

    from analizator.gui import actions
    from analizator.gui.app import MainWindow

    try:
        i18n.set_language("pl")
        win = MainWindow()
        menus = [a.text() for a in win.menuBar().actions()]
        assert menus[:3] == ["&Sprawa", "&Analiza", "&Adnotacje"]
        messages = []
        monkeypatch.setattr(actions, "message", lambda parent, text, **kwargs: messages.append(text))
        win.menuBar().actions()[-1].menu().actions()[0].trigger()
        assert messages == [i18n.tr("ABOUT") + "\n\n(c) Cr3pT [MM] 2026"]
        bar = win.findChild(QToolBar, "main")
        names = [n for n in actions.TOOLBAR if n]
        assert [a for a in bar.actions() if not a.isSeparator()] == [win.actions_by_name[n] for n in names]
        assert all(not a.icon().isNull() for a in win.actions_by_name.values())
        assert win.central.currentWidget() is win.start_page and win.case_dock.isHidden()
        assert win.tabs.tabText(0) == "Pliki"
        assert win.new_case(str(tmp_path / "c"))
        assert win.central.currentWidget() is win.tabs and not win.case_dock.isHidden()
        assert win.panel.evidence_stack.currentWidget() is win.panel.evidence_empty
        assert win.panel.case_name.text() == "c.noindex"
    finally:
        i18n.set_language("en")


@pytest.mark.parametrize("dark", [False, True])
def test_surfaces_are_distinct_layers(dark):
    from PySide6.QtGui import QColor

    from analizator.gui.theme_style import SURFACES, style_sheet

    c = {k: QColor(v[1 if dark else 0]) for k, v in SURFACES.items()}
    for lower, upper in (("chrome", "panel"), ("panel", "base"), ("base", "header")):
        assert _contrast(c[lower], c[upper]) >= 1.1, (lower, upper)
    assert _contrast(c["border"], c["panel"]) >= 2  # pane borders are visible
    assert _contrast(c["border"], c["base"]) >= 1.5
    assert "%(" not in style_sheet(dark, 10)
