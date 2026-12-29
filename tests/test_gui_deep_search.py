"""The DEEP SEARCH menu launches the separate job only with a saved standard scan."""
from contextlib import closing
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from analizator.commands import Case
from analizator.gui import app, jobs
from analizator.gui.scan_options import KnownPass, ScanOptions


def test_menu_requires_standard_run_for_selected_volume(qtbot, monkeypatch, tmp_path):
    win = app.MainWindow()
    qtbot.addWidget(win)
    assert win.new_case(str(tmp_path / "test.noindex"))
    session = SimpleNamespace(close=lambda: None)
    target = jobs.Target(str(tmp_path / "evidence.E01"), 8, 1, None, "snap")
    launched, errors, prompts = [], [], []
    monkeypatch.setattr(win, "session", session)
    monkeypatch.setattr(win.files, "session", session)
    monkeypatch.setattr(win, "target", lambda: target)
    monkeypatch.setattr(win, "_error", errors.append)
    monkeypatch.setattr(win, "run_background", launched.append)
    monkeypatch.setattr(app, "ask_yes", lambda *args, **kw: prompts.append((args, kw)) or True)
    menu = win.actions_by_name["deep_search"]
    known = win.actions_by_name["known_files"]
    from PySide6.QtWidgets import QToolBar, QToolButton

    button = win.findChild(QToolBar, "main").widgetForAction(win.actions_by_name["scan"])
    assert button.popupMode() == QToolButton.ToolButtonPopupMode.InstantPopup
    assert button.menu().actions() == [win.actions_by_name["scan"], known, menu]


    def save(ident, volume, deep=False):
        with closing(Case(str(win.case.dir), "test", False)) as case:
            case.audit.append("test", "scan_start", target.image, details={
                "run_id": ident, "partition": 8, "volume": volume, "snapshot": "snap",
                "deep_search": deep, "detectors": ["deep_browsers" if deep else "browsers"],
            })
            case.audit.append("test", "scan_done", target.image,
                              details={"run_id": ident, "status": "complete", "errors": 0})

    save("other", 2)
    save("not-standard", 1, deep=True)
    button.menu().aboutToShow.emit()
    assert not known.isEnabled() and not menu.isEnabled()
    menu.trigger()
    assert not errors and not launched and not prompts
    save("standard", 1)
    pending = KnownPass("scan:" + "a" * 64, ScanOptions((), "installed", None, None, False))
    pending.remember(win.case.dir, target)
    button.menu().aboutToShow.emit()
    assert not known.isEnabled() and menu.isEnabled()  # a preference alone is not a checkpoint
    with closing(Case(str(win.case.dir), "test", False)) as case, case.db._db:
        case.db._db.execute("INSERT INTO case_meta VALUES (?,?)", (pending.token, '{"nsrl_review":true}'))
    button.menu().aboutToShow.emit()
    assert known.isEnabled() and not menu.isEnabled()
    win.deep_search()
    assert len(errors) == 1 and not launched and not prompts
    pending.forget(win.case.dir, target)
    button.menu().aboutToShow.emit()
    assert not known.isEnabled() and menu.isEnabled()
    menu.trigger()
    assert len(prompts) == len(launched) == 1
    assert launched[0].scan_target == target
    assert launched[0].args[0] == "scan" and "--deep-search" in launched[0].args
    assert "--snapshot" in launched[0].args and "--preliminary" not in launched[0].args

    assert prompts[0][1] == {"default_no": True}

    with closing(Case(str(win.case.dir), "test", False)) as case:
        case.audit.append("test", "scan_start", target.image, details={
            "run_id": "supplement", "partition": 8, "volume": 1, "snapshot": "snap",
            "detectors": ["evtx"], "gui_supplement": True,
        })
    button.menu().aboutToShow.emit()
    assert menu.isEnabled()  # the previous required stage is still complete

    # An interrupted newer standard scan must not borrow completion from the older run.
    with closing(Case(str(win.case.dir), "test", False)) as case:
        case.audit.append("test", "scan_start", target.image, details={
            "run_id": "interrupted", "partition": 8, "volume": 1, "snapshot": "snap",
            "detectors": ["browsers"],
        })
    button.menu().aboutToShow.emit()
    assert not menu.isEnabled()
