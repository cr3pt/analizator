# FILE: src/analizator/gui/known_view.py
"""View > Hide known files (NSRL): hides files a `scan --hashdb` found only on known-good lists.

Applies to the Files tree and to the filesystem events of the Timeline; artifacts always stay.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from analizator.commands_fs import printable
from analizator.known import Scope, read_known

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

SETTING = "view/hide_known"


def scope(win: MainWindow) -> Scope | None:
    index = win.session.partition_index if win.session is not None else None
    if win.case is None or win.image is None or index is None:
        return None
    return Scope.of(win.image, index, win.volume.value(), win.snapshot.currentData())


def known_paths(win: MainWindow) -> set[str]:
    """Known-good paths of the opened filesystem in the open case; empty when there is none."""
    sc = scope(win)
    if sc is None or win.case is None:
        return set()
    try:
        return read_known(win.case.dir, sc)
    except ValueError as exc:
        win._log(printable(f"known files: {exc}"))
        return set()


def refresh(win: MainWindow, repopulate: bool = True) -> None:
    """Reads the known paths again and applies the View setting to Files and Timeline."""
    win.known = known_paths(win)
    hidden = win.known if win.hide_known else set()
    if hidden != win.files.hidden:
        win.files.set_hidden(hidden, repopulate)
    win.ct.set_hidden({printable(p) for p in hidden})


def set_enabled(win: MainWindow, on: bool) -> None:
    from analizator.gui.actions import settings

    settings().setValue(SETTING, on)
    win.hide_known = on
    refresh(win)


def initial() -> bool:
    from analizator.gui.actions import settings

    return str(settings().value(SETTING, "false")).lower() in ("true", "1")
