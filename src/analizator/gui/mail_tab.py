# FILE: src/analizator/gui/mail_tab.py
"""Shows the Mail tab only while there is mail to browse (T-055c).

Stores come from the case (detector `mail` of a scan) and from mail files opened in the Files
tab of the current image; the tab title carries their count.
"""
from typing import TYPE_CHECKING, Any

from analizator.gui.files_view import ERRORS
from analizator.gui.i18n import tr
from analizator.gui.mail_model import Store, case_stores, store_row
from analizator.gui.mail_view import MailView

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow


class MailTab:
    def __init__(self, win: MainWindow) -> None:
        self.win = win
        self.view = MailView(lambda: win.session)
        self.found: dict[Store, dict[str, Any]] = {}  # previewed in the Files tab of the current image
        win.files.mail_found.connect(self.add_found)

    def rows(self) -> list[dict[str, Any]]:
        rows = []
        if self.win.case is not None:
            try:
                rows = case_stores(self.win.case, self.win.tz)
            except ERRORS as exc:
                self.win._log(f"mail: {exc}")
        known = {r["store"] for r in rows}
        return rows + [r for s, r in self.found.items() if s not in known]

    def refresh(self) -> None:
        rows = self.rows()
        self.view.set_stores(rows)
        index = self.win.tabs.indexOf(self.view)
        if not rows:
            if index >= 0:
                self.win.tabs.removeTab(index)
            return
        title = f"{tr('Mail')} ({len(rows)})"
        if index < 0:
            self.win.tabs.insertTab(self.win.tabs.indexOf(self.win.files) + 1, self.view, title)
        else:
            self.win.tabs.setTabText(index, title)

    def add_found(self, path: str, fmt: str) -> None:
        store = Store(path, fmt, False)
        if store not in self.found:
            self.found[store] = store_row(store, {"client": tr("opened in Files")}, None, self.win.tz)
            self.refresh()

    def image_changed(self) -> None:
        self.found.clear()
        self.view.reset()
        self.refresh()
