# FILE: src/analizator/gui/mail_view.py
"""Mail tab (T-055c): mail stores of the evidence, their messages, one message at a time.

Every message is decoded by the preview plugins in the sandboxed worker (one worker per request)
and drawn by PreviewView, so nothing here parses or renders evidence bytes. The tab is added by
MainWindow only when the case or the Files tab found a mail store.
"""
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QApplication, QPushButton, QSplitter, QVBoxLayout, QWidget

from analizator.commands_fs import printable
from analizator.gui.files_view import ERRORS
from analizator.gui.i18n import tr
from analizator.gui.mail_model import (
    MESSAGE_COLUMNS,
    STORE_COLUMNS,
    MailPage,
    Store,
    folder_rows,
    split,
    summary,
)
from analizator.gui.preview_view import PreviewView, plain_label
from analizator.gui.tables import FilterTable
from analizator.preview.blocks import MAX_ROWS
from analizator.preview.plugin import NOLIST

NOT_HERE = "Open the evidence and partition where the store was found."


class MailView(QSplitter):
    def __init__(self, session: Callable[[], Any], parent: QWidget | None = None) -> None:
        super().__init__(Qt.Orientation.Horizontal, parent)
        self._session = session
        self.store: Store | None = None
        self.offset = 0  # first message of the list (PST/mbox lists come in pages of MAX_ROWS)
        self._busy = False
        self.stores = FilterTable(STORE_COLUMNS)
        self.messages = FilterTable(MESSAGE_COLUMNS)
        self.info = plain_label("")
        self.earlier, self.later = QPushButton(tr("Earlier messages")), QPushButton(tr("Later messages"))
        for btn, step in ((self.earlier, -MAX_ROWS), (self.later, MAX_ROWS)):
            btn.clicked.connect(lambda _c=False, s=step: self._page_list(s))
            btn.setVisible(False)
            self.messages.toolbar.addWidget(btn)
        self.preview = PreviewView()
        top = QWidget()
        lay = QVBoxLayout(top)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.info)
        lay.addWidget(self.messages)
        right = QSplitter(Qt.Orientation.Vertical)
        right.addWidget(top)
        right.addWidget(self.preview)
        right.setSizes([260, 520])
        self.addWidget(self.stores)
        self.addWidget(right)
        self.setSizes([360, 840])
        self.stores.view.selectionModel().currentRowChanged.connect(self._store_changed)
        self.messages.view.selectionModel().currentRowChanged.connect(self._message_changed)
        self.preview.requested.connect(self._requested)
        self.reset()

    def _set_messages(self, rows: list[dict[str, Any]]) -> None:
        """Message rows; columns this store has no values for are hidden."""
        self.messages.set_rows(rows)
        for c, (key, _) in enumerate(self.messages.model.columns):
            self.messages.view.setColumnHidden(c, bool(rows) and not any(r.get(key) not in ("", None) for r in rows))

    # -- stores -------------------------------------------------------------------------------
    def set_stores(self, rows: list[dict[str, Any]]) -> None:
        current = self.store
        self.stores.set_rows(rows)
        for i, row in enumerate(self.stores.model.rows):
            if row["store"] == current:
                self.stores.view.selectRow(i)

    def reset(self, message: str = "") -> None:
        """No store selected (also after the opened evidence or partition changed)."""
        self.store, self.offset = None, 0
        self.stores.view.clearSelection()
        self.messages.set_rows([])
        self.info.setText(message or tr("Select a mail store. Messages are decoded in the sandbox."))
        self.preview.clear(tr("Select a message."))
        self._pager(False)

    def _store_changed(self, current: QModelIndex, _prev: QModelIndex | None = None) -> None:
        if self._busy or not current.isValid():
            return
        self.open_store(self.stores.model.rows[current.row()]["store"])

    def open_store(self, store: Store) -> bool:
        self.store, self.offset = store, 0
        self.messages.set_rows([])
        self.preview.clear(tr("Select a message."))
        session = self._session()
        if session is None:
            self.info.setText(tr(NOT_HERE))
            return False
        if store.folder:
            return self._guard(lambda: self._show_folder(session, store))
        return self._guard(lambda: self._load(0, with_list=True))

    def _show_folder(self, session: Any, store: Store) -> None:
        rows = folder_rows(session.children(store.path), store.fmt)
        self._set_messages(rows)
        self.info.setText(printable(f"{store.fmt.upper()} folder | {len(rows)} messages | {store.path}"))
        self._pager(False)

    # -- messages -----------------------------------------------------------------------------
    def _message_changed(self, current: QModelIndex, _prev: QModelIndex | None = None) -> None:
        if self._busy or not current.isValid() or self.store is None:
            return
        row, store = self.messages.model.rows[current.row()], self.store
        if store.folder:
            self._guard(lambda: self._show(self._session().safe_preview(row["path"], store.plugin)))
        else:
            self._guard(lambda: self._load(int(row["n"]) - 1, with_list=False))

    def _requested(self, plugin: str, page: int) -> None:
        """Previous/Next or another plugin chosen in the message pane."""
        if self.store is not None and not self.store.folder and page >= 0:
            self._guard(lambda: self._load(page, with_list=False, plugin=plugin))

    def _load(self, page: int, with_list: bool, plugin: str | None = None) -> MailPage:
        assert self.store is not None
        query = "" if with_list else NOLIST
        result = self._session().safe_preview(self.store.path, plugin or self.store.plugin, page, self.offset, query)
        mail = self._show(result)
        if with_list:
            self._set_messages(mail.rows if mail.has_list else [])
            self.info.setText(printable(f"{summary(mail.info)} | {self.store.path}"))
            self._pager(mail.has_list, mail.truncated)
        return mail

    def _show(self, result: Any) -> MailPage:
        mail = split(result)
        self.preview.show_preview(mail.message)
        return mail

    def _page_list(self, step: int) -> None:
        self.offset = max(0, self.offset + step)
        self._guard(lambda: self._load(self.offset, with_list=True))

    def _pager(self, on: bool, more: bool = False) -> None:
        self.earlier.setVisible(on and self.offset > 0)
        self.later.setVisible(on and more)

    def _guard(self, fn: Callable[[], Any]) -> bool:
        self._busy = True
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            fn()
            return True
        except ERRORS as exc:
            self.preview.clear(printable(str(exc)) + "\n" + tr(NOT_HERE))
            return False
        finally:
            QApplication.restoreOverrideCursor()
            self._busy = False
