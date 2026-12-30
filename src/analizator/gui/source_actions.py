"""One menu vocabulary for evidence files and saved findings."""
from collections.abc import Callable

from PySide6.QtWidgets import QMenu

from analizator.gui.i18n import tr
from analizator.vm.archive_scope import named_archive


PROCESS_ACTIONS = (("Show process tree", ""), ("Show parent process", "parent"), ("Show child process", "child"))


def add(menu: QMenu, text: str, callback: Callable[[], object] | None, *, ready: bool = True,
        reason: str = "Available after a successful full scan.") -> None:
    action = menu.addAction(tr(text))
    action.setEnabled(callback is not None and ready)
    if callback is not None:
        action.triggered.connect(lambda _checked=False: callback())
    if not action.isEnabled():
        action.setToolTip(tr(reason))
    menu.setToolTipsVisible(True)


def file_actions(menu: QMenu, path: str, *, ordinary: bool, ready: bool,
                 export: Callable[[], object] | None, hashes: Callable[[], object] | None,
                 sha256: Callable[[], object] | None, pdf: Callable[[], object] | None,
                 documents: Callable[[], object] | None, vm: Callable[[], object] | None, pdf_archive: bool,
                 documents_archive: bool = False, busy: bool = False,
                 reason: str = "Available after a successful full scan.") -> None:
    write_reason = "A scan is already running. Wait for it or cancel it first." if ready and busy else reason
    add(menu, "Export...", export, ready=ready and not busy, reason=write_reason)
    add(menu, "Hash list...", hashes, ready=ready and not busy, reason=write_reason)
    if ordinary:
        add(menu, "Copy SHA-256", sha256, ready=ready, reason=reason)
        if pdf_archive:
            add(menu, "Inspect PDFs in this archive…", pdf, ready=ready, reason=reason)
        if documents_archive or named_archive(path):
            add(menu, "Inspect documents in this archive in VM…", documents, ready=ready, reason=reason)
        add(menu, "Analyze file in VM…", vm, ready=ready, reason=reason)


def timeline_menu(menu, invoke, *, timed=True):
    for mode, title in (("file", "Show full file history"), ("process", "Show full process history"),
                        ("writer", "Show file writer"), ("first", "First occurrence"), ("last", "Last occurrence"),
                        ("user", "Show user activity"), ("network", "Show network connections"),
                        ("download", "Show download source")):
        add(menu, title, lambda mode=mode: invoke(mode))
    if timed:
        add(menu, "Show preceding chain", lambda: invoke("before"))
        add(menu, "Show subsequent events", lambda: invoke("after"))
        window = menu.addMenu(tr("Narrow time range"))
        for seconds, label in ((1, "±1 s"), (5, "±5 s"), (30, "±30 s"), (300, "±5 min"), (0, "Custom range…")):
            add(window, label, lambda seconds=seconds: invoke(f"range:{seconds}"))
