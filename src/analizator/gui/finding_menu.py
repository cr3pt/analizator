"""Context actions tied to the selected saved results and verified disk scope."""
import hashlib
import json
from functools import partial
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QItemSelectionModel, Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QMenu

from analizator import case_scans
from analizator.gui import source_actions
from analizator.gui.export_flow import export_selected, hash_list
from analizator.gui.file_tabs import ERRORS
from analizator.gui.i18n import tr
from analizator.gui.open_task import OpenCancelled, run_open
from analizator.gui.tables import RAW_CELL, FilterTable
from analizator.gui.time_window import finding_time
from analizator.vm.archive_scope import named_archive

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow
    from analizator.gui.jobs import Target

MAX_SELECTED = 64
Scope = tuple[str, int, int, str | None, int | None]


def path_key(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()


class FindingMenus:
    def __init__(self, win: MainWindow) -> None:
        self.win = win
        self._stamp = None
        self._scopes: set[Scope] = set()
        self._indexed_rows: list[dict[str, Any]] | None = None
        self._recognized_archives: dict[str, list[dict[str, Any]]] = {}
        for table in (win.artifacts, win.ct.alerts, win.ct.file_types):
            table.view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
            table.view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            table.view.customContextMenuRequested.connect(partial(self.menu, table))

    @staticmethod
    def scope(target: Target) -> Scope | None:
        if target.partition is None:
            return None
        return target.image, target.partition, target.volume, target.snapshot, target.shadow

    def _full_scopes(self) -> set[Scope]:
        case = self.win.case
        if case is None or self.win.scanning:
            return set()
        try:
            audit = (case.dir / "audit.jsonl").stat()
        except OSError:
            self._stamp = None
            self._scopes.clear()
            return set()
        stamp = case.dir, audit.st_dev, audit.st_ino, audit.st_size, audit.st_mtime_ns, audit.st_ctime_ns
        if stamp != self._stamp:
            runs, verified = case_scans.read(case.dir, latest_only=True)
            self._scopes = {
                (scan.path, scan.partition, scan.volume, scan.snapshot, scan.shadow)
                for scan in runs if scan.mode == "full" and scan.status == "complete" and scan.partition is not None
            } if verified else set()
            self._stamp = stamp
        return self._scopes

    def files_ready(self) -> bool:
        target = self.win._vm_open_target()
        return target is not None and self.scope(target) in self._full_scopes()

    def _is_pdf_archive(self, path: str) -> bool:
        if path.casefold().endswith((".zip", ".tar")):
            return True
        return self._recognized_archive(path, ("zip", "tar"))

    def _is_documents_archive(self, path: str) -> bool:
        return named_archive(path) or self._recognized_archive(path, ("zip", "tar", "gzip", "7z", "rar", "arj"))

    def _recognized_archive(self, path: str, formats: tuple[str, ...]) -> bool:
        rows = self.win.artifacts.all_rows
        if rows is not self._indexed_rows:
            self._indexed_rows = rows
            self._recognized_archives.clear()
            for row in rows:
                if row.get("_archive_signature"):
                    self._recognized_archives.setdefault(row["_source_path"], []).append(row)
        target = self.win._vm_open_target()
        return target is not None and any(row["_archive_signature"] in formats
                                          and self._result_scope(row) == self.scope(target)
                                          for row in self._recognized_archives.get(path, ()))

    def _result_scope(self, row: dict[str, Any]) -> Scope | None:
        case = self.win.case
        origin = row.get("_source_origin")
        if case is None or type(origin) is not dict:
            return None
        ident, part, volume, snapshot, shadow = (origin.get(k) for k in
                                                ("evidence_id", "partition", "volume", "snapshot", "shadow"))
        if (type(ident) is not int or type(part) is not int or type(volume) is not int
                or snapshot is not None and type(snapshot) is not str
                or shadow is not None and type(shadow) is not int):
            return None
        try:
            hit = next((e for e in case.evidence() if e.id == ident and path_key(e.path) == origin.get("path_key")), None)
        except ERRORS:
            return None
        return (hit.path, part, volume, snapshot, shadow) if hit else None

    def explainable(self, rows: list[dict[str, Any]]) -> bool:
        scopes = self._full_scopes()
        case = self.win.case
        if not scopes or case is None or not 1 <= len(rows) <= MAX_SELECTED:
            return False
        for row in rows:
            if type(row.get("id")) is not int or row["id"] <= 0:
                return False
            if row.get("_source_origin") is not None:
                if self._result_scope(row) not in scopes:
                    return False
            else:
                # A legacy row has no reliable link to a particular volume. Do not guess in mixed cases.
                try:
                    evidence = case.evidence()
                except ERRORS:
                    return False
                if len(evidence) != 1 or len(scopes) != 1 or next(iter(scopes))[0] != evidence[0].path:
                    return False
        return True

    def files(self, records: list[dict[str, Any]]) -> None:
        target = self.win._vm_open_target()
        case = self.win.case
        if target is None or case is None or not records or not self.files_ready():
            return
        matches = [e for e in case.evidence() if e.path == target.image]
        ident = matches[0].id if len(matches) == 1 else None
        files = [{**record, "partition": target.partition, "volume": target.volume,
                  "snapshot": target.snapshot, "shadow": target.shadow, "evidence_id": ident,
                  "image_path_key": path_key(target.image)} for record in records]
        self.win.assistant_dialog(("explain-files", {"files": files}))

    def _source(self, row: dict[str, Any]) -> tuple[Target, str] | None:
        target = self.win._vm_open_target()
        path = row.get("_source_path")
        if (target is None or self.scope(target) is None or self._result_scope(row) != self.scope(target)
                or not isinstance(path, str) or not path.startswith("/") or path == "/" or "\0" in path):
            return None
        return target, path

    def file_tree(self, path: str, relation: str = "") -> None:
        from analizator.gui.process_tree_view import show_tree

        case, target = self.win.case, self.win._vm_open_target()
        if case is None or target is None:
            self.win._error(tr("Open the volume with the selected file."))
            return
        try:
            matches = [e for e in case.evidence() if e.path == target.image]
        except ERRORS as exc:
            self.win._error(str(exc))
            return
        if len(matches) != 1 or target.partition is None:
            self.win._error(tr("This finding has no verified file source."))
            return
        origin = {"evidence_id": matches[0].id, "path_key": path_key(target.image), "partition": target.partition,
                  "volume": target.volume, "snapshot": target.snapshot, "shadow": target.shadow}
        if relation.startswith("timeline:"):
            self.win.ct.indexed.from_path(origin, path, relation.removeprefix("timeline:"))
            return
        show_tree(self.win, origin, path, None, relation)

    def finding_tree(self, case, row: dict[str, Any], relation: str = "") -> None:
        from analizator.gui.process_tree_view import show_tree

        if case is not self.win.case or self._result_scope(row) is None:
            return
        direct = row.get("kind") in ("evtx_event", "browser_download")
        show_tree(self.win, row["_source_origin"], "" if direct else row["_source_path"], row.get("id"), relation)

    def file_creation(self, path: str) -> None:
        target = self.win._vm_open_target()
        if target is None or self.win.case is None:
            self.win._error(tr("Open the volume with the selected file."))
            return
        from analizator.gui.file_creation import locate

        locate(self.win, target, path)

    def _file_action(self, row: dict[str, Any], action: str, expected_case, expected_session) -> None:
        if expected_case is not self.win.case or expected_session is not self.win.session:
            return
        source = self._source(row)
        session = self.win.session
        case = self.win.case
        if source is None or session is None or case is None:
            return
        target, path = source
        backend = session.fs
        try:
            if action == "reveal":
                if not self.win.show_file(path):
                    self.win._error(tr("File unavailable on the open volume."))
            elif action == "creation":
                self.file_creation(path)
            elif action in ("sha256", "export", "hashes"):
                entry, _ = run_open(self.win, tr("Reading source metadata…"),
                                    partial(backend.stat, path), self.win._log)
                if (case is not self.win.case or session is not self.win.session or backend is not session.fs
                        or self._source(row) != source):
                    return
                if (not entry.allocated or entry.kind not in ("file", "dir") or entry.path != path
                        or action == "sha256" and entry.kind != "file"):
                    self.win._error(tr("File unavailable on the open volume."))
                    return
                if action == "sha256":
                    self.win.copy_file_sha256(path, (entry.inode, entry.size))
                elif action == "export":
                    export_selected(self.win, selected=(target, path, entry.kind == "dir"))
                elif action == "hashes":
                    hash_list(self.win, selected=(target, path, entry.kind == "dir"))
            elif action == "pdf" and self._is_pdf_archive(path):
                self.win.inspect_image_archive(path)
            elif action == "documents" and self._is_documents_archive(path):
                self.win.inspect_image_archive_documents(path)
            elif action == "vm":
                self.win.inspect_image_vm(path)
        except OpenCancelled:
            pass
        except ERRORS as exc:
            self.win._error(str(exc))

    def menu(self, table: FilterTable, pos: Any) -> None:
        view = table.view
        clicked = view.indexAt(pos)
        if not clicked.isValid():
            return
        selection = view.selectionModel()
        if not selection.isRowSelected(clicked.row(), clicked.parent()):
            selection.setCurrentIndex(clicked, QItemSelectionModel.SelectionFlag.ClearAndSelect
                                      | QItemSelectionModel.SelectionFlag.Rows)
        rows = [table.model.rows[index.row()] for index in sorted(selection.selectedRows(), key=lambda i: i.row())]
        clicked_row = table.model.rows[clicked.row()]
        menu = QMenu(view)
        cell = str(clicked.data(RAW_CELL) or "")
        path = clicked_row.get("_source_path", clicked_row.get("path", ""))
        source_actions.add(menu, "Copy path", lambda: QApplication.clipboard().setText(path))
        source_actions.add(menu, "Copy cell", lambda: QApplication.clipboard().setText(cell))
        if table.model.columns[clicked.column()][0] == "time" and (stamp := finding_time(clicked_row)) is not None:
            source_actions.add(menu, "Narrow time to this file",
                               partial(self.win.ct.narrow_to_time, stamp))
        menu.addSeparator()
        # Destructive-to-workflow or source-reading actions apply to the clicked row only.
        # Bulk selection is used by Explain, never to export or open other files.
        can_open = self._source(clicked_row) is not None
        reason = ("Open the matching image, partition, volume and snapshot."
                  if can_open or (path.startswith("/") and self._result_scope(clicked_row) is not None)
                  else "This finding has no verified file source.")

        def callback(name: str):
            return partial(self._file_action, clicked_row, name, self.win.case, self.win.session) if can_open else None

        source_actions.add(menu, "Go to file", callback("reveal"), reason=reason)
        tree_row = clicked_row
        if clicked_row.get("module") in ("detect.sigma", "detect.external", "detect.evtx_rules"):
            try:
                payload = json.loads(clicked_row["detail"])
                ident = payload.get("artifact_id") if isinstance(payload, dict) else None
            except (ValueError, KeyError, TypeError, RecursionError):
                ident = None
            if type(ident) is int:
                tree_row = next((r for r in self.win.artifacts.all_rows
                                 if r.get("id") == ident and r.get("module") == "windows.evtx"), clicked_row)
        linked = self._result_scope(tree_row) is not None
        for title, relation in source_actions.PROCESS_ACTIONS:
            source_actions.add(menu, title, partial(self.finding_tree, self.win.case, tree_row, relation),
                               ready=linked, reason="This finding has no verified file source.")
        if linked:
            case = self.win.case

            def timeline(mode):
                if case is self.win.case:
                    self.win.ct.indexed.from_artifact(tree_row["id"], mode)

            source_actions.timeline_menu(menu.addMenu(tr("Timeline")), timeline,
                                         timed=type(tree_row.get("ts_ns")) is int)
        source_actions.add(menu, "Go to file creation on the timeline", callback("creation"), reason=reason)
        callbacks = {name: callback(name)
                     for name in ("export", "hashes", "sha256", "pdf", "documents", "vm")}
        source_actions.file_actions(menu, path, ordinary=True, ready=can_open, **callbacks,
                                    pdf_archive=self._is_pdf_archive(path), documents_archive=self._is_documents_archive(path),
                                    reason=reason, busy=self.win.scanning)
        source_actions.add(menu, "Explain alerts" if len(rows) > 1 else "Explain alert",
                           partial(self._explain, self.win.case, rows),
                           ready=self.explainable(rows),
                           reason="Select up to 64 saved findings from a successful full scan.")
        try:
            menu.exec(view.viewport().mapToGlobal(pos))
        finally:
            menu.deleteLater()

    def _explain(self, case, rows: list[dict[str, Any]]) -> None:
        if case is self.win.case and self.explainable(rows):
            self.win.assistant_dialog(("explain-selected", {"artifact_ids": [r["id"] for r in rows]}))
