"""Read-only process tree and event evidence for saved scan results."""
from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QMenu, QPlainTextEdit, QPushButton,
    QSplitter, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
)

from analizator.cli_output import printable
from analizator.gui.event_details import Indicators, preview, tooltip
from analizator.gui.i18n import tr
from analizator.gui.source_actions import PROCESS_ACTIONS, timeline_menu
from analizator.gui.open_task import OpenCancelled, run_open
from analizator.gui.process_tree import Event, Forest, Key, Row, build

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow


def _label(text: str) -> QLabel:
    label = QLabel()
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setText(text)
    label.setWordWrap(True)
    return label


def _action(code: int) -> str:
    labels = {1: "Process start", 4688: "Process start", 3: "Network connection", 5: "Process exit",
              11: "File creation or overwrite", 15: "File stream", 22: "DNS", 23: "File deletion",
              26: "File deletion", 29: "Executable file"}
    return tr(labels.get(code, "Event"))


def _event(event: Event) -> str:
    fields = {
        1: ("Image", "CommandLine", "CurrentDirectory", "User", "ParentImage", "ParentCommandLine",
            "ParentProcessId", "ParentProcessGuid", "Hashes"),
        3: ("DestinationHostname", "DestinationIp", "DestinationPort", "Protocol"),
        22: ("QueryName", "QueryResults"),
        4688: ("NewProcessName", "CommandLine", "ParentProcessName", "ProcessId", "SubjectUserName"),
    }.get(event.code, ("Image", "TargetFilename"))
    row = event.row
    lines = [f"#{row['id']}  ·  {row.get('time', '')}  ·  {_action(event.code)} ({event.code})  ·  Record {event.record}",
             row.get("path", "")]
    for field in fields:
        value = event.fields.get(field)
        if isinstance(value, (str, int)) and value != "":
            lines.append(f"{field} = {printable(str(value))}")
    if row.get("evtx_record_status"):
        lines.append(row["evtx_record_status"])
    return "\n".join(lines)


class ProcessTree(QDialog):
    def __init__(self, win: MainWindow, forest: Forest, path: str, selected: int | None, relation: str = ""):
        super().__init__(win)
        self.win, self.forest = win, forest
        self.relation = relation
        self.setWindowTitle(tr("Process tree"))
        self.resize(1120, 720)
        layout = QVBoxLayout(self)
        if path:
            layout.addWidget(_label(printable(path)))
        layout.addWidget(_label(tr("Event 11 records creation or overwrite. Paths without drive letters are candidate matches. PID links are tentative.")))
        if (path or selected is not None) and not forest.focus:
            layout.addWidget(_label(tr("No matching process event. The tree below shows other records from this volume.")))
        if forest.incomplete:
            layout.addWidget(_label(tr("Incomplete events: {}").format(forest.incomplete)))
        self.targets = QComboBox()
        for key, event in forest.focus:
            self.targets.addItem(f"#{event.row['id']} · {event.row.get('time', '')} · {key[0]} · {_action(event.code)} ({event.code}) · "
                                 f"{forest.nodes[key].image} · {event.get('TargetFilename')}")
        self.targets.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.targets.setVisible(bool(forest.focus))
        layout.addWidget(self.targets)
        self.notice = _label("")
        self.notice.hide()
        layout.addWidget(self.notice)
        self.related_keys: list[Key] = []
        self.relatives = QComboBox()
        self.relatives.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.relatives.activated.connect(self._choose_relative)
        self.relatives.hide()
        layout.addWidget(self.relatives)
        tools = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Find process by name, PID, command line or GUID"))
        tools.addWidget(self.search)
        find = QPushButton(tr("Next match"))
        find.clicked.connect(self._find)
        find.setAutoDefault(False)
        self.search.returnPressed.connect(self._find)
        tools.addWidget(find)
        self.jump = QPushButton(tr("Show on timeline"))
        self.jump.setAutoDefault(False)
        self.jump.clicked.connect(self._jump)
        tools.addWidget(self.jump)
        layout.addLayout(tools)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr("Process tree"), "PID", tr("Time"), tr("Computer")])
        self.tree.setColumnWidth(0, 310)
        self.tree.setColumnWidth(1, 75)
        self.tree.setColumnWidth(2, 200)
        self.tree.setUniformRowHeights(True)
        split.addWidget(self.tree)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        right = QSplitter(Qt.Orientation.Vertical)
        self.events = QTreeWidget()
        self.events.setHeaderLabels([tr("Event"), tr("Time")])
        self.events.setColumnWidth(0, 340)
        self.events.setRootIsDecorated(False)
        self.events.currentItemChanged.connect(self._pin)
        right.addWidget(self.events)
        right.addWidget(self.details)
        split.addWidget(right)
        split.setSizes([620, 480])
        layout.addWidget(split)
        self.indicators = Indicators()
        layout.addLayout(self.indicators)
        self.downloads = []
        for hit in forest.downloads:
            data = hit["data"]
            links = data.get("urls")
            urls = links if isinstance(links, list) else []
            lines = [f"#{hit['row']['id']} · {hit['row'].get('time', '')} · {hit['target']}"]
            lines.extend(printable(v) for v in [data.get("tab_url"), data.get("referrer"), *urls]
                         if isinstance(v, str) and v)
            self.downloads.append("\n".join(lines))
        if self.downloads:
            layout.addWidget(_label(tr("Browser downloads matching the path (context only)")))
            browser = QPlainTextEdit()
            browser.setReadOnly(True)
            browser.setPlainText("\n\n".join(self.downloads))
            browser.setMaximumHeight(120)
            layout.addWidget(browser)
        self.items: dict[Key, QTreeWidgetItem] = {}
        self.current_event: Event | None = None
        self.jump.setEnabled(False)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._show)
        for node in forest.nodes.values():
            if node.parent is None:
                self._add(node.key, self.tree)
        self.targets.activated.connect(self._focus)
        if forest.focus:
            first = next((i for i, (key, _) in enumerate(forest.focus)
                          if relation and self._relations(key, relation)), 0)
            self.targets.setCurrentIndex(first)
            self._focus(first)
        elif not forest.nodes:
            self.details.setPlainText(tr("No usable Sysmon or Security 4688 records for this volume."))

    def _add(self, key, parent):
        node = self.forest.nodes[key]
        title = node.image.replace("\\", "/").rsplit("/", 1)[-1] or "?"
        if node.conflict:
            title += " ⚠ " + tr("Conflicting records")
        elif node.uncertain:
            title += " · " + tr("Possible parent")
        elif not node.start:
            title += " · " + tr("Missing start")
        time = node.start.row.get("time", "") if node.start else ""
        item = QTreeWidgetItem(parent, [title, str(node.pid or ""), time, key[0]])
        item.setData(0, Qt.ItemDataRole.UserRole, list(key))
        item.setToolTip(0, node.image.replace("<", "‹"))
        self.items[key] = item
        if node.children:
            item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)

    def _expand(self, item):
        if not item.childCount():
            key = tuple(item.data(0, Qt.ItemDataRole.UserRole))
            for child in self.forest.nodes[key].children:
                self._add(child, item)

    def _select(self, key):
        chain = []
        while key not in self.items:
            chain.append(key)
            key = self.forest.nodes[key].parent
        for child in reversed(chain):
            self.items[key].setExpanded(True)
            key = child
        item = self.items[key]
        if item is self.tree.currentItem():
            self._show(item, None)
        else:
            self.tree.setCurrentItem(item)
        item.setExpanded(True)
        self.tree.scrollToItem(item)

    def _focus(self, index):
        if index >= 0:
            key, event = self.forest.focus[index]
            self._navigate(key, self.relation, event)

    def _relations(self, key: Key, relation: str) -> list[Key]:
        node = self.forest.nodes[key]
        if relation == "parent":
            return [node.parent] if node.parent else []
        return node.children if relation == "child" else []

    def _menu(self, pos):
        item = self.tree.itemAt(pos)
        if item is None:
            return
        key = tuple(item.data(0, Qt.ItemDataRole.UserRole))
        menu = QMenu(self.tree)
        try:
            for title, relation in PROCESS_ACTIONS[1:]:
                action = menu.addAction(tr(title))
                action.triggered.connect(lambda checked=False, mode=relation: self._navigate(key, mode))
            node = self.forest.nodes[key]
            event = node.start or next(iter(node.events), None)
            if item is self.tree.currentItem() and self.current_event:
                event = self.current_event
            if event:
                def jump(mode):
                    self.accept()
                    self.win.ct.indexed.from_artifact(event.row["id"], mode)

                timeline_menu(menu.addMenu(tr("Timeline")), jump, timed=event.stamp is not None)
            menu.exec(self.tree.viewport().mapToGlobal(pos))
        finally:
            menu.deleteLater()

    def _choose_relative(self, index):
        if index >= 0:
            self._select(tuple(self.relatives.itemData(index)))

    def _navigate(self, key: Key, relation: str, event: Event | None = None):
        self.notice.hide()
        self.relatives.hide()
        self.relatives.clear()
        linked = self._relations(key, relation)
        self.related_keys = linked
        if not linked:
            self._select(key)
            if event:
                self._describe(key, event)
            if relation:
                self.notice.setText(tr("No recorded parent for this process." if relation == "parent"
                                       else "No recorded children for this process."))
                self.notice.show()
            return
        source = self.forest.nodes[key]
        name = f"{source.image or '?'} (PID {source.pid or '?'})"
        if relation == "parent":
            self.notice.setText(tr("Parent of {}").format(name))
        else:
            self.notice.setText(name + " · " + tr("Direct children: {}").format(len(linked)))
            for child in linked:
                node = self.forest.nodes[child]
                stamp = node.start.row.get("time", "") if node.start else ""
                self.relatives.addItem(f"{node.image or '?'} · PID {node.pid or '?'} · {stamp} · {child[1]}", list(child))
            self.relatives.show()
        self.notice.show()
        self._select(linked[0])

    def _show(self, item, previous):
        if item:
            key = tuple(item.data(0, Qt.ItemDataRole.UserRole))
            if key not in self.related_keys:
                self.notice.hide()
                self.relatives.hide()
            elif self.relatives.count():
                self.relatives.setCurrentIndex(self.related_keys.index(key))
            node = self.forest.nodes[key]
            self._describe(key, node.start or next(iter(node.events), None))

    def _describe(self, key, event):
        node = self.forest.nodes[key]
        self.events.clear()
        self.event_rows = []
        self.indicators.show_values({})
        self.current_event = None
        self.jump.setEnabled(False)
        self.details.setPlainText(node.image)
        selected = None
        for record in node.events:
            title, values = preview(record.fields, _action(record.code))
            item = QTreeWidgetItem(self.events, [title, record.row.get("time", "")])
            tooltip(item, title + "\n" + _event(record))
            self.event_rows.append((record, values, node))
            if record is event:
                selected = item
        if selected:
            self.events.setCurrentItem(selected)

    def _pin(self, item, previous):
        if item is None:
            return
        event, values, node = self.event_rows[self.events.indexOfTopLevelItem(item)]
        self.current_event = event
        self.jump.setEnabled(event.stamp is not None)
        self.indicators.show_values(values)
        parts = [node.image, item.text(0), _event(event)]
        if node.start and node.start is not event:
            parts.append(_event(node.start))
        self.details.setPlainText("\n\n".join(parts))

    def _find(self):
        needle = self.search.text().strip().casefold()
        if not needle:
            return
        keys = list(self.forest.nodes)
        item = self.tree.currentItem()
        offset = keys.index(tuple(item.data(0, Qt.ItemDataRole.UserRole))) + 1 if item else 0
        for key in keys[offset:] + keys[:offset]:
            node = self.forest.nodes[key]
            command = node.start.get("CommandLine") if node.start else ""
            if needle in f"{node.image} {node.pid or ''} {key[1]} {command}".casefold():
                self._navigate(key, "")
                return
        self.details.setPlainText(tr("No matching process."))
        self.jump.setEnabled(False)

    def _jump(self):
        if self.current_event:
            self.accept()
            self.win.ct.locate_event(self.current_event.row["id"])


def show_tree(win: MainWindow, origin: dict, path: str = "", selected: int | None = None, relation: str = "") -> None:
    case, rows = win.case, win.artifacts.all_rows
    if case is None:
        return
    try:
        forest = run_open(win, tr("Process tree"), lambda: build(rows, origin, path, selected), win._log)
    except OpenCancelled:
        return
    if case is win.case and rows is win.artifacts.all_rows:
        dialog = ProcessTree(win, forest, path, selected, relation)
        dialog.exec()
        dialog.deleteLater()
