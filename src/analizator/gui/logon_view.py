"""Lazy network logon tree with source rows and case-wide CLI jobs."""
from collections.abc import Iterator
from typing import TYPE_CHECKING

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.gui import jobs
from analizator.gui.dialogs import pick_open
from analizator.gui.i18n import tr
from analizator.gui.logon_model import Paths, Route, Row, derived_route, evidence, source_rows
from analizator.gui.tables import FilterTable

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

PAGE = 500


class Logons(QWidget):
    def __init__(self, win: MainWindow) -> None:
        super().__init__()
        self.win = win
        self.paths = Paths()
        self.pending: Iterator[Row] | None = None
        self.filtered: list[Route] = []
        self.groups: dict[int, list[Route]] = {}
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._step)
        self.delay = QTimer(self)
        self.delay.setSingleShot(True)
        self.delay.timeout.connect(self._filter)
        box = QVBoxLayout(self)
        actions = QHBoxLayout()
        self.window_s = QSpinBox()
        self.window_s.setRange(1, 86400)
        self.window_s.setValue(300)
        self.threshold = QSpinBox()
        self.threshold.setRange(2, 1000)
        self.threshold.setValue(5)
        self.run_btn = QPushButton(tr("Correlate whole case"))
        self.run_btn.clicked.connect(self._run)
        self.engine = QComboBox()
        for name in ("Hayabusa", "Chainsaw", "Zircolite"):
            self.engine.addItem(name, name.lower())
        self.engine.addItem(tr("All engines"), "all")
        self.launch = QPushButton(tr("Run on EVTX"))
        self.launch.setToolTip(tr("Run local Docker images and import their reports"))
        self.launch.clicked.connect(self._launch)
        self.import_btn = QPushButton(tr("Import detections"))
        self.import_btn.clicked.connect(self._import)
        self.engine.currentIndexChanged.connect(lambda _: self._actions())
        for widget in (QLabel(tr("Window (s)")), self.window_s, QLabel(tr("Threshold")), self.threshold,
                       self.run_btn, self.engine, self.launch, self.import_btn):
            actions.addWidget(widget)
        box.addLayout(actions)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("IP, account, host, event ID"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _: self.delay.start(220))
        self.multi = QCheckBox(tr("Successful logons to multiple hosts"))
        self.multi.toggled.connect(lambda _: self._filter())
        self.page = QSpinBox()
        self.page.setRange(1, 1)
        self.page.valueChanged.connect(lambda _: self._render())
        self.mode = QComboBox()
        self.mode.addItems([tr("Logon events"), tr("Completed sessions"), tr("Possible host transitions")])
        self.mode.currentIndexChanged.connect(lambda _: self.refresh())
        controls = QHBoxLayout()
        for widget in (self.mode, self.search, self.multi, QLabel(tr("Page")), self.page):
            controls.addWidget(widget)
        box.addLayout(controls)
        self.info = QLabel()
        box.addWidget(self.info)
        split = QSplitter()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr("IP → account → host / KDC"), tr("Events")])
        self.tree.setColumnWidth(0, 315)
        self.tree.setUniformRowHeights(True)
        self.tree.currentItemChanged.connect(lambda *_: self._select())
        self.members = FilterTable([("time", "Time"), ("id", "ID"), ("severity", "Severity"),
                                    ("path", "Path"), ("detail", "Detail")])
        self.members.opener = lambda row, key: self.win.open_row(self.members, row, key)
        locate = QPushButton(tr("Show on timeline"))
        locate.clicked.connect(self._locate)
        self.sources = QPushButton(tr("Source records"))
        self.sources.setCheckable(True)
        self.sources.clicked.connect(self._sources)
        self.members.toolbar.addWidget(self.sources)
        self.members.toolbar.addWidget(locate)
        split.addWidget(self.tree)
        split.addWidget(self.members)
        split.setSizes([400, 640])
        box.addWidget(split, 1)
        box.addWidget(QLabel(tr("Timeline dates apply. Kerberos shows the recording KDC, not a destination.")))
        self.refresh()

    def refresh(self) -> None:
        self.timer.stop()
        self.delay.stop()
        self.paths = Paths()
        index = self.mode.currentIndex()
        self.multi.setVisible(index == 0)
        self.sources.setVisible(index != 0)
        self.tree.setHeaderLabels([tr("Host → account → host") if index == 2 else tr("IP → account → host / KDC"),
                                   tr("Events")])
        self.search.setPlaceholderText(tr("IP, account, host, event ID") if not index else tr("Account or host"))
        self.filtered = []
        self._render()
        self.pending = iter(self.win.artifacts.all_rows)
        self._actions()
        self.info.setText(tr("Reading logons…"))
        if self.isVisible():
            self.populate()

    def populate(self) -> None:
        if self.pending is not None:
            self.timer.start(1)

    def _step(self) -> None:
        if self.pending is None or not self.isVisible():
            self.timer.stop()
            return
        keep = self.win.artifacts.predicate
        index = self.mode.currentIndex()
        for _ in range(1000):
            row = next(self.pending, None)
            if row is None:
                break
            if keep is None or keep(row):
                if index == 0:
                    self.paths.add(row)
                else:
                    route = derived_route(row)
                    if route and route[-1] == -index:
                        self.paths.routes.setdefault(route, []).append(row)
        else:
            return
        self.timer.stop()
        self.pending = None
        self._filter()

    def _filter(self) -> None:
        if self.pending is not None:
            return
        self.filtered = sorted(self.paths.matching(self.search.text(), self.mode.currentIndex() == 0 and self.multi.isChecked()))
        self.page.blockSignals(True)
        self.page.setRange(1, max(1, (len(self.filtered) + PAGE - 1) // PAGE))
        self.page.setValue(1)
        self.page.blockSignals(False)
        self._render()

    def _render(self) -> None:
        self.sources.setChecked(False)
        self.groups.clear()
        self.tree.clear()
        self.members.set_rows([])
        start = (self.page.value() - 1) * PAGE
        nodes: dict[tuple[str, ...], QTreeWidgetItem] = {}
        counts: dict[tuple[str, ...], int] = {}
        for route in self.filtered[start:start + PAGE]:
            ip, user, host, mode, eid = route
            action = {-1: tr("Completed sessions"), -2: tr("Target account"),
                      4624: tr("Logon succeeded"), 4625: tr("Logon failed"), 4768: "TGT",
                      4769: "TGS", 4771: tr("Pre-authentication failed")}[eid]
            labels = (ip, user, host, f"{mode} · {eid} · {action}" if eid > 0 else f"{action} · {mode}")
            for n in range(1, 5):
                key = labels[:n]
                if key not in nodes:
                    node = QTreeWidgetItem([key[-1], ""])
                    nodes[key] = node
                    self.groups[id(node)] = []
                    if n == 1:
                        self.tree.addTopLevelItem(node)
                    else:
                        nodes[key[:-1]].addChild(node)
                node = nodes[key]
                self.groups[id(node)].append(route)
                counts[key] = counts.get(key, 0) + len(self.paths.routes[route])
                node.setText(1, str(counts[key]))
        self.nodes = nodes  # keep Python wrappers alive for identity-based lookup
        self.info.setText(tr("{} paths · page {}/{} · skipped {} · duplicates {}").format(
            len(self.filtered), self.page.value(), self.page.maximum(), self.paths.skipped, self.paths.duplicates))
        if self.tree.topLevelItemCount():
            first = self.tree.topLevelItem(0)
            first.setExpanded(True)
            self.tree.setCurrentItem(first)

    def _select(self) -> None:
        self.sources.setChecked(False)
        routes = self.groups.get(id(self.tree.currentItem()), [])
        self.members.set_rows(evidence(self.paths, routes))

    def _sources(self) -> None:
        if not self.sources.isChecked():
            self._select()
            return
        row = self.members.selected()
        if not row or row.get("module") != "detect.logons":
            self.sources.setChecked(False)
            return
        sources = source_rows(row, self.win.artifacts.all_rows)
        self.members.filter.clear()
        self.members.clear_column_filters()
        self.members.set_rows(sources)

    def _locate(self) -> None:
        row = self.members.selected()
        if row:
            self.win.ct.locate_event(row["id"])

    def _run(self) -> None:
        if self.win.case:
            self.win.run_background(jobs.logon_job(str(self.win.case.dir), self.win.examiner,
                                                   self.window_s.value(), self.threshold.value()))

    def _actions(self) -> None:
        opened = self.win.case is not None
        self.run_btn.setEnabled(opened)
        self.launch.setEnabled(opened)
        self.import_btn.setEnabled(opened and self.engine.currentData() != "all")

    def _launch(self) -> None:
        case = self.win.case
        if case:
            path = pick_open(self.win, tr("Run on EVTX"), "Windows Event Log (*.evtx *.EVTX)")
            if path and self.win.case is case:
                self.win.run_background(jobs.engine_job(str(case.dir), self.win.examiner,
                                                         self.engine.currentData(), path))

    def _import(self) -> None:
        case = self.win.case
        if case:
            path = pick_open(self.win, tr("Import detections"), "JSON (*.json *.jsonl)")
            if path and self.win.case is case:
                self.win.run_background(jobs.detections_job(str(case.dir), self.win.examiner,
                                                            self.engine.currentData(), path))
