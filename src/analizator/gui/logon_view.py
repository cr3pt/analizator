"""Lazy network logon tree with source rows and case-wide CLI jobs."""
from collections.abc import Iterator
from typing import TYPE_CHECKING

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLineEdit,
    QMenu,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.gui import jobs
from analizator.gui.dialogs import ask_text, message, pick_dir, pick_open
from analizator.gui.evtx_coverage import COLUMNS as COVERAGE_COLUMNS
from analizator.gui.evtx_coverage import coverage
from analizator.gui.i18n import tr
from analizator.gui.logon_model import (
    Paths,
    Route,
    Row,
    correlation_basis,
    derived_route,
    evidence,
    source_refs,
    source_rows,
)
from analizator.gui.tables import FilterTable
from analizator.gui.wizard_pages import plain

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
        self.pack = QComboBox()
        self.pack.addItems([tr("Built-in EVTX rules"), tr("Rule folder"), tr("Rule file")])
        self.apply_btn = QPushButton(tr("Apply rules to case"))
        self.apply_btn.clicked.connect(self._rules)
        self.engine = QComboBox()
        self.engine.addItems(["Hayabusa", "Chainsaw", "Zircolite"])
        self.import_btn = QPushButton(tr("Import detections"))
        self.import_btn.clicked.connect(self._import)
        for widget in (plain(tr("Window (s)"), wrap=False), self.window_s, plain(tr("Threshold"), wrap=False), self.threshold,
                       self.run_btn, self.pack, self.apply_btn):
            actions.addWidget(widget)
        box.addLayout(actions)
        imports = QHBoxLayout()
        imports.addWidget(plain(tr("Optional report import"), wrap=False))
        imports.addWidget(self.engine)
        imports.addWidget(self.import_btn)
        self.coverage_btn = QPushButton(tr("EVTX coverage"))
        self.coverage_btn.clicked.connect(self._coverage)
        imports.addWidget(self.coverage_btn)
        imports.addStretch()
        box.addLayout(imports)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("IP, workstation, account, host, event ID"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _: self.delay.start(220))
        self.multi = QCheckBox(tr("Successful logons to multiple hosts"))
        self.multi.toggled.connect(lambda _: self._filter())
        self.page = QSpinBox()
        self.page.setRange(1, 1)
        self.page.valueChanged.connect(lambda _: self._render())
        self.mode = QComboBox()
        self.mode.addItems([tr("Logon events"), tr("Completed sessions"), tr("Possible host transitions"),
                            tr("EVTX rule matches"), tr("Other logon alerts")])
        self.mode.currentIndexChanged.connect(lambda _: self.refresh())
        controls = QHBoxLayout()
        for widget in (self.mode, self.search, self.multi, plain(tr("Page"), wrap=False), self.page):
            controls.addWidget(widget)
        box.addLayout(controls)
        self.info = plain(wrap=False)
        box.addWidget(self.info)
        split = QSplitter()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr("IP or workstation → account → host"), tr("Events")])
        self.tree.setColumnWidth(0, 315)
        self.tree.setUniformRowHeights(True)
        self.tree.currentItemChanged.connect(lambda *_: self._select())
        self.members = FilterTable([("time", "Time"), ("id", "ID"), ("severity", "Severity"),
                                    ("evtx_record_status", "EVTX record status"),
                                    ("path", "Path"), ("detail", "Detail")])
        self.members.opener = lambda row, key: self.win.open_row(self.members, row, key)
        locate = QPushButton(tr("Show on timeline"))
        locate.clicked.connect(self._locate)
        self.sources = QPushButton(tr("Source records"))
        self.sources.setCheckable(True)
        self.sources.clicked.connect(self._sources)
        self.members.toolbar.addWidget(self.sources)
        self.members.toolbar.addWidget(locate)
        self.record = QPushButton(tr("Show source record"))
        self.record.clicked.connect(self._record)
        self.evidence = QPushButton(tr("Show source evidence"))
        self.evidence.clicked.connect(self._evidence)
        self.members.toolbar.addWidget(self.record)
        self.members.toolbar.addWidget(self.evidence)
        self.why = QPushButton(tr("Show correlation basis"))
        self.why.clicked.connect(self._basis)
        self.members.toolbar.addWidget(self.why)
        self.note_btn = QPushButton(tr("Analyst note"))
        menu = QMenu(self.note_btn)
        menu.addAction(tr("Possible host alias"), lambda: self._add_note(
            "Possible host alias", "Which names might refer to the same host, and why?"))
        menu.addAction(tr("Possible clock difference"), lambda: self._add_note(
            "Possible clock difference", "Which clocks differ, by how much and in which direction?"))
        self.note_btn.setMenu(menu)
        self.members.toolbar.addWidget(self.note_btn)
        self.source_note = plain()
        self.source_note.hide()
        self.members.box.insertWidget(1, self.source_note)
        self.members.model.modelReset.connect(self._selection)
        self.members.view.selectionModel().selectionChanged.connect(self._selection)
        self._selection()
        split.addWidget(self.tree)
        split.addWidget(self.members)
        split.setSizes([400, 640])
        box.addWidget(split, 1)
        box.addWidget(plain(tr("Timeline dates apply. Kerberos shows the KDC and NTLM shows the validator."), wrap=False))
        self.refresh()

    def refresh(self) -> None:
        self.timer.stop()
        self.delay.stop()
        self.paths = Paths()
        index = self.mode.currentIndex()
        self.multi.setVisible(index == 0)
        self.sources.setVisible(index != 0)
        self.tree.setHeaderLabels([tr("Host → account → host") if index == 2 else tr("IP or workstation → account → host"),
                                   tr("Events")])
        self.search.setPlaceholderText(tr("IP, workstation, account, host, event ID") if not index else tr("Account or host"))
        if index == 4:
            self.search.setPlaceholderText(tr("IP, account, host, rule"))
        if index == 3:
            self.tree.setHeaderLabels([tr("Engine → rule → host"), tr("Events")])
            self.search.setPlaceholderText(tr("Rule, host, event ID"))
        self.filtered = []
        self._render()
        self.pending = iter(self.win.artifacts.all_rows)
        self.coverage_btn.setEnabled(self.win.case is not None)
        self.run_btn.setEnabled(self.win.case is not None)
        self.import_btn.setEnabled(self.win.case is not None)
        self.apply_btn.setEnabled(self.win.case is not None)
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
        self.source_note.hide()
        self.groups.clear()
        self.tree.clear()
        self.members.set_rows([])
        start = (self.page.value() - 1) * PAGE
        nodes: dict[tuple[str, ...], QTreeWidgetItem] = {}
        counts: dict[tuple[str, ...], int] = {}
        for route in self.filtered[start:start + PAGE]:
            ip, user, host, mode, eid = route
            if eid == 4776:
                action = (tr("Validation unknown") if mode == "?" else
                          tr("Credentials validated") if mode == "0x00000000" else tr("Validation failed"))
            else:
                action = {-3: "Event ID", -1: tr("Completed sessions"), -2: tr("Target account"),
                          -4: tr("Alert"), 4624: tr("Logon succeeded"), 4625: tr("Logon failed"), 4768: "TGT",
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
        self.source_note.hide()
        routes = self.groups.get(id(self.tree.currentItem()), [])
        self.members.set_rows(evidence(self.paths, routes))

    def _sources(self) -> None:
        if not self.sources.isChecked():
            self._select()
            return
        row = self.members.selected()
        if not row or row.get("module") not in ("detect.logons", "detect.evtx_rules"):
            self.sources.setChecked(False)
            return
        refs = source_refs(row)
        if not refs:
            self.sources.setChecked(False)
            message(self.win, tr("No source records were recorded for this result."))
            return
        sources = source_rows(refs, self.win.artifacts.all_rows)
        available = {source["id"] for source in sources}
        missing = [str(i) for i in refs if i not in available]
        self.source_note.setText(tr("Unavailable source records: {}").format(", ".join(missing)))
        self.source_note.setVisible(bool(missing))
        self.members.filter.clear()
        self.members.clear_column_filters()
        self.members.set_rows(sources)
        if self.members.model.rowCount():
            self.members.view.selectRow(0)

    def _selected_evtx(self) -> Row | None:
        row = self.members.selected()
        if row and (row.get("module"), row.get("kind")) == ("windows.evtx", "evtx_event"):
            return row
        return None

    def _note_target(self) -> int | None:
        row = self.members.selected()
        if row and (self._selected_evtx() is not None or row.get("module") == "detect.logons"):
            ident = row.get("id")
            if type(ident) is int and ident > 0:
                return ident
        return None

    def _add_note(self, topic: str, prompt: str) -> None:
        case, ident = self.win.case, self._note_target()
        if case is None or ident is None:
            return
        text = ask_text(self, tr(topic), tr("Record #{}").format(ident) + "\n" + tr(prompt) + "\n"
                        + tr("This is an analyst hypothesis. The timestamps, host IDs and correlations stay unchanged."))
        if self.win.case is case and text and text.strip():
            self.win.ct.annotate("note", f"{tr(topic)}: {text.strip()}", target=("artifact", str(ident)))

    def _selection(self) -> None:
        self.note_btn.setEnabled(self.win.case is not None and self._note_target() is not None)
        show = self._selected_evtx() is not None
        self.record.setEnabled(show)
        self.evidence.setEnabled(show)
        row = self.members.selected()
        self.why.setEnabled(row is not None and row.get("module") == "detect.logons")

    def _basis(self) -> None:
        row = self.members.selected()
        if row is not None and row.get("module") == "detect.logons":
            message(self.win, correlation_basis(row), warning=False)

    def _record(self) -> None:
        if row := self._selected_evtx():
            self.win.open_row(self.members, row, "detail")

    def _evidence(self) -> None:
        if row := self._selected_evtx():
            self.win.ct.show_record_evidence(row)

    def _locate(self) -> None:
        row = self.members.selected()
        if row:
            self.win.ct.locate_event(row["id"])

    def _coverage(self) -> None:
        if not (case := self.win.case):
            return
        rows, missing = coverage(self.win.artifacts.all_rows, case.evidence())
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("EVTX coverage"))
        dialog.resize(1080, 480)
        box = QVBoxLayout(dialog)
        box.addWidget(plain(tr("Observed saved EVTX records in the whole case, regardless of timeline filters. "
                               "Missing channels and dates outside an observed interval are not checked; "
                               "the interval does not establish log completeness or absence of activity.")))
        if missing:
            items = ", ".join(f"#{ident}" for ident in missing[:20])
            if len(missing) > 20:
                items += " " + tr("… and {} more").format(len(missing) - 20)
            box.addWidget(plain(tr("Evidence without linked EVTX records: {}").format(items)))
        if not rows:
            box.addWidget(plain(tr("No saved EVTX records in this case.")))
        table = FilterTable(COVERAGE_COLUMNS)
        table.set_rows(rows)
        box.addWidget(table, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        box.addWidget(buttons)
        dialog.exec()
        dialog.deleteLater()

    def _run(self) -> None:
        if self.win.case:
            self.win.run_background(jobs.logon_job(str(self.win.case.dir), self.win.examiner,
                                                   self.window_s.value(), self.threshold.value()))

    def _rules(self) -> None:
        case = self.win.case
        if not case:
            return
        path = "builtin"
        if self.pack.currentIndex() == 1:
            path = pick_dir(self.win, tr("Rule folder"))
        elif self.pack.currentIndex() == 2:
            path = pick_open(self.win, tr("Rule file"), "YAML / JSON (*.yml *.yaml *.json)")
        if path and self.win.case is case:
            self.win.run_background(jobs.evtx_rules_job(str(case.dir), self.win.examiner, path))

    def _import(self) -> None:
        case = self.win.case
        if case:
            path = pick_open(self.win, tr("Import detections"), "JSON (*.json *.jsonl)")
            if path and self.win.case is case:
                self.win.run_background(jobs.detections_job(str(case.dir), self.win.examiner,
                                                            self.engine.currentText().lower(), path))
