"""Chronological navigation over the current incident table, without a widget per artifact."""
import json
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from analizator.gui.event_details import Indicators, artifact_preview
from analizator.gui.filter_popup import evidence_tooltip
from analizator.gui.i18n import tr
from analizator.gui.incident_links import reconstruct

_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="incident-links")


def describe(row):
    try:
        data = json.loads(row.get("detail", ""))
    except (ValueError, TypeError, RecursionError):
        data = {}
    fallback = row.get("summary") or row["kind"]
    if not isinstance(data, dict):
        data = {}
    title, values = artifact_preview(data, row["kind"], row["path"], fallback)
    if row["path"]:
        values.setdefault(row["path"], tr("Path"))
    origin = row.get("_source_origin")
    source = str(data.get("computer") or row["module"])
    if isinstance(origin, dict):
        source += f" · #{origin.get('evidence_id')} P{origin.get('partition')} V{origin.get('volume')}"
    return title, source, values


class Card(QPushButton):
    def __init__(self):
        super().__init__()
        self.lines = []
        self.setCheckable(True)
        self.setMinimumHeight(86)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet("""
            QPushButton { text-align:left; padding:7px; border:1px solid palette(mid);
                          border-radius:6px; background:palette(base); color:palette(text); }
            QPushButton:hover, QPushButton:focus { border:2px solid palette(highlight); }
            QPushButton:checked { background:palette(highlight); color:palette(highlighted-text); }
        """)

    def bind(self, row, links):
        title, source, values = describe(row)
        self.lines = [f"#{row['id']}  ·  {row['time']}", title, source,
                      f"{row.get('severity', '')}  ·  {row['path']}"]
        auto = sum(edge.automatic for edge in links)
        if links:
            self.lines.append(" · ".join(f"{tr(label)} {n}" for label, n in (
                ("Automatic", auto), ("To verify", len(links)-auto)) if n))
        tip = "\n".join(self.lines + [f"{k} = {v}" for v, k in values.items()])
        if links:
            edge = links[0]
            tip = f"#{edge.source} → #{edge.target} · {tr(edge.reason)}\n" + tip
        self.setToolTip(evidence_tooltip(tip[:2000]))
        self.setAccessibleName(" · ".join(self.lines))
        self.fit()

    def fit(self):
        metrics = self.fontMetrics()
        width = max(1, self.width() - 24)
        self.setMinimumHeight(5 * metrics.lineSpacing() + 22)
        lines = list(self.lines)
        if lines and metrics.horizontalAdvance(lines[1]) > width:
            # Keep the destination visible when there is no space for the event label.
            caption, _, value = lines[1].partition(" · ")
            if caption in (tr("DNS query"), tr("Outbound connection"), tr("Inbound connection"),
                           tr("Network connection"), tr("Scheduled task created")) and value:
                lines[1] = value
        self.setText("\n".join(metrics.elidedText(line, Qt.TextElideMode.ElideMiddle, width)
                               .replace("&", "&&") for line in lines))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.fit()


class IncidentCards(QWidget):
    def __init__(self, table):
        super().__init__(table)
        self.table = table
        self.order = []
        self.offset = 0
        self.dirty = True
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        nav = QHBoxLayout()
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        nav.addWidget(self.status, 1)
        self.prev = QPushButton(tr("Earlier events"))
        self.next = QPushButton(tr("Later events"))
        nav.addWidget(self.prev)
        nav.addWidget(self.next)
        box.addLayout(nav)
        ribbon = QHBoxLayout()
        self.cards = [Card() for _ in range(4)]
        for position, card in enumerate(self.cards):
            ribbon.addWidget(card, 1)
            card.clicked.connect(lambda _, i=position: self.pick(i))
        box.addLayout(ribbon)
        self.links = {}
        self.source = self.job = self.link_error = None
        self.poll = QTimer(self)
        self.poll.timeout.connect(self.finish_links)
        actions = QHBoxLayout()
        self.relations = QComboBox()
        self.relations.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.follow = QPushButton(tr("Open linked event"))
        self.follow.clicked.connect(self.follow_link)
        self.relations.currentIndexChanged.connect(self.link_tip)
        actions.addWidget(self.relations, 1)
        actions.addWidget(self.follow)
        box.addLayout(actions)
        self.indicators = Indicators()
        box.addLayout(self.indicators)
        self.prev.clicked.connect(lambda: self.page(-1))
        self.next.clicked.connect(lambda: self.page(1))
        table.model.modelReset.connect(self.reset)
        table.view.selectionModel().selectionChanged.connect(self.sync)

    def link_tip(self, index):
        self.relations.setToolTip(evidence_tooltip(self.relations.currentText()))
        self.follow.setEnabled(self.relations.currentData() is not None)

    def show_links(self, selected):
        self.relations.clear()
        if self.job:
            self.relations.addItem(tr("Finding causal links…"))
        elif self.link_error:
            self.relations.addItem(self.link_error)
        elif not selected:
            self.relations.addItem(tr("Select an event to inspect causal links"))
        else:
            ident = selected["id"]
            for edge in self.links.get(ident, ()):
                label = tr("Automatic" if edge.automatic else "To verify")
                text = f"{label} · #{edge.source} → #{edge.target} · {tr(edge.reason)}"
                self.relations.addItem(text, edge.other(ident))
            if not self.relations.count():
                self.relations.addItem(tr("No recorded link for this event"))

    def follow_link(self):
        target = self.relations.currentData()
        if target is None:
            return
        for index, row in enumerate(self.table.model.rows):
            if row["id"] == target:
                self.table.view.selectRow(index)
                self.table.view.scrollTo(self.table.model.index(index, 0))
                return
        # The counterpart is outside the current filters. Preserve the analyst's view.
        self.table.locate.emit(target)

    def finish_links(self):
        if self.job is None or not self.job.done():
            return
        self.poll.stop()
        job, self.job = self.job, None
        try:
            self.links = job.result()
        except Exception as exc:
            self.link_error = tr("Link analysis failed") + " · " + str(exc)
        if self.dirty:
            return
        self.render()
        self.show_links(self.table.selected())

    def reset(self):
        if self.source is not self.table.all_rows:
            self.poll.stop()
            if self.job:
                self.job.cancel()
            self.source = self.job = self.link_error = None
            self.links = {}
        self.show_links(None)
        self.order = []
        self.offset = 0
        self.dirty = True
        self.indicators.show_values({})
        for card in self.cards:
            card.hide()
            card.lines = []
            card.setText("")
            card.setToolTip("")
            card.setAccessibleName("")
        if self.isVisible():
            self.rebuild()

    def showEvent(self, event):
        super().showEvent(event)
        if self.dirty:
            self.rebuild()

    def rebuild(self):
        if self.source is not self.table.all_rows:
            self.source = self.table.all_rows
            if self.source:
                self.job = _POOL.submit(reconstruct, self.source)
                self.poll.start(75)
        rows = self.table.model.rows
        self.order = sorted((i for i, row in enumerate(rows) if type(row.get("ts_ns")) is int),
                            key=lambda i: (rows[i]["ts_ns"], rows[i]["id"]))
        self.dirty = False
        self.render()
        self.sync()

    def page(self, direction):
        offset = self.offset + direction * len(self.cards)
        if 0 <= offset < len(self.order):
            self.table.view.clearSelection()
            self.offset = offset
            self.render()

    def render(self):
        count = len(self.order)
        end = min(count, self.offset + len(self.cards))
        caption = tr("Incident reconstruction")
        self.status.setText(f"{caption}  ·  {self.offset+1}–{end} / {count}" if count else
                            caption + "  ·  " + tr("No dated events in this view"))
        self.prev.setEnabled(self.offset > 0)
        self.next.setEnabled(end < count)
        selected = self.table.selected()
        for i, card in enumerate(self.cards, self.offset):
            card.setVisible(i < end)
            if i < end:
                row = self.table.model.rows[self.order[i]]
                card.bind(row, self.links.get(row["id"], ()))
                card.setChecked(row is selected)

    def pick(self, position):
        index = self.order[self.offset + position]
        self.table.view.selectRow(index)
        self.table.view.scrollTo(self.table.model.index(index, 0))
        self.cards[position].setChecked(True)

    def sync(self):
        if self.dirty:
            return
        selected = self.table.selected()
        self.show_links(selected)
        self.indicators.show_values(describe(selected)[2] if selected else {})
        if selected and type(selected.get("ts_ns")) is int:
            index = self.table.view.selectionModel().selectedRows()[0].row()
            page = self.order.index(index) // len(self.cards)
            if page != self.offset // len(self.cards):
                self.offset = page * len(self.cards)
                self.render()
                return
        for i, card in enumerate(self.cards, self.offset):
            card.setChecked(i < len(self.order) and self.table.model.rows[self.order[i]] is selected)
