# FILE: src/analizator/gui/assistant_dialog.py
"""Analysis > LLM assistant...: ask a local model about the open case (T-045e, SPEC §7).

The query runs as `analizator llm <task> --json` in a child process (same audit as the CLI). The
answer is untrusted text: shown only in a read-only QPlainTextEdit under a fixed banner; cited
records are listed separately and open the artifact from the case, never anything from evidence.
"""
import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from analizator.gui import assistant_model as am
from analizator.gui import jobs, runner
from analizator.gui.i18n import language, tr
from analizator.llm import config

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

TASKS = (("summary", "Summary of the case"), ("ask", "Ask a question"),
         ("hypotheses", "Hypotheses and ATT&CK"), ("explain", "Explain the selected artifact"))
RunJob = Callable[[jobs.Job], tuple[int, list[str]]]


def _plain_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


class AssistantDialog(QDialog):
    def __init__(self, win: MainWindow, run_job: RunJob | None = None, *,
                 selection: tuple[str, dict[str, Any]] | None = None) -> None:
        super().__init__(win)
        self.win = win
        self.selection = selection
        self.case = win.case
        self.original_target = win._vm_open_target() if selection and selection[0] == "explain-files" else None
        self._run_job = run_job or (lambda job: runner.run_job(self, job))
        self.setWindowTitle(tr("LLM assistant"))
        self.resize(1000, 640)
        self.task = QComboBox()
        if selection:
            name = selection[0]
            self.task.addItem(tr("Explain selected findings" if name == "explain-selected"
                                 else "Explain file origin and purpose"), name)
        else:
            for key, text in TASKS:
                self.task.addItem(tr(text), key)
        self.question = QLineEdit()
        self.question.setPlaceholderText(tr("Question about the case"))
        self.question.returnPressed.connect(self.ask)
        self.task.currentIndexChanged.connect(self._task_changed)
        run = QPushButton(tr("Run"))
        run.clicked.connect(self.ask)
        top = QHBoxLayout()
        for tw in (self.task, self.question, run):
            top.addWidget(tw)
        top.setStretch(1, 1)
        self.banner = _plain_label(tr("LLM_HINT"))
        self.banner.setObjectName("llmBanner")
        font = self.banner.font()
        font.setBold(True)
        self.banner.setFont(font)
        self.answer_view = QPlainTextEdit()
        self.answer_view.setReadOnly(True)
        self.cited = QListWidget()
        self.cited.itemDoubleClicked.connect(lambda item: self.open_ref(item.text()))
        self.history = QListWidget()
        self.history.itemClicked.connect(self._history_clicked)
        side = QWidget()
        side_lay = QVBoxLayout(side)
        side_lay.setContentsMargins(0, 0, 0, 0)
        for w in (QLabel(tr("Cited records (double click)")), self.cited, QLabel(tr("History")),
                  self.history):
            side_lay.addWidget(w)
        split = QSplitter()
        split.addWidget(self.answer_view)
        split.addWidget(side)
        split.setStretchFactor(0, 3)
        lay = QVBoxLayout(self)
        lay.addLayout(top)
        self.consent = QCheckBox("Wyślij kontekst sprawy z tym zapytaniem" if language() == "pl"
                                 else "Send case context with this request")
        lay.addWidget(self.consent)
        pl = language() == "pl"
        self.include_notes = QCheckBox("Dołącz notatki analityka" if pl else "Include analyst notes")
        self.include_details = QCheckBox("Dołącz nazwy dowodów, sumy, ścieżki i dane artefaktów" if pl
                                        else "Include evidence names, hashes, paths and artifact data")
        for choice in (self.include_notes, self.include_details):
            choice.toggled.connect(lambda: self.consent.setChecked(False))
        if selection:
            self.question.hide()
            self.task.setEnabled(False)
            field = "artifact_ids" if selection[0] == "explain-selected" else "files"
            count = len(selection[1][field])
            self.consent.setText(tr("Send the selected context to the local model"))
            lay.addWidget(_plain_label(tr("Selected items: {n}").format(n=count)))
            lay.addWidget(_plain_label(tr("Only collected records for the selection are sent, with paths and scan "
                                           "details. No original files or analyst notes. The prompt and answer "
                                           "are kept in case history.")))
        else:
            lay.addWidget(self.include_notes)
            lay.addWidget(self.include_details)
            lay.addWidget(_plain_label(
                "Zawsze wysyłane: podsumowanie, typy i czasy artefaktów oraz treść pytania. "
                "Prompt i odpowiedź zostają w historii sprawy." if pl else
                "Always sent: summary, artifact types and times, and question text. "
                "The prompt and answer are kept in case history."))
        lay.addWidget(_plain_label(
            "Lokalna usługa LLM może zapisać dane sprawy lub przesłać je dalej, także do chmury."
            if language() == "pl" else
            "The local LLM service can store case records or forward them, including to the cloud."))
        lay.addWidget(self.banner)
        lay.addWidget(split, 1)
        lay.addLayout(self._settings())
        self._task_changed()
        self.refresh_history()

    def _settings(self) -> QHBoxLayout:
        self.server = _plain_label("")
        button = QPushButton(tr("LLM settings..."))
        button.clicked.connect(self.open_settings)
        row = QHBoxLayout()
        row.addWidget(self.server, 1)
        row.addWidget(button)
        self._show_server()
        return row

    def _show_server(self) -> None:
        self.consent.setChecked(False)
        self._endpoint = ""
        try:
            cfg = config.load()
            self._endpoint = cfg.endpoint
            model = cfg.model or tr("the only model on the server")
            self.server.setText(f"{tr('Local endpoint:')} {cfg.endpoint}  {tr('Model:')} {model}")
        except ValueError as exc:
            self.server.setText(str(exc))

    def open_settings(self) -> None:
        from analizator.gui.llm_settings import LlmSettingsDialog

        LlmSettingsDialog(self, self._run_job).exec()
        self._show_server()

    def _task_changed(self, _index: int = 0) -> None:
        self.question.setEnabled(self.task.currentData() == "ask")

    def _selected_artifact(self) -> int | None:
        row = self.win.artifacts.selected()
        return int(row["id"]) if row and str(row.get("id", "")).isdigit() else None

    def ask(self) -> int:
        if self.win.case is None:
            QMessageBox.information(self, tr("LLM assistant"), tr("Open a case first."))
            return 1
        if self.selection is not None:
            return self._ask_selection()
        try:
            job = jobs.llm_job(str(self.win.case.dir), self.task.currentData(), self.win.examiner,
                               self.question.text(), self._selected_artifact(), language())
        except ValueError as exc:
            QMessageBox.information(self, tr("LLM assistant"), tr(str(exc)))
            return 1
        if not self._endpoint or not self.consent.isChecked():
            self.consent.setFocus()
            return 1
        self.consent.setChecked(False)
        omit = [flag for flag, choice in (("--omit-notes", self.include_notes),
                                         ("--omit-artifact-details", self.include_details))
                if not choice.isChecked()]
        job = replace(job, args=(*job.args[:2], "--send-case-context", "--llm-url", self._endpoint,
                                 *omit, *job.args[2:]))
        code, lines = self._run_job(job)
        if code != 0:
            self.answer_view.setPlainText("\n".join(lines))
            return code
        try:
            self.show_answer(am.parse_output(lines))
        except ValueError as exc:
            self.answer_view.setPlainText(f"{exc}\n\n" + "\n".join(lines))
            return 1
        self.refresh_history()
        return 0

    def _ask_selection(self) -> int:
        if self.case is None or self.case is not self.win.case or not self._endpoint or not self.consent.isChecked():
            self.consent.setFocus()
            return 1
        assert self.selection is not None
        task, selected = self.selection
        if task == "explain-files":
            allowed = self.original_target == self.win._vm_open_target() and self.win.finding_menus.files_ready()
        else:
            ids = set(selected["artifact_ids"])
            rows = [r for r in self.win.artifacts.all_rows if r["id"] in ids]
            allowed = len(rows) == len(ids) and self.win.finding_menus.explainable(rows)
        if not allowed or self.win.scanning:
            self.consent.setChecked(False)
            self.answer_view.setPlainText(tr("Available after a successful full scan."))
            return 1
        self.consent.setChecked(False)
        try:
            from analizator.private_output import private_opener

            with TemporaryDirectory(prefix="analizator-llm-") as directory:
                request = Path(directory) / "selection.json"
                with open(request, "x", encoding="utf-8", opener=private_opener) as stream:
                    json.dump(selected, stream, ensure_ascii=True)
                job = jobs.llm_selection_job(str(self.case.dir), task, str(request), self.win.examiner, language())
                job = replace(job, args=(*job.args[:2], "--send-case-context", "--llm-url", self._endpoint,
                                         *job.args[2:]))
                code, lines = self._run_job(job)
            if code != 0:
                self.answer_view.setPlainText("\n".join(lines))
                return code
            self.show_answer(am.parse_output(lines))
            self.refresh_history()
            return 0
        except (OSError, ValueError) as exc:
            self.answer_view.setPlainText(str(exc))
            return 1

    def show_answer(self, doc: dict[str, Any]) -> None:
        self.banner.setText(am.banner(str(doc.get("model", "?"))))
        self.answer_view.setPlainText(am.render(doc))
        self.cited.clear()
        self.cited.addItems(am.refs(doc))

    def refresh_history(self) -> None:
        self.history.clear()
        if self.win.case is None:
            return
        for h in am.history(str(self.win.case.dir)):
            item = QListWidgetItem(f"#{h['id']} {h['task']} {h['question'][:60]}")
            item.setData(Qt.ItemDataRole.UserRole, h["doc"])
            self.history.addItem(item)

    def _history_clicked(self, item: QListWidgetItem) -> None:
        self.show_answer(item.data(Qt.ItemDataRole.UserRole))

    def open_ref(self, ref: str) -> bool:
        """A<id>: show that artifact row of the case (Artifacts tab data), like a double click."""
        if not ref.startswith("A"):
            return False
        for row in self.win.artifacts.base_rows():
            if str(row.get("id")) == ref[1:]:
                self.win.artifacts.show_text(row, "detail")
                return True
        return False
