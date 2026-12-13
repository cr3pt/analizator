# FILE: src/analizator/gui/llm_settings.py
"""Analysis > LLM settings...: endpoint, model, key, reasoning, limits of the local LLM (T-045g).

Saving runs `analizator llm config` and the connection test `analizator llm status --json` in a
child process, like every GUI action; the key travels only in the child's environment.
"""
import json
from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from analizator.gui import jobs, runner
from analizator.gui.i18n import tr
from analizator.llm import config

RunJob = Callable[[jobs.Job], tuple[int, list[str]]]
CUSTOM = "Custom"


class LlmSettingsDialog(QDialog):
    def __init__(self, parent: QWidget | None, run_job: RunJob | None = None) -> None:
        super().__init__(parent)
        self._run_job = run_job or (lambda job: runner.run_job(self, job))
        self.setWindowTitle(tr("LLM settings"))
        self.resize(640, 0)
        cfg = config.load_file()
        self.profile = QComboBox()
        for name, url in config.PRESETS.items():
            self.profile.addItem(f"{name}  {url}", url)
        self.profile.addItem(tr(CUSTOM), "")
        self.url = QLineEdit(cfg.endpoint)
        self.url.textEdited.connect(self._sync_profile)
        self.profile.activated.connect(self._profile_chosen)
        self.model = QComboBox()
        self.model.setEditable(True)
        self.model.setCurrentText(cfg.model)
        if (edit := self.model.lineEdit()) is not None:
            edit.setPlaceholderText(tr("empty = the only model on the server"))
        test = QPushButton(tr("Test connection"))
        test.clicked.connect(self.test_connection)
        model_row = QHBoxLayout()
        model_row.addWidget(self.model, 1)
        model_row.addWidget(test)
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText(tr("saved (leave empty to keep)") if cfg.api_key
                                    else tr("none (only if the server was started with a key)"))
        self.clear_key = QCheckBox(tr("Remove the saved key"))
        self.clear_key.setVisible(bool(cfg.api_key))
        self.reasoning = QComboBox()
        for value in config.REASONING:
            self.reasoning.addItem(tr("model default") if not value else value, value)
        self.reasoning.setCurrentIndex(config.REASONING.index(cfg.reasoning_effort))
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(1, 3600)
        self.timeout.setDecimals(0)
        self.timeout.setSuffix(" s")
        self.timeout.setValue(cfg.timeout_s)
        self.context = QSpinBox()
        self.context.setRange(1000, 2_000_000)
        self.context.setSingleStep(8000)
        self.context.setValue(cfg.context_chars)
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        hint = QLabel(tr("LLM_SETTINGS_HINT"))
        hint.setTextFormat(Qt.TextFormat.PlainText)
        hint.setWordWrap(True)
        form = QFormLayout()
        form.addRow(tr("Server:"), self.profile)
        form.addRow(tr("Local endpoint:"), self.url)
        form.addRow(tr("Model:"), model_row)
        form.addRow(tr("API key:"), self.key)
        form.addRow("", self.clear_key)
        form.addRow(tr("Reasoning:"), self.reasoning)
        form.addRow(tr("Time limit:"), self.timeout)
        form.addRow(tr("Context (characters):"), self.context)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save
                                   | QDialogButtonBox.StandardButton.Cancel)
        for kind, text in ((QDialogButtonBox.StandardButton.Save, "Save"),
                           (QDialogButtonBox.StandardButton.Cancel, "Cancel")):
            if (button := buttons.button(kind)) is not None:
                button.setText(tr(text))
        buttons.accepted.connect(self.save)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(hint)
        lay.addLayout(form)
        lay.addWidget(self.status)
        lay.addWidget(buttons)
        self._sync_profile()

    def _profile_chosen(self, _index: int = 0) -> None:
        if url := self.profile.currentData():
            self.url.setText(url)

    def _sync_profile(self, _text: str = "") -> None:
        i = self.profile.findData(self.url.text().strip().rstrip("/"))
        self.profile.setCurrentIndex(i if i >= 0 else self.profile.count() - 1)

    def test_connection(self) -> int:
        code, lines = self._run_job(jobs.llm_status_job(self.url.text(), self.model.currentText(),
                                                        self.key.text() or None))
        try:
            doc = json.loads("\n".join(lines)[("\n".join(lines)).find("{"):])
        except ValueError:
            doc = {}
        if code == 0 and doc.get("reachable"):
            models = [str(m) for m in doc.get("models", [])]
            current = self.model.currentText()
            self.model.clear()
            self.model.addItems(models)
            self.model.setCurrentText(current or (models[0] if len(models) == 1 else ""))
            self.status.setText(tr("Connected. Models on the server:") + " " + ", ".join(models))
        else:
            self.status.setText(tr("No connection:") + " " + str(doc.get("message") or "\n".join(lines)))
        return code

    def save(self) -> int:
        job = jobs.llm_config_job(self.url.text(), self.model.currentText(), self.timeout.value(),
                                  self.context.value(), self.reasoning.currentData(),
                                  self.key.text() or None, self.clear_key.isChecked())
        code, lines = self._run_job(job)
        if code == 0:
            self.accept()
        else:
            self.status.setText("\n".join(lines))
        return code
