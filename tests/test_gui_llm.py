# FILE: tests/test_gui_llm.py
"""T-045e: LLM assistant window (offscreen; CLI job in-process against a fake local server)."""
import json
import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QPlainTextEdit

from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.gui import assistant_model as am
from analizator.gui import jobs, runner
from analizator.llm import config

pytestmark = pytest.mark.integration

REPLY = {"answer": "<b>Persistence</b> found‮", "gaps": [],
         "claims": [{"text": "daemon installed", "refs": ["A1"]}, {"text": "x", "refs": ["A9"]}],
         "attack": [{"technique": "T1543.004", "reason": "LaunchDaemon", "refs": ["A1"]}]}


class Srv(BaseHTTPRequestHandler):
    def _json(self, obj: object) -> None:
        raw = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        self._json({"data": [{"id": "local-8b"}]})

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self._json({"model": "local-8b", "choices": [{"message": {"content": json.dumps(REPLY)},
                                                      "finish_reason": "stop"}]})

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance() or QApplication([])
    assert isinstance(app, QApplication)
    return app


@pytest.fixture
def llm(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Srv)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
    monkeypatch.setenv(config.ENV_URL, url)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    yield url
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def case_dir(tmp_path: Path) -> str:
    c = Case(str(tmp_path / "c.noindex"), "tester", True)
    c.db.add_artifact(Artifact("launchd", "persistence", "/Library/LaunchDaemons/x.plist",
                               1_760_000_000 * 10**9, {"severity": "high"}, ("T1543.004",)))
    c.close()
    return str(tmp_path / "c.noindex")


def test_llm_job_validation() -> None:
    assert jobs.llm_job("C", "summary", "me").args == (
        "llm", "summary", "--case", "C", "--examiner", "me", "--json", "--lang", "en")
    assert jobs.llm_job("C", "ask", question=" why? ").args[-1] == "why?"
    assert jobs.llm_job("C", "explain", artifact=7, lang="pl").args[-2:] == ("--artifact", "7")
    for task, kw in (("ask", {"question": " "}), ("explain", {}), ("rm", {})):
        with pytest.raises(ValueError):
            jobs.llm_job("C", task, **kw)  # type: ignore[arg-type]


def test_model_render_and_refs() -> None:
    doc = {"generated_by_llm": True, "model": "m", "answer": "a",
           "claims": [{"text": "t", "refs": ["A1", "N2"], "verified": True},
                      {"text": "u", "refs": [], "verified": False}],
           "attack": [{"tid": "T1059", "name": "Cmd", "reason": "r", "refs": ["A1", "A3"]}],
           "gaps": ["g"], "dropped_refs": ["A9"], "dropped_tids": []}
    text = am.render(doc)
    assert "t [A1, N2]" in text and "UNVERIFIED" in text and "Removed" in text
    assert am.refs(doc) == ["A1", "N2", "A3"]
    assert am.parse_output(["LLM summary", json.dumps(doc, indent=1)]) == doc
    with pytest.raises(ValueError):
        am.parse_output(['{"answer": "not marked"}'])


def test_history_of_old_case_is_empty(tmp_path: Path) -> None:
    import sqlite3

    sqlite3.connect(tmp_path / "case.db").close()
    assert am.history(str(tmp_path)) == []


def test_window_asks_and_shows_plain_text(qapp: QApplication, llm: str, case_dir: str,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    from analizator.gui.app import MainWindow
    from analizator.gui.assistant_dialog import AssistantDialog

    win = MainWindow(case=case_dir)
    try:
        assert win.actions_by_name["assistant"].isEnabled()
        dlg = AssistantDialog(win)
        assert dlg.ask() == 1 and dlg.history.count() == 0
        dlg.consent.setChecked(True)
        assert not dlg.include_notes.isChecked() and not dlg.include_details.isChecked()
        dlg.include_notes.setChecked(True)
        assert not dlg.consent.isChecked()
        dlg.include_notes.setChecked(False)
        dlg.consent.setChecked(True)
        assert dlg.ask() == 0
        assert not dlg.consent.isChecked()
        text = dlg.answer_view.toPlainText()
        assert isinstance(dlg.answer_view, QPlainTextEdit) and dlg.answer_view.isReadOnly()
        assert text.startswith("<b>Persistence</b> found") and "‮" not in text
        assert "local-8b" in dlg.banner.text()
        assert [dlg.cited.item(i).text() for i in range(dlg.cited.count())] == ["A1"]
        assert dlg.history.count() == 1
        shown: list[str] = []
        monkeypatch.setattr(win.artifacts, "show_text", lambda row, key, *a, **kw: shown.append(row["id"]))
        assert dlg.open_ref("A1") and shown and not dlg.open_ref("N1")
        dlg.task.setCurrentIndex(3)  # explain without a selected artifact
        monkeypatch.setattr("PySide6.QtWidgets.QMessageBox.information", lambda *a: None)
        assert dlg.ask() == 1
        dlg.close()
    finally:
        win.close()


def test_settings_window_tests_and_saves(qapp: QApplication, llm: str, case_dir: str,
                                         monkeypatch: pytest.MonkeyPatch) -> None:
    from analizator.gui.app import MainWindow
    from analizator.gui.llm_settings import LlmSettingsDialog

    win = MainWindow(case=case_dir)
    try:
        assert win.actions_by_name["llm_settings"].isEnabled()
        seen: list[jobs.Job] = []

        def run(job: jobs.Job) -> tuple[int, list[str]]:
            seen.append(job)
            return runner.run_job(None, job)

        dlg = LlmSettingsDialog(win, run)
        dlg.profile.setCurrentIndex(0)  # Splash
        dlg._profile_chosen()
        assert dlg.url.text() == "http://127.0.0.1:8000/v1"
        dlg.url.setText(llm)
        dlg._sync_profile()
        assert dlg.profile.currentData() == ""  # custom
        dlg.key.setText("s3cret")
        assert dlg.test_connection() == 0
        assert dlg.model.currentText() == "local-8b" and "local-8b" in dlg.status.text()
        dlg.reasoning.setCurrentIndex(dlg.reasoning.findData("none"))
        dlg.timeout.setValue(900)
        assert dlg.save() == 0
        assert all("s3cret" not in " ".join(j.args) for j in seen)
        cfg = config.load_file()
        assert (cfg.endpoint, cfg.model, cfg.reasoning_effort, cfg.timeout_s, cfg.api_key) == (
            llm, "local-8b", "none", 900, "s3cret")
        path = config.config_path()
        assert path.stat().st_mode & 0o077 == 0
        dlg2 = LlmSettingsDialog(win, run)
        assert dlg2.clear_key.isVisibleTo(dlg2) and dlg2.key.text() == ""
        dlg2.clear_key.setChecked(True)
        assert dlg2.save() == 0 and config.load_file().api_key == ""
    finally:
        win.close()


def test_report_offers_llm_only_when_answers_exist(qapp: QApplication, llm: str, case_dir: str,
                                                       tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    from PySide6.QtWidgets import QDialog

    from analizator.gui.app import MainWindow
    from analizator.gui.assistant_dialog import AssistantDialog
    from analizator.gui.report_preview import ReportPreview

    asked: list[bool] = []

    def accept(box: ReportPreview) -> QDialog.DialogCode:
        assert not box.include_llm.isChecked()
        if box.include_llm.isEnabled():
            asked.append(True)
            box.include_llm.setChecked(True)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(ReportPreview, "exec", accept)
    win = MainWindow(case=case_dir)
    try:
        monkeypatch.setattr("analizator.gui.case_tabs.message", lambda *a, **k: None)
        assert win.ct.export_report(str(tmp_path / "a.html")) == 0 and not asked
        dlg = AssistantDialog(win)
        dlg.consent.setChecked(True)
        assert dlg.ask() == 0
        assert win.ct.export_report(str(tmp_path / "b.html")) == 0 and asked
        assert "not evidence" in (tmp_path / "b.html").read_text()
    finally:
        win.close()
