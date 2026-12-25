"""The real GUI report action previews local data without writing or sending it."""
import os
from contextlib import closing

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QDialog

from analizator.commands import Case
from analizator.contracts import Artifact, ImageInfo
from analizator.gui import case_tabs
from analizator.gui.app import MainWindow
from analizator.gui.report_preview import ReportPreview


@pytest.fixture
def case_window(tmp_path):
    app = QApplication.instance() or QApplication([])
    path = tmp_path / "report-sample.noindex"
    with closing(Case(str(path), "Ada", allow_indexing=False)) as case:
        ident = case.db.add_evidence(ImageInfo("/local/evidence-<img src=secret>.E01", 100, "e01"))
        case.db.add_note("evidence", str(ident), "A notebook observation", "Ada")
        case.db.add_note("evidence", str(ident), "An examiner conclusion", "Ada", limitations="No other hosts")
        for i in range(2):
            case.db.add_artifact(Artifact("offline", "synthetic", f"/record-{i}", i, {"random": "RAW ONLY"}))
        case.db.add_llm_answer({
            "created_ns": 10, "task": "triage", "question": "Case question", "artifact_id": None,
            "provider": "local", "endpoint": "http://localhost", "model": "dummy",
            "prompt": "PROMPT NOT SHOWN", "prompt_sha256": "0"*64, "reply": "REPLY NOT SHOWN",
            "reply_sha256": "0"*64, "answer_json": '{"answer":"Example model output"}',
            "context_refs": "[]", "selection": "{}", "examiner": "Ada",
        })
    win = MainWindow(case=str(path), tz="Europe/Warsaw")
    app.processEvents()
    yield win, path
    win.close()


def test_report_preview_and_cancel_are_read_only(case_window, monkeypatch):
    win, case = case_window
    before = {p.name: p.read_bytes() for p in case.iterdir() if p.is_file()}
    out = case / "report.html"
    monkeypatch.setattr(case_tabs, "pick_save", lambda *_: str(out))
    monkeypatch.setattr(win, "run", lambda *_: pytest.fail("cancel must not run a job"))

    def cancel(dialog):
        text = dialog.body.toPlainText()
        assert dialog.body.isReadOnly()
        assert "/local/evidence-<img src=secret>.E01" in text
        assert "A notebook observation" in text and "An examiner conclusion" in text
        assert "No other hosts" in text
        assert "/record-0" in text and "/record-1" in text
        assert "RAW ONLY" not in text and "PROMPT NOT SHOWN" not in text and "REPLY NOT SHOWN" not in text
        assert dialog.include_llm.isEnabled() and not dialog.include_llm.isChecked()
        assert dialog.options().max_rows == 10_000
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(ReportPreview, "exec", cancel)
    assert win.ct.export_report() == 1
    assert {p.name: p.read_bytes() for p in case.iterdir() if p.is_file()} == before
    assert not out.exists()


def test_accepted_review_controls_output_format_limit_and_llm(case_window, monkeypatch):
    win, case = case_window
    out = case / "report.json"
    jobs = []
    monkeypatch.setattr(case_tabs, "pick_save", lambda _parent, _title, filters:
                        str(out) if "JSON (*.json)" in filters else "")
    monkeypatch.setattr(win, "run", lambda job: jobs.append(job) or 0)
    monkeypatch.setattr(case_tabs, "message", lambda *_a, **_kw: None)

    def accept(dialog):
        dialog.rows.setValue(1)
        dialog.include_llm.setChecked(True)
        assert "/record-0" in dialog.body.toPlainText() and "/record-1" not in dialog.body.toPlainText()
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(ReportPreview, "exec", accept)
    assert win.ct.export_report() == 0
    job, = jobs
    args = list(job.args)
    assert args[args.index("--format") + 1] == "json"
    assert args[args.index("--max-rows") + 1] == "1"
    assert "--include-llm" in args
    assert args[args.index("--out") + 1] == str(out)
    assert "PROMPT NOT SHOWN" not in args and "REPLY NOT SHOWN" not in args
