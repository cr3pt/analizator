import csv
import io
import json
import struct

import pytest

from analizator import commands_fs
from analizator.artifacts.evtx_file import HEADER
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.gui.casedata import CaseView, load_timeline
from analizator.gui.i18n import language, set_language
from tests.test_multihost_case import EPOCH, _fixture_backend, fixture_evtx

COMMAND = "notepad.exe"
TICKS = EPOCH * 10**7
STATUS = "evtx_record_status"


@pytest.fixture
def sample(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    fields = {"CommandLine": COMMAND}
    raw = bytearray(fixture_evtx("LAB", "Security", 1, [(TICKS, 4688, fields)] * 2))
    first_size, = struct.unpack_from("<I", raw, HEADER + 512 + 4)
    struct.pack_into("<I", raw, HEADER + 48, 512 + first_size)  # second record lives in chunk slack
    path = tmp_path / "security.evtx"
    path.write_bytes(raw)
    case_path = str(tmp_path / "status.noindex")
    flags = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "evtx"]
    assert main(["scan", str(path), "--case", case_path, "--json", *flags]) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"evtx": 2}

    case = Case(case_path, "tester", False)
    try:
        # Legacy or malformed marker does not become proof of an active record.
        case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "/old.evtx", TICKS * 100, {}))
        case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "/bad.evtx", TICKS * 100, {"recovered": 0}))
        case.db.add_artifact(Artifact("linux.journal", "journal_entry", "/system.journal", TICKS * 100,
                                      {"recovered": True, "cmdline": COMMAND}))
    finally:
        case.close()

    previous = language()
    set_language("pl")
    try:
        yield str(path), case_path
    finally:
        set_language(previous)


def _evtx_labels(rows):
    return {json.loads(r["detail"])["record_id"]: r[STATUS] for r in rows if r["path"].endswith("/security.evtx")}


def test_cli_evtx_status_csv_json_and_previous_exports(sample, tmp_path, capsys):
    path, case = sample
    args = ["timeline", path, "--case", case]
    assert main([*args, "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert _evtx_labels(rows) == {1: "active", 2: "recovered"}
    by_path = {r["path"]: r for r in rows}
    assert by_path["/old.evtx"][STATUS] == by_path["/bad.evtx"][STATUS] == "unknown"
    assert by_path["/system.journal"][STATUS] is None
    assert main([*args, "--format", "csv"]) == 0
    csv_rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert _evtx_labels(csv_rows) == {1: "active", 2: "recovered"}
    assert next(r for r in csv_rows if r["path"] == "/system.journal")[STATUS] == ""

    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps([{k: v for k, v in r.items() if k != STATUS} for r in rows]), encoding="utf-8")
    assert _evtx_labels(load_timeline(str(legacy))) == {1: "Rekord aktywny", 2: "Rekord odzyskany"}


def test_evtx_record_status_in_case_timeline_and_relations(sample, monkeypatch):
    from analizator.gui.incident import super_timeline

    _, case = sample
    rows = CaseView(case).artifacts()
    assert _evtx_labels(rows) == {1: "Rekord aktywny", 2: "Rekord odzyskany"}
    timeline, _ = super_timeline([], rows)
    assert _evtx_labels(timeline) == _evtx_labels(rows)

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from PySide6.QtCore import Qt

    from analizator.gui.relations_view import Relations

    app = widgets.QApplication.instance() or widgets.QApplication([])
    view = Relations()
    try:
        view.refresh(rows)
        view.populate()
        assert len(view.groups.model.rows) == 1
        members = view.members.model.rows
        assert _evtx_labels(members) == _evtx_labels(rows)
        assert [r[STATUS] for r in members if r["path"] == "/system.journal"] == [""]
        model = view.members.model
        index = [key for key, _ in model.columns].index(STATUS)
        assert model.headerData(index, Qt.Orientation.Horizontal) == "Status rekordu EVTX"
    finally:
        view.close()
        app.processEvents()
