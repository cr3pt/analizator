"""One SQLite transaction per import, with unchanged CLI replay semantics."""
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from analizator.audit import verify
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.commands import Case
from analizator.detect.external import KIND, parse_export


def _case(tmp_path):
    path = tmp_path / "test.noindex"
    case = Case(str(path), "exam", False)
    case.close()
    return path


def _write(export, *titles):
    export.write_bytes(json.dumps([{"RuleTitle": title} for title in titles]).encode())


def _titles(path):
    db = CaseDB(str(path))
    try:
        return [r["data"]["title"] for r in db.artifacts(KIND)]
    finally:
        db.close()


@pytest.mark.parametrize("failure", ["sqlite", "interrupt"])
def test_failed_second_write_rolls_back_whole_cli_import(tmp_path, capsys, monkeypatch, failure):
    case = _case(tmp_path)
    audit = case / "audit.jsonl"
    export = tmp_path / "detections.json"
    argv = ["import-detections", "--case", str(case), "--engine", "hayabusa", "--input", str(export), "--json"]
    _write(export, "Previous")
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["stored"] == 1
    before = audit.read_bytes()
    _write(export, "First", "Second")

    if failure == "sqlite":
        connection = sqlite3.connect(case / "case.db")
        try:
            with connection:
                connection.execute("""
                    CREATE TRIGGER fail_second BEFORE INSERT ON artifacts
                    WHEN NEW.kind = 'external_detection' AND json_extract(NEW.data,'$.title') = 'Second'
                    AND EXISTS (SELECT 1 FROM artifacts WHERE json_extract(data,'$.title') = 'First')
                    BEGIN SELECT RAISE(ABORT, 'test second insert failed'); END
                """)
            assert main(argv) == 1
            assert "test second insert failed" in capsys.readouterr().err
        finally:
            with connection:
                connection.execute("DROP TRIGGER fail_second")
            connection.close()
    else:
        original = CaseDB._insert_artifact
        attempted = []

        def interrupt(db, art):
            attempted.append(art.data["title"])
            if art.data["title"] == "Second":
                raise KeyboardInterrupt
            return original(db, art)

        with monkeypatch.context() as patch:
            patch.setattr(CaseDB, "_insert_artifact", interrupt)
            with pytest.raises(KeyboardInterrupt):
                main(argv)
        assert attempted == ["First", "Second"]

    assert _titles(case / "case.db") == ["Previous"]
    assert audit.read_bytes() == before and verify(str(audit)).ok
    for expected in (2, 0):
        assert main(argv) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["stored"] == expected and summary["duplicates_exact"] == 2 - expected
    assert _titles(case / "case.db") == ["Previous", "First", "Second"]
    assert verify(str(audit)).ok


def test_second_writer_rechecks_duplicates_inside_transaction(tmp_path):
    case = _case(tmp_path)
    path = str(case / "case.db")
    parsed = parse_export("hayabusa", b'[{"RuleTitle":"First"},{"RuleTitle":"Second"}]', [], "export.json")
    ready = Barrier(2)

    def store():
        db = CaseDB(path)
        try:
            ready.wait(timeout=5)
            result = db.append_external_results(parsed, actor="exam", target="export.json")
            return len(result.new), result.duplicates_exact
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(store), pool.submit(store)
        assert sorted((first.result(timeout=10), second.result(timeout=10))) == [(0, 2), (2, 0)]
    assert _titles(path) == ["First", "Second"]
