"""Only SQLite may roll back a hot application journal, never a generic failed query."""
import sqlite3
import subprocess
import sys
from contextlib import closing

import pytest

from analizator.case_reader import case_rows
from analizator.gui.casedata import CaseView
from analizator.gui.model import load_artifacts
from analizator.known import Scope, read_known


def case(directory):
    path = directory / "case.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE evidence(id, path, format, size, sha256);
            INSERT INTO evidence VALUES (1, 'saved', 'raw', 12, '');
            CREATE TABLE artifacts(module, kind, source_path, timestamp_ns, data, attack);
            INSERT INTO artifacts VALUES ('m', 'k', '/saved', NULL, '{}', '[]');
            CREATE TABLE known_files(image, partition, volume, snapshot, path);
            INSERT INTO known_files VALUES ('image', 1, 0, '', '/saved');
        """)
    return path


def interrupt(path):
    subprocess.run([sys.executable, "-c", """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA cache_size=2")
db.execute("UPDATE evidence SET path='uncommitted'")
db.executemany("INSERT INTO evidence(path) VALUES (zeroblob(8000))", [()] * 100)
os._exit(0)
""", str(path)], check=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        with pytest.raises(sqlite3.OperationalError) as error:
            db.execute("SELECT * FROM evidence")
        assert error.value.sqlite_errorcode == sqlite3.SQLITE_READONLY_ROLLBACK


@pytest.mark.parametrize("first", ["view", "model", "known"])
def test_hot_journal_after_interruption(tmp_path, first):
    path = case(tmp_path)
    interrupt(path)
    if first == "model":
        assert load_artifacts(str(tmp_path))[0]["path"] == "/saved"
    elif first == "known":
        assert read_known(tmp_path, Scope("image", 1, 0, "")) == {"/saved"}
    assert [row.path for row in CaseView(str(tmp_path)).evidence()] == ["saved"]
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)


def test_no_creation_no_write_and_no_replay_of_sql(tmp_path):
    with pytest.raises(ValueError):
        list(case_rows(tmp_path, "SELECT 1"))
    assert not list(tmp_path.iterdir())
    path = case(tmp_path)
    before = path.read_bytes()
    assert CaseView(str(tmp_path)).evidence()[0].path == "saved"
    with pytest.raises(sqlite3.OperationalError):
        list(case_rows(tmp_path, "DELETE FROM evidence"))
    assert path.read_bytes() == before
    interrupt(path)
    with pytest.raises(sqlite3.OperationalError):
        list(case_rows(tmp_path, "DELETE FROM evidence"))
    assert CaseView(str(tmp_path)).evidence()[0].path == "saved"


def test_live_transaction_is_not_rolled_back(tmp_path):
    path = case(tmp_path)
    with closing(sqlite3.connect(path)) as db:
        db.execute("UPDATE evidence SET path='active'")
        assert CaseView(str(tmp_path)).evidence()[0].path == "saved"
        db.commit()
    assert CaseView(str(tmp_path)).evidence()[0].path == "active"


def test_denied_recovery_explains_which_files_to_keep(tmp_path, monkeypatch):
    path = case(tmp_path)
    interrupt(path)
    real = sqlite3.connect

    def connect(address, **kwargs):
        if address.endswith("?mode=rw"):
            raise sqlite3.OperationalError("readonly filesystem")
        return real(address, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    with pytest.raises(ValueError, match="case.db-journal"):
        CaseView(str(tmp_path)).evidence()
    assert (tmp_path / "case.db-journal").is_file()


def test_database_alias_is_not_recovered(tmp_path):
    directory = tmp_path / "source"
    directory.mkdir()
    path = case(directory)
    interrupt(path)
    try:
        (tmp_path / "case.db").symlink_to(path)
    except OSError:
        pytest.skip("symlinks unavailable")
    before = path.read_bytes()
    with pytest.raises(ValueError, match="Cannot safely recover"):
        CaseView(str(tmp_path)).evidence()
    assert path.read_bytes() == before and (directory / "case.db-journal").is_file()


def test_artifact_model_read_does_not_create_or_modify_db(tmp_path):
    with pytest.raises(ValueError, match="no case database"):
        load_artifacts(str(tmp_path))
    path = case(tmp_path)
    before = path.read_bytes()
    assert load_artifacts(str(tmp_path))[0]["path"] == "/saved"
    assert path.read_bytes() == before and list(tmp_path.iterdir()) == [path]
