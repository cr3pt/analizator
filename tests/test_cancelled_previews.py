import os
import sqlite3
import subprocess
import sys
from contextlib import closing

import pytest

from analizator.interrupted_scan import history, page, remember


def test_previews_after_killed_writer(tmp_path):
    folder = tmp_path / "test.noindex"
    folder.mkdir()
    path = folder / "case.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE artifacts(review_key TEXT PRIMARY KEY, payload BLOB)")
        db.execute("INSERT INTO artifacts VALUES ('saved', NULL)")
        db.commit()
    subprocess.run([sys.executable, "-c", """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA cache_size=2")
db.execute("INSERT INTO artifacts VALUES ('lost', NULL)")
db.executemany("INSERT INTO artifacts VALUES (?, zeroblob(8192))", [(str(i),) for i in range(100)])
os._exit(0)
""", os.fspath(path)], check=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        with pytest.raises(sqlite3.OperationalError) as caught:
            db.execute("SELECT 1 FROM artifacts")
        assert caught.value.sqlite_errorcode == sqlite3.SQLITE_READONLY_ROLLBACK
    rows = [dict(review_key=k, module="example", severity="high", kind="file", path="/x",
                 summary="preview", detail="test") for k in ("saved", "lost", "new")]
    assert remember(folder, "cancel", iter(rows)) == 2
    run, = history(folder, alerts=True)
    assert [r["review_key"] for r in page(folder, run[0])] == ["lost", "new"]
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT review_key FROM artifacts").fetchall() == [("saved",)]
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
