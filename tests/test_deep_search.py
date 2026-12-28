"""DEEP SEARCH uses the verified standard-scan scope and the existing case output."""
import json
import sqlite3
from contextlib import closing, nullcontext
from pathlib import Path
from types import SimpleNamespace

from analizator import commands_fs
from analizator.case_scans import read
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import InProcessFs
from analizator.plugins.standard.browsers import DEEP_MODULE, scan_deep_browsers
from analizator.worker.tasks.scan_index import candidate

NORMAL = "/Users/demo/AppData/Local/Google/Chrome/User Data/Default/History"
COPIED = "/misc/report.unknown"
FIREFOX = "/external/different-name"
SAFARI = "/copy/renamed.plist"
UNRELATED = "/misc/history.sqlite"
OFFICE = "/misc/logo.jpg"
DELETED = "/misc/deleted.db"

CHROMIUM = """
    CREATE TABLE urls (id INTEGER, url TEXT, title TEXT);
    CREATE TABLE visits (url INTEGER, visit_time INTEGER);
    INSERT INTO urls VALUES (1, 'https://example.test/visited', 'Example');
    INSERT INTO visits VALUES (1, 13437580800000000);
    CREATE TABLE downloads (id INTEGER, target_path TEXT, start_time INTEGER);
    INSERT INTO downloads VALUES (1, '/downloads/cv.zip', 13437580800000000);
"""
SYNTHETIC_FIREFOX = """
    CREATE TABLE moz_places (id INTEGER, url TEXT);
    CREATE TABLE moz_historyvisits (place_id INTEGER, visit_date INTEGER);
    INSERT INTO moz_places VALUES (1, 'https://example.test/firefox');
    INSERT INTO moz_historyvisits VALUES (1, 1712345000000000);
"""
SYNTHETIC_SAFARI = """
    CREATE TABLE history_items (id INTEGER, url TEXT);
    CREATE TABLE history_visits (history_item INTEGER, visit_time INTEGER);
    INSERT INTO history_items VALUES (1, 'https://example.test/safari');
    INSERT INTO history_visits VALUES (1, 700000000);
"""


def database(sql):
    with closing(sqlite3.connect(":memory:")) as con:
        con.executescript(sql)
        return con.serialize()


class Volume:
    fs_type = "ntfs"

    def __init__(self):
        self.data = {
            NORMAL: database(CHROMIUM), COPIED: database(CHROMIUM),
            FIREFOX: database(SYNTHETIC_FIREFOX), SAFARI: database(SYNTHETIC_SAFARI),
            UNRELATED: database("CREATE TABLE downloads(id, target_path, start_time);"),
            OFFICE: b"not a database" * 100, DELETED: database(CHROMIUM),
        }
        self.reads = []

    def walk(self):
        for inode, (path, data) in enumerate(self.data.items(), 1):
            yield FileEntry(path, inode, "file", len(data), path != DELETED)

    def read(self, path, offset, length):
        self.reads.append((path, offset, length))
        return self.data[path][offset:offset + length]


def test_magic_and_exact_schemas_not_names():
    vol = Volume()
    errors = []
    hits = list(scan_deep_browsers(vol, vol.walk(), errors))
    assert not errors
    assert {(h.source_path, h.kind, h.data["browser"]) for h in hits} == {
        (COPIED, "browser_visit", "chromium"), (COPIED, "browser_download", "chromium"),
        (FIREFOX, "browser_visit", "firefox"), (SAFARI, "browser_visit", "safari"),
    }
    assert all(h.module == DEEP_MODULE and h.data["profile"] is None and h.data["user"] is None for h in hits)
    assert [(offset, length) for path, offset, length in vol.reads if path == OFFICE] == [(0, 16)]
    assert {NORMAL, DELETED}.isdisjoint(path for path, *_ in vol.reads)
    test = candidate("deep_browsers")
    assert {entry.path for entry in vol.walk() if test(entry)} == {COPIED, FIREFOX, SAFARI, UNRELATED, OFFICE}


def test_deep_search_cli_requires_paired_standard_scan_and_preserves_existing_artifacts(tmp_path, monkeypatch, capsys):
    vol = Volume()
    img = tmp_path / "synthetic.raw"
    img.write_bytes(b"fixture")
    folder = tmp_path / "case.noindex"
    slot = SimpleNamespace(part=Partition(0, 0, 16384, "none", ""))
    monkeypatch.setattr(commands_fs, "opened",
                        lambda _: nullcontext((object(), InProcessFs(vol), slot.part)))
    args = ["scan", str(img), "--case", str(folder), "--json", "--progress"]
    deep = ["--deep-search"]
    standard = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "browsers"]

    assert main(args + deep) != 0
    assert not folder.exists()
    assert main(args + standard) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"browsers": 2}
    assert {path for path, *_ in vol.reads} == {NORMAL}
    vol.reads.clear()
    slot.part = Partition(2, 0, 16384, "gpt", "")
    assert main(args + deep) != 0
    assert not vol.reads
    slot.part = Partition(0, 0, 16384, "none", "")
    assert main(args + deep) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"deep_browsers": 4}
    with closing(CaseDB(str(folder / "case.db"), readonly=True)) as db:
        rows = list(db.artifacts())
    assert sum(row["module"] == "browser" for row in rows) == 2
    assert sum(row["module"] == DEEP_MODULE for row in rows) == 4
    history, verified = read(folder)
    assert verified and [run.mode for run in history] == ["deep", "full"]
    assert history[0].detectors == ("deep_browsers",)
    assert [r.mode for r in read(folder, latest_only=True)[0]] == ["full"]
    img.write_bytes(b"changed media")
    vol.reads.clear()
    assert main(args + deep) != 0
    assert not vol.reads


def test_deep_search_rejects_mixing_with_standard_flags(tmp_path):
    folder = tmp_path / "not-created.noindex"
    args = ["scan", str(tmp_path / "image"), "--case", str(folder)]
    assert main([*args, "--deep-search", "--preliminary", "--hashdb", "installed"]) != 0
    assert not Path(folder).exists()
