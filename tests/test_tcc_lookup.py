"""Path-pruned TCC discovery preserves file selection and never reads unrelated trees."""
import sqlite3

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_tcc import candidate_entries, is_tcc_entry, scan_tcc
from analizator.worker.tasks.fs import TaskParamsError, validate
from analizator.worker.tasks.fs_progress import Tracker
from analizator.worker.tasks.fs_scan import scan_artifacts

SUFFIX = "/Library/Application Support/com.apple.TCC/TCC.db"


class Tree:
    def __init__(self, names=("/Users/ada", "", "/Users/grace")):
        self.errors = []
        self.visited = []
        self.walks = 0
        self.entries = {}
        with sqlite3.connect(":memory:") as db:
            db.executescript("create table access (service text, client text, allowed integer);"
                             "insert into access values ('kTCCServiceAccessibility','test',1);")
            self.database = db.serialize()

        for root in names:
            self.add_file(root + SUFFIX, len(self.database))
        self.add_file("/Users/ada/Documents/unrelated/TCC.db", 7)
        self.add_file("/Windows/system32/more/unrelated.bin", 50)
        self.add_file("/Users/grace/library/Application Support/com.apple.TCC/TCC.db", 9)
        self.add_file("/Users/solo/Documents/a.txt", 1024)

    def put(self, path, kind, size):
        if path not in self.entries:
            self.entries[path] = FileEntry(path, len(self.entries) + 1, kind, size)

    def add_file(self, path, size):
        end = path.rfind("/")
        chain = []
        while end > 0:
            chain.append(path[:end])
            end = path.rfind("/", 0, end)
        for directory in reversed(chain):
            self.put(directory, "dir", 0)
        self.put(path, "file", size)

    def for_parent(self, path):
        return [e for e in self.entries.values() if e.path.rpartition("/")[0] == path.rstrip("/")]

    def direct_children(self, path):
        self.visited.append(path)
        yield from self.for_parent(path)

    def walk(self, path="/"):
        self.walks += 1
        pending = [path]
        while pending:
            batch = self.for_parent(pending.pop())
            yield from batch
            pending.extend(e.path for e in reversed(batch) if e.kind == "dir" and e.allocated)

    def read(self, path, offset, length):
        assert is_tcc_entry(self.entries[path]), path
        return self.database[offset:offset + length]


def test_pruned_serial_and_worker_feed_candidates_match_full_walk():
    fs = Tree()
    searched = []
    actual = list(candidate_entries(fs, fs.walk, searched.append))
    access = fs.visited.copy()
    assert fs.walks == 0
    assert searched[-1] == sum(len(fs.for_parent(path)) for path in access)
    expected = list(filter(is_tcc_entry, fs.walk()))
    assert actual == expected
    assert len(actual) == 3
    assert "/Windows" not in access and "/Users/ada/Documents" not in access
    assert "/Users/grace/library" not in access
    reports = []
    baseline = list(scan_tcc(fs, fs.walk(), []))
    fs.walks = 0
    assert list(scan_artifacts(fs, {"detectors": ["tcc"]}, [], tracker=Tracker(reports.append))) == baseline
    assert fs.walks == 0 and not any(p["phase"] == "count" for p in reports)


def test_ntfs_style_tree_without_tcc_does_not_visit_windows_or_user_documents():
    fs = Tree(names=())
    assert list(candidate_entries(fs, fs.walk)) == []
    assert fs.walks == 0
    assert fs.visited == ["/", "/Users", "/Users/ada", "/Users/grace", "/Users/solo"]


def test_error_falls_back_before_emitting_any_candidates(monkeypatch):
    fs = Tree()
    direct = fs.direct_children

    def broken(path):
        if path == "/Library":
            raise OSError("fixture: failed to open candidate directory")
        yield from direct(path)

    monkeypatch.setattr(fs, "direct_children", broken)
    entries = list(candidate_entries(fs, fs.walk))
    assert fs.walks == 1
    assert entries == list(filter(is_tcc_entry, fs.walk()))


def test_existing_tcc_cursor_resumes_on_the_full_walk(monkeypatch):
    from analizator.worker.tasks import scan_index

    fs = Tree()
    paths = list(candidate_entries(fs, fs.walk))
    cursor = scan_index.FileCursor()
    cursor.advance(paths[0])
    discarded = []

    def unused(path):
        discarded.append(path)
        raise AssertionError("an old cursor uses the original walk")

    monkeypatch.setattr(fs, "direct_children", unused)
    rows = list(scan_artifacts(fs, {"detectors": ["tcc"], "file_resume": {"name": "tcc", "cursor": cursor.mark()}},
                               [], tracker=Tracker(lambda _: None)))
    assert not discarded and fs.walks == 1
    assert [row.source_path for row in rows] == [e.path for e in paths[1:]]


def test_worker_op_does_not_accept_a_custom_tcc_location():
    assert validate({"op": "tcc_candidates", "size": 1})["path"] == "/"
    with pytest.raises(TaskParamsError):
        validate({"op": "tcc_candidates", "size": 1, "path": "/somewhere"})


def test_fixed_path_detectors_skip_full_count():
    from unittest.mock import Mock

    fs = Tree()
    fs.walk = Mock(side_effect=AssertionError("fixed-path detectors never walk the filesystem"))
    fs.stat = Mock(side_effect=FileNotFoundError)
    assert list(scan_artifacts(fs, {"detectors": ["mft", "usnjrnl", "logfile", "pagefile", "ntfsindex"]}, [],
                               tracker=Tracker(lambda _: None))) == []
    assert not fs.walk.called
