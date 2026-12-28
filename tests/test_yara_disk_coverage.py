"""Actual YARA-X on synthetic allocated files, not a scan of a live target."""
import io
import json
import zipfile
from contextlib import nullcontext

import pytest

from analizator import commands_fs
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.detect.hashlist import CHUNK
from analizator.fsbackend import InProcessFs
from analizator.plugins.standard import yara_scan as ys

yx = pytest.importorskip("yara_x")
MARKER = b"dfir-synthetic-marker"
RULE = '''
rule disk_scope {
    strings: $text = "dfir-synthetic-marker"
    condition: #text >= 2 and @text[2] == filesize - 21
}
'''


class Files:
    fs_type = "synthetic"

    def __init__(self, rows, data):
        self.rows, self.data = rows, data
        self.reads = []

    def walk(self, path="/"):
        yield from self.rows

    def read(self, path, offset, size):
        self.reads.append((path, offset, size))
        return self.data[path][offset:offset+size]


def test_real_yarax_whole_file_at_default_limit(tmp_path):
    rules = tmp_path / "r.yar"
    rules.write_text(RULE, encoding="utf-8")
    blob, _, _ = ys.compile_rules(str(rules))
    data = bytearray(ys.MAX_SIZE)
    starts = [CHUNK - 2, ys.MAX_SIZE - len(MARKER)]
    for start in starts:
        data[start:start+len(MARKER)] = MARKER
    raw = bytes(data)
    del data
    direct, = yx.compile(RULE).scan(raw).matching_rules
    offsets = [(m.offset, m.length) for pattern in direct.patterns for m in pattern.matches]
    rows = [FileEntry("/within", 1, "file", len(raw)), FileEntry("/above", 2, "file", len(raw) + 1)]
    fs = Files(rows, {"/within": raw})
    errors = []
    coverage = ys.Coverage()
    hit, = ys.scan_yara(fs, rows, blob, errors, coverage=coverage)
    assert [(m["offset"], m["length"]) for m in hit.data["matches"]] == offsets == [
        (loc, len(MARKER)) for loc in starts
    ]
    assert hit.data["scan_range"] == {"offset": 0, "length": ys.MAX_SIZE, "unit": "file_bytes"}
    assert coverage.bytes_scanned == len(raw) and coverage.files_scanned == coverage.files_skipped_size == 1
    assert len(fs.reads) == ys.MAX_SIZE // CHUNK and all(p == "/within" for p, *_ in fs.reads)
    assert len(errors) == 1 and "/above:" in errors[0]


def test_cli_json_and_audit_distinguish_exclusions_and_read_failure(tmp_path, monkeypatch, capsys):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as fh:
        fh.writestr("payload.txt", MARKER * 64)
    zipbytes = archive.getvalue()
    assert MARKER not in zipbytes
    rules = tmp_path / "r.yar"
    rules.write_text('rule marker { strings: $text = "dfir-synthetic-marker" condition: $text }', encoding="utf-8")
    data = {"/many": MARKER * 21, "/raw.zip": zipbytes, "/short": MARKER}
    rows = [FileEntry(path, i, "file", 400 if path == "/short" else len(body))
            for i, (path, body) in enumerate(data.items())]
    rows.extend([FileEntry("/over", 8, "file", ys.MAX_SIZE + 1),
                 FileEntry("/deleted", 9, "file", 900, False),
                 FileEntry("/empty", 10, "file", 0), FileEntry("/dir", 11, "dir", 0)])
    files = Files(rows, data)
    image = tmp_path / "fake.dd"
    image.write_bytes(bytes(4096))
    case = tmp_path / "case.noindex"
    backend = InProcessFs(files)
    monkeypatch.setattr(commands_fs, "opened",
                        lambda _: nullcontext((None, backend, Partition(0, 0, 4096, "none", ""))))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [])
    args = ["scan", str(image), "--case", str(case), "--yara", str(rules), "--json", "--fail-on-partial"]
    assert main(args) == 4
    captured = capsys.readouterr()
    assert "/short: yara read error (not scanned)" in captured.err
    result = json.loads(captured.out)
    assert result["status"] == "partial" and result["artifacts"] == {"yara": 1}
    scope = result["yara_coverage"]
    assert scope == {"schema": 1, "scope": "allocated_file_bytes", "max_file_bytes": ys.MAX_SIZE,
                     "archive_members": "not_scanned", "unallocated_space": "not_scanned",
                     "files_scanned": 2, "bytes_scanned": len(zipbytes) + len(MARKER) * 21,
                     "files_skipped_empty": 1, "files_skipped_unallocated": 1, "files_skipped_size": 1,
                     "files_read_error": 1, "files_engine_error": 0, "bytes_read_not_scanned": len(MARKER),
                     "rule_matches": 1, "match_lists_truncated": 1}
    events = [json.loads(line)["event"] for line in (case / "audit.jsonl").read_text().splitlines()]
    assert events[-1]["action"] == "scan_done" and events[-1]["details"]["yara_coverage"] == scope
    assert {path for path, *_ in files.reads} == set(data)


def test_absent_hits_still_report_real_scope_and_options(tmp_path):
    rules = tmp_path / "r.yar"
    rules.write_text(RULE, encoding="utf-8")
    blob, _, _ = ys.compile_rules(str(rules))
    rows = [FileEntry("/text", 1, "file", 3)]
    fs = Files(rows, {"/text": b"abc"})
    errors = []
    coverage = ys.Coverage()
    assert list(ys.scan_yara(fs, rows, blob, errors, coverage=coverage)) == []
    summary = coverage.summary()
    assert summary["files_scanned"] == 1 and summary["rule_matches"] == 0 and not errors
    assert ys.validate_coverage(summary) == summary
    for bad in ({"scope": "whole_volume"}, {"bytes_scanned": 1 << 64}, {"files_scanned": True},
                {"match_lists_truncated": 1}):
        with pytest.raises(ValueError, match="invalid YARA coverage"):
            ys.validate_coverage({**summary, **bad})


def test_yara_coverage_survives_interrupted_finalization_without_claiming_hits(tmp_path, monkeypatch, capsys):
    class Interrupted(BaseException):
        pass

    rules = tmp_path / "r.yar"
    rules.write_text('rule marker { strings: $text = "dfir-synthetic-marker" condition: $text }', encoding="utf-8")
    rows = [FileEntry("/plain", 1, "file", 3)]
    files = Files(rows, {"/plain": b"abc"})
    image = tmp_path / "fake.dd"
    image.write_bytes(bytes(4096))
    case = tmp_path / "case.noindex"
    backend = InProcessFs(files)
    monkeypatch.setattr(commands_fs, "opened",
                        lambda _: nullcontext((None, backend, Partition(0, 0, 4096, "none", ""))))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [])
    args = ["scan", str(image), "--case", str(case), "--yara", str(rules), "--json"]

    def interrupt(*args, **kwargs):
        raise Interrupted

    with monkeypatch.context() as m:
        m.setattr(commands_fs, "_audit_disk_done", interrupt)
        with pytest.raises(Interrupted):
            main(args)
    assert len(files.reads) == 1
    assert main(args) == 0
    assert len(files.reads) == 1  # finalization replay, not a rescan
    out = json.loads(capsys.readouterr().out)
    assert out["artifacts"] == {} and out["yara_coverage"]["bytes_scanned"] == 3
    assert out["yara_coverage"]["rule_matches"] == 0
    events = [json.loads(line)["event"] for line in (case / "audit.jsonl").read_text().splitlines()]
    finalized = [e for e in events if e["action"] == "scan_done"]
    assert len(finalized) == 1 and finalized[0]["details"]["yara_coverage"] == out["yara_coverage"]


def test_full_sized_return_with_backend_error_is_not_scanned(tmp_path):
    class FaultyFiles(Files):
        def __init__(self, rows, data):
            super().__init__(rows, data)
            self.errors = []

        def read(self, path, offset, size):
            self.errors.append("synthetic filesystem error")
            return super().read(path, offset, size)

    rules = tmp_path / "r.yar"
    rules.write_text('rule marker { strings: $text = "dfir-synthetic-marker" condition: $text }', encoding="utf-8")
    blob, _, _ = ys.compile_rules(str(rules))
    rows = [FileEntry("/fault", 1, "file", len(MARKER))]
    stats = ys.Coverage()
    errors = []
    fs = FaultyFiles(rows, {"/fault": MARKER})
    assert list(ys.scan_yara(fs, rows, blob, errors, coverage=stats)) == []
    assert stats.files_read_error == 1 and stats.bytes_read_not_scanned == len(MARKER)
    assert stats.files_scanned == stats.bytes_scanned == 0
    assert len(errors) == 1 and "filesystem reported an error" in errors[0]
