# FILE: tests/test_yara.py
import importlib.util
import os

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import yara_scan as ys

pytestmark = pytest.mark.skipif(importlib.util.find_spec("yara_x") is None, reason="yara-x not installed")
RULES = """
rule evil_marker : malware { meta: severity = "medium" description = "test" strings: $a = "EVIL-MARKER" condition: $a }
rule mz_header { strings: $mz = { 4D 5A } condition: $mz at 0 }
"""


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def entries(files):
    return [FileEntry(p, i, "file", len(d), True, 7) for i, (p, d) in enumerate(files.items())]


def test_compile_and_scan(tmp_path):
    (tmp_path / "a.yar").write_text(RULES)
    (tmp_path / "skip.txt").write_text("not a rule")
    blob, digest, n = ys.compile_rules(str(tmp_path))
    assert n == 1 and len(digest) == 64
    files = {"/x.txt": b"hello EVIL-MARKER world", "/y.exe": b"MZ" + bytes(10), "/z": b"clean"}
    errors: list[str] = []
    arts = list(ys.scan_yara(FakeFs(files), entries(files), blob, errors))
    got = {(a.source_path, a.data["rule"], a.data["severity"]) for a in arts}
    assert got == {("/x.txt", "evil_marker", "medium"), ("/y.exe", "mz_header", "high")}
    marker = next(a for a in arts if a.data["rule"] == "evil_marker")
    assert marker.data["tags"] == ["malware"] and marker.data["matches"][0]["offset"] == 6
    assert errors == []


def test_size_limit_and_compile_errors(tmp_path):
    (tmp_path / "bad.yar").write_text("rule {")
    with pytest.raises(ValueError, match="compile error"):
        ys.compile_rules(str(tmp_path / "bad.yar"))
    with pytest.raises(ValueError, match="no YARA rules"):
        ys.compile_rules(str(tmp_path / "missing"))
    (tmp_path / "ok.yar").write_text(RULES)
    blob, _, _ = ys.compile_rules(str(tmp_path / "ok.yar"))
    files = {"/big": b"EVIL-MARKER" + bytes(100)}
    errors: list[str] = []
    assert list(ys.scan_yara(FakeFs(files), entries(files), blob, errors, max_size=10)) == []
    assert "exceeds" in errors[0]


def test_worker_refuses_bad_file_names(tmp_path):
    from analizator.worker.limits import Limits
    from analizator.worker.supervisor import run_worker

    for bad in ("../x", "a/b", ".hidden", ""):
        with pytest.raises(ValueError):
            run_worker("json", Limits(), lambda r: b"", files={bad: b""})
    assert os.path.isdir(tmp_path)


def test_yara_file_and_dump_offsets(tmp_path):
    from analizator.memory.dump import Dump
    from analizator.memory.layer import PhysicalLayer, Run
    from analizator.memory.scan import CHUNK, OVERLAP, Options, scan_dump

    # YARA-X Python example, with starts on both sides of the overlap boundary.
    path = tmp_path / "example.yar"
    path.write_text('rule example { strings: $a = "foobar" condition: $a }', encoding="utf-8")
    blob, _, _ = ys.compile_rules(str(path))
    split = CHUNK - OVERLAP
    positions = [split - 6, split, CHUNK - 3, CHUNK + 12]
    data = bytearray(CHUNK + 64)
    for pos in positions:
        data[pos:pos + 6] = b"foobar"
    files = {"/sample": bytes(data)}
    errors = []
    disk, = ys.scan_yara(FakeFs(files), entries(files), blob, errors)
    assert [m["offset"] for m in disk.data["matches"]] == positions
    assert not disk.data["matches_truncated"]

    # Nonzero file and physical bases expose accidental use of buffer-relative offsets.
    base, header = 0x100000000, 512
    raw = bytes(header) + files["/sample"]
    layer = PhysicalLayer(lambda off, n: raw[off:off+n], [Run(base, header, len(data))], len(raw))
    dump = Dump("test", len(raw), layer)
    opts = Options(patterns=[], yara=blob, banners=False, max_hits=10)
    hits = list(scan_dump(dump, opts, errors))
    assert [h.data["phys"] for h in hits] == [base + positions[0], base + split]
    assert [m for h in hits for m in h.data["matches"]] == [
        {"pattern": "$a", "phys": base + p, "file_offset": header + p, "length": 6} for p in positions]
    resumed = list(scan_dump(dump, opts, errors, resume={"done": split, "hits": 1}))
    assert resumed == hits[1:]
    assert errors == []


@pytest.mark.parametrize("count", [20, 21])
def test_yara_real_location_cap(tmp_path, count):
    from analizator.memory.dump import open_dump
    from analizator.memory.scan import Options, scan_dump

    path = tmp_path / "repeat.yar"
    path.write_text('rule repeat_marker { strings: $a = "foobar" condition: $a }', encoding="utf-8")
    blob, _, _ = ys.compile_rules(str(path))
    raw = (b"foobar" * count).ljust(4096, b"\0")
    files = {"/repeat": raw}
    errors = []
    disk, = ys.scan_yara(FakeFs(files), entries(files), blob, errors)
    dump = open_dump(lambda off, n: raw[off:off+n], len(raw))
    memory, = scan_dump(dump, Options([], blob, False, 10), errors)
    for hit, field in ((disk, "offset"), (memory, "phys")):
        assert hit.data["matches_truncated"] is (count > 20)
        assert [m[field] for m in hit.data["matches"]] == list(range(0, 120, 6))
    assert errors == []
