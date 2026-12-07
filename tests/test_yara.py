# FILE: tests/test_yara.py
import importlib.util
import os

import pytest

from analizator.contracts.types import FileEntry
from analizator.detect import yara_scan as ys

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
