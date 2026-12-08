# FILE: tests/test_linux_origin_real.py
"""T-031c end to end: user.xdg.origin.url on ext4 (mke2fs -d copies xattrs) found by `scan` in the worker."""
import json
import os
import subprocess

import pytest
from test_tsk_real import _tool, needs_e2fs, needs_tsk

from analizator.casedb import CaseDB
from analizator.cli import main

pytestmark = pytest.mark.integration


@needs_tsk
@needs_e2fs
def test_xdg_origin_found_by_scan(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    dl, plain = src / "dl.bin", src / "plain.txt"
    dl.write_bytes(b"payload")
    plain.write_text("x")
    try:
        os.setxattr(dl, "user.xdg.origin.url", b"https://evil.example/dl.bin")
        os.setxattr(dl, "user.xdg.referrer.url", b"https://ref.example/")
    except OSError:
        pytest.skip("user xattrs not supported in the temp directory")
    img = str(tmp_path / "linux.img")
    subprocess.run([_tool("mke2fs"), "-q", "-t", "ext4", "-F", "-d", str(src), img, "8M"],
                   check=True, capture_output=True)
    case = str(tmp_path / "case.noindex")
    assert main(["scan", img, "--case", case, "--no-signatures", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"quarantine": 1}
    (art,) = CaseDB(os.path.join(case, "case.db")).artifacts("xdg_origin_xattr")
    assert (art["source_path"], art["module"]) == ("/dl.bin", "linux.origin")
    assert art["data"]["origin_url"] == "https://evil.example/dl.bin"
    assert art["data"]["referrer_url"] == "https://ref.example/"
