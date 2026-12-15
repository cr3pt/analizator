"""Memory dump + disk image of one system (T-059f): binids detector, correlation, CLI end to end."""
import json
import shutil
import sqlite3
import subprocess

import pytest

from analizator import cli
from analizator.memory import correlate
from tests import memory_build as mb
from tests.test_memory_carve import _elf_page, _macho_page

PAGE = mb.PAGE


def _row(kind, data, path="/x", ts=None):
    return {"kind": kind, "source_path": path, "timestamp_ns": ts, "data": data}


def test_images_backed_and_unbacked():
    mem = [_row("memory_image", {"type": "elf", "build_id": "aa", "phys": 0x3000}),
           _row("memory_image", {"type": "elf", "build_id": "aa", "phys": 0x1000}),
           _row("memory_image", {"type": "macho", "uuid": "BB", "phys": 0x2000, "dylib_name": "/x.dylib"}),
           _row("memory_image", {"type": "elf", "phys": 0x4000})]  # no build-id: nothing to match
    disk = [_row("binary_id", {"type": "elf", "build_id": "aa"}, "/bin/a"),
            _row("binary_id", {"type": "elf", "build_id": "aa"}, "/usr/bin/a"),
            _row("binary_id", {"type": "macho", "uuid": "CC"}, "/bin/c")]
    arts = {a.kind: a for a in correlate.images("/d.mem", mem, disk)}
    backed, unbacked = arts["memory_backed_image"], arts["memory_unbacked_image"]
    assert backed.data["paths"] == ["/bin/a", "/usr/bin/a"] and backed.data["phys"] == [0x1000, 0x3000]
    assert unbacked.data["id"] == "BB" and unbacked.data["severity"] == "low" and unbacked.data["dylib_name"]


def test_urls_and_history():
    urls = correlate.urls("/d", [_row("memory_url", {"value": "http://a/", "count": 2, "phys": 1}),
                                 _row("memory_url", {"value": "http://b/", "count": 1, "phys": 2})],
                          [_row("browser_visit", {"url": "http://a/", "browser": "chrome"})])
    assert [(u.data["url"], u.data["browsers"]) for u in urls] == [("http://a/", ["chrome"])]
    hist = correlate.history("/d", [_row("memory_shell_history", {"command": "ls", "phys": 1}, ts=5),
                                    _row("memory_shell_history", {"command": "rm -rf /x", "phys": 2}, ts=6),
                                    _row("memory_shell_history", {"command": "rm -rf /x", "phys": 9}, ts=6)],
                             [_row("shell_command", {"command": "ls"})])
    assert [(h.data["command"], h.timestamp_ns, h.attack) for h in hist] == [("rm -rf /x", 6, ("T1070.003",))]


@pytest.mark.skipif(not shutil.which("mkfs.ext4"), reason="needs mkfs.ext4 (e2fsprogs)")
def test_cli_correlate_dump_with_disk(tmp_path, capsys):
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    (root / "home" / "u").mkdir(parents=True)
    (root / "bin" / "tool").write_bytes(_elf_page() + b"\0" * 100)
    (root / "home" / "u" / ".bash_history").write_text("#1734260000\nls -la\n")
    disk = tmp_path / "disk.raw"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(root), str(disk), "4M"], check=True)
    hist = b"#1734260000\nls -la\n#1734260060\nshred -u /home/u/loot.tar\n"
    dump = tmp_path / "ram.lime"
    dump.write_bytes(mb.lime([(0, _elf_page() + _macho_page() + hist.ljust(PAGE, b"\0"))]))
    case = tmp_path / "case"
    assert cli.main(["memory", "scan", str(dump), "--case", str(case)]) == 0
    assert cli.main(["scan", str(disk), "--case", str(case)]) == 0
    capsys.readouterr()
    assert cli.main(["memory", "correlate", str(dump), str(disk), "--case", str(case), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["counts"] == {"memory_link": 1, "memory_backed_image": 1, "memory_unbacked_image": 1,
                             "memory_history_not_on_disk": 1}
    db = sqlite3.connect(case / "case.db")
    rows = {k: json.loads(d) for k, d in db.execute(
        "select kind, data from artifacts where module in ('memory.correlate', 'memory') and kind like 'memory_%'")}
    assert rows["memory_backed_image"]["paths"] == ["/bin/tool"]
    assert rows["memory_history_not_on_disk"]["command"] == "shred -u /home/u/loot.tar"
    assert rows["memory_link"]["image"] == str(disk) and rows["memory_link"]["dump_sha256"]


def test_cli_correlate_needs_memory_scan(tmp_path, capsys):
    dump = tmp_path / "ram.raw"
    dump.write_bytes(bytes(PAGE))
    assert cli.main(["memory", "correlate", str(dump), str(dump), "--case", str(tmp_path / "c")]) == 1
    assert "memory scan" in capsys.readouterr().err
