import hashlib
import io
import json
import struct
import zipfile

import pytest

from analizator.artifacts.windows_links import CLSID
from analizator.vm import protocol as p
from analizator.worker.tasks import vm_sample, vm_windows_files


def archive(entries):
    with io.BytesIO() as raw:
        with zipfile.ZipFile(raw, "w") as out:
            for path, data in entries:
                out.writestr(path, data)
        return raw.getvalue()


def shortcut(target, arguments):
    # Synthetic Shell Link with Unicode StringData only, never opened by the OS.
    start = struct.pack("<I16sI52x", 76, CLSID, 0xA8)
    data = b"".join(struct.pack("<H", len(value)) + value.encode("utf-16-le")
                    for value in (target, arguments))
    return start + data + b"\0" * 4


def test_disguised_name_distinct_from_content_assessment_and_hash():
    inert = b"@echo harmless\r\n"
    command = b'@echo harmless\r\ncall "powershell.exe" -Help\r\n'
    link = shortcut(r".\notepad.exe", "readme.txt")
    sample = archive([("plain.cmd", inert), ("CV.pdf .cmd", command), ("report.lnk", link),
                      ("ordinary.txt", b"plain data"), ("sample.exe", b"MZfixture"), ("bad.lnk", b"broken")])
    result = vm_sample.analyse(sample, "static")
    hits = result["result"]["findings"]
    assert any("document-like name" in hit and "CV.pdf .cmd" in hit for hit in hits)
    assert any("#2 CMD/BAT: line 2" in hit and "-Help" in hit for hit in hits)
    assert not any("#1 " in hit for hit in hits)
    assert any("#3 LNK: Recorded relative path" in hit and "notepad.exe" in hit for hit in hits)
    assert any("#3 LNK: Recorded arguments: readme.txt" in hit for hit in hits)
    assert [row["status"] for row in result["members"]] == [
        "complete", "complete", "complete", "read_only", "header_only", "partial"]
    assert result["members"][3]["sha256"] == hashlib.sha256(b"plain data").hexdigest()
    assert result["result"]["status"] == "partial"
    assert result["result"]["checked"] == 5

    for engine in ("yara", "clamav"):
        seen = []
        av = vm_sample.analyse(sample, engine, lambda data, _, seen=seen: (seen.append(data) or [], []))
        assert av["result"]["checked"] == 7
        assert seen[2:4] == [command, link]


def test_batch_heuristic_does_not_match_comments_quoted_literals_or_escaped_separators():
    source = ('REM powershell -Help\r\n:: curl --help\r\n'
              'echo "text & powershell -Help"\r\necho ^& powershell -Help\r\n'
              '@echo example & powershell -Help\r\n').encode("utf-16")
    label, hits, partial = vm_windows_files.inspect_windows(source, "sample.BAT")
    assert label == "CMD/BAT" and not partial
    assert len(hits) == 1 and hits[0].startswith("line 5: PowerShell")
    _, hits, partial = vm_windows_files.inspect_windows(b"echo x\n" * 60000, "large.cmd")
    assert not hits and partial


def test_lnk_flags_missing_target_without_resolving():
    label, hits, partial = vm_windows_files.inspect_windows(shortcut("", "readme.txt"), "disguised.file")
    assert label == "LNK" and partial
    assert any("not resolved" in hit for hit in hits)
    assert any("Recorded arguments" in hit for hit in hits)


def test_old_inventory_can_be_read_but_new_archive_jobs_require_current_guest():
    sample = b"archive"
    row = {"sha256": hashlib.sha256(sample).hexdigest(), "size": len(sample), "format": "zip",
           "inventory_version": 1, "members": [],
           "engines": {name: {"status": "complete", "checked": 1, "findings": []} for name in p.ENGINES}}
    raw = json.dumps(row).encode()
    assert p.decode_report(raw, sample) == row
    with pytest.raises(ValueError, match="Outdated VM guest"):
        p.decode_report(raw, sample, require_inventory=True)


def test_installer_smoke_checks_archive_coverage_and_cmd(monkeypatch, tmp_path):
    import runpy
    from pathlib import Path

    from analizator.vm import host

    smoke = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/vm/verify-guest.py"))["smoke_archive"]

    def analyse(sample, root):
        assert root == tmp_path
        static = vm_sample.analyse(sample, "static")
        return {"members": [{"engines": {"static": row["status"]}} for row in static["members"]],
                "engines": {"static": static["result"]}}

    monkeypatch.setattr(host, "analyse", analyse)
    smoke(tmp_path)
    monkeypatch.setattr(host, "analyse", lambda *_: {"engines": {"static": {"findings": []}}})
    with pytest.raises(ValueError, match="static coverage"):
        smoke(tmp_path)


def test_archive_magic_takes_precedence_over_script_name():
    nested = archive([("plain.cmd", b"@echo harmless\n")])
    result = vm_sample.analyse(archive([("inner.cmd", nested)]), "static")
    assert [row["id"] for row in result["members"]] == ["1", "1.1"]
    assert result["members"][1]["status"] == "complete"


def test_link_policy_clue_requires_launcher_target():
    from analizator.worker.tasks.vm_powershell import HIDDEN_COMMAND_CLUE

    arguments = '-ExecutionPolicy Bypass -WindowStyle Hidden -Command "Write-Output fixture"'
    _, found, _ = vm_windows_files.inspect_windows(shortcut(r".\PowerShell.exe", arguments), "fixture.lnk")
    assert HIDDEN_COMMAND_CLUE in found
    _, found, _ = vm_windows_files.inspect_windows(shortcut(r".\notepad.exe", arguments), "fixture.lnk")
    assert HIDDEN_COMMAND_CLUE not in found
