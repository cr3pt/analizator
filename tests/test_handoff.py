"""Handoff CLI over real local files; no case or image parser is involved."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from analizator import commands_handoff as handoff
from analizator.cli import main


@pytest.fixture
def folder(tmp_path):
    p = tmp_path.resolve() / "results.noindex"
    p.mkdir()
    return p


def create(path, *names, reviewed=True):
    args = ["handoff-create", str(path), "--scope", "Selected login rows; 10:00–11:00 UTC"]
    for name in names:
        args += ["--file", name]
    return main([*args, *(["--reviewed"] if reviewed else [])])


def test_handoff_round_trip_read_only_and_relative(folder, capsys, monkeypatch):
    exports = {"report.pdf": b"%PDF-1.6\nsynthetic exported result", "logins.csv": b"id,type\n42,observed"}
    for name, body in exports.items():
        (folder / name).write_bytes(body)
    (folder / "disk.E01").write_bytes(b"not chosen")
    (folder / "bitlocker-keys.enc").write_bytes(b"not chosen")
    original_input = handoff._input
    opened = []

    def spy(root, name):
        opened.append(name)
        return original_input(root, name)

    monkeypatch.setattr(handoff, "_input", spy)
    assert create(folder, *exports) == 0
    assert opened == ["logins.csv", "report.pdf"]
    capsys.readouterr()
    path = folder / handoff.MANIFEST
    content = path.read_bytes()
    manifest = json.loads(content)
    assert manifest["files"] == [{"name": name, "bytes": len(exports[name]),
                                  "sha256": hashlib.sha256(exports[name]).hexdigest()}
                                 for name in sorted(exports)]
    assert manifest["scope"]["kind"] == "selected_results"
    assert str(folder).encode() not in content and b"E01" not in content
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    opened.clear()
    before = {p.name: (p.stat().st_mtime_ns, p.stat().st_size) for p in folder.iterdir()}
    moved = folder.with_name("recipient.noindex")
    folder.rename(moved)
    assert main(["handoff-verify", str(moved), "--json"]) == 0
    assert opened == [handoff.MANIFEST, "logins.csv", "report.pdf"]
    result = json.loads(capsys.readouterr().out)
    assert result["all_match"] and all(row["status"] == "match" for row in result["files"])
    assert "authenticity" in result["limitation"]
    after = {p.name: (p.stat().st_mtime_ns, p.stat().st_size) for p in moved.iterdir()}
    assert before == after
    assert (moved / handoff.MANIFEST).read_bytes() == content


def test_separate_same_size_digest_mismatch_and_missing(folder, capsys):
    for name in ("deleted.json", "modified.txt", "same.csv"):
        (folder / name).write_bytes(b"one")
    assert create(folder, "deleted.json", "modified.txt", "same.csv") == 0
    capsys.readouterr()
    (folder / "deleted.json").unlink()
    (folder / "modified.txt").write_bytes(b"two")
    assert main(["handoff-verify", str(folder), "--json"]) == 3
    result = json.loads(capsys.readouterr().out)
    assert not result["all_match"]
    assert {row["name"]: row["status"] for row in result["files"]} == {
        "deleted.json": "missing", "modified.txt": "mismatch", "same.csv": "match"}


def test_requires_review_and_existing_manifest_is_never_overwritten(folder):
    (folder / "report.txt").write_text("first")
    assert create(folder, "report.txt", reviewed=False) == 1
    assert not (folder / handoff.MANIFEST).exists()
    assert create(folder, "report.txt") == 0
    manifest = (folder / handoff.MANIFEST).read_bytes()
    (folder / "report.txt").write_text("second")
    assert create(folder, "report.txt") == 1
    assert (folder / handoff.MANIFEST).read_bytes() == manifest
    assert not any(p.name.startswith(".handoff-") for p in folder.iterdir())


@pytest.mark.parametrize("names", [("../report.txt",), (r"C:\secret.txt",), ("/abs.pdf",), ("sub/ok.csv",),
                                   (".hidden.json",), ("disk.E01",), ("dump.raw",), ("memory.zip",),
                                   ("handoff.json",), ("report.txt", "REPORT.TXT")])
def test_validate_entire_selection_before_opening_any_result(folder, names, monkeypatch):
    def unexpected(*_):
        raise AssertionError("an invalid selection must not open inputs")

    monkeypatch.setattr(handoff, "_input", unexpected)
    assert create(folder, *names) == 1
    assert list(folder.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and hard-link fixture")
def test_symlink_directory_and_replaced_member_never_followed(folder, capsys):
    (folder / "report.txt").write_bytes(b"inside")
    sibling = folder.parent / "outside.txt"
    sibling.write_bytes(b"secret")
    assert create(folder, "report.txt") == 0
    capsys.readouterr()
    (folder / "report.txt").unlink()
    (folder / "report.txt").symlink_to(sibling)
    assert main(["handoff-verify", str(folder), "--json"]) == 3
    assert json.loads(capsys.readouterr().out)["files"] == [{"name": "report.txt", "status": "unreadable"}]
    (folder / "report.txt").unlink()
    os.link(sibling, folder / "report.txt")
    assert main(["handoff-verify", str(folder), "--json"]) == 3
    assert json.loads(capsys.readouterr().out)["files"] == [{"name": "report.txt", "status": "unreadable"}]
    link = folder.with_name("alias.noindex")
    link.symlink_to(folder, target_is_directory=True)
    assert main(["handoff-verify", str(link)]) == 1
    assert sibling.read_bytes() == b"secret"


@pytest.mark.parametrize("alter", ["path", "version", "size", "duplicate_key"])
def test_verify_rejects_malformed_manifest_before_result_reads(folder, alter, monkeypatch):
    (folder / "report.txt").write_bytes(b"data")
    assert create(folder, "report.txt") == 0
    path = folder / handoff.MANIFEST
    data = json.loads(path.read_bytes())
    # Windows marks the emitted manifest read-only; replace it rather than editing it in place.
    path.chmod(0o600)
    path.unlink()
    if alter == "path":
        data["files"][0]["name"] = "../report.txt"
    elif alter == "version":
        data["version"] = True
    elif alter == "size":
        data["files"][0]["bytes"] = handoff.MAX_FILE + 1
    text = json.dumps(data)
    if alter == "duplicate_key":
        text = '{"schema":"skipped",' + text[1:]
    path.write_text(text, encoding="utf-8")
    original_input = handoff._input

    def only_manifest(root, name):
        assert name == handoff.MANIFEST
        return original_input(root, name)

    monkeypatch.setattr(handoff, "_input", only_manifest)
    assert main(["handoff-verify", str(folder)]) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission and symlink fixture")
def test_no_publish_to_symlink_destination_or_through_parent_link(folder):
    (folder / "report.txt").write_bytes(b"data")
    sibling = folder.parent / "not-the-output.bin"
    sibling.write_bytes(b"untouched")
    manifest = folder / handoff.MANIFEST
    manifest.symlink_to(sibling)
    assert create(folder, "report.txt") == 1
    assert sibling.read_bytes() == b"untouched" and manifest.is_symlink()
    alias = Path(folder.parent, "alias.noindex")
    alias.symlink_to(folder, target_is_directory=True)
    assert create(alias, "report.txt") == 1
    assert sibling.read_bytes() == b"untouched"
