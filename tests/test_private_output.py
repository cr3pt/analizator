"""Private creation, including the interval before immutable outputs are sealed."""
import argparse
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from analizator.acquire import _write_raw
from analizator.case_index import connection
from analizator.commands import Case
from analizator.commands_acquire import _sidecar
from analizator.commands_report import _write
from analizator.gui.unpack_model import latest_manifest
from analizator.hashing import Digests
from analizator.imageio.ewf_writer import EwfWriter
from analizator.private_output import check_destination, prepare_unpack, unpack_folder

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX access bits")


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture(autouse=True)
def permissive_mask():
    previous = os.umask(0)
    try:
        yield
    finally:
        os.umask(previous)


def test_case_audit_and_sqlite_helpers_private(tmp_path):
    root = tmp_path / "new" / "case.noindex"
    case = Case(str(root), "tester", False)
    try:
        case.audit.append("tester", "open", "disk")
        assert mode(root) == mode(root.parent) == 0o700
        assert all(mode(p) == 0o600 for p in root.iterdir())
        with connection(root / "analysis.sqlite", True) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE sample(i)")
            for suffix in ("", "-wal", "-shm"):
                assert mode(root / ("analysis.sqlite" + suffix)) == 0o600
    finally:
        case.close()


def test_preserve_existing_case_modes(tmp_path):
    root = tmp_path / "old.noindex"
    root.mkdir(mode=0o750)
    Case(str(root), None, False).close()
    (root / "case.db").chmod(0o640)
    Case(str(root), None, False).close()
    assert mode(root) == 0o750
    assert mode(root / "case.db") == 0o640


def test_new_files_private_during_write(tmp_path):
    def write(out):
        assert mode(Path(out.name)) == 0o600
        return Digests(0, "", "", "")

    _write_raw(str(tmp_path / "disk.dd"), write)
    writer = EwfWriter(str(tmp_path / "disk.E01"), 512)
    try:
        assert mode(tmp_path / "disk.E01") == 0o600
    finally:
        writer.fh.close()
    _sidecar(str(tmp_path / "disk.json"), {})
    assert mode(tmp_path / "disk.json") == 0o400
    _write(argparse.Namespace(out=str(tmp_path / "report.html"), force=False), b"report")
    assert mode(tmp_path / "report.html") == 0o600


def test_macos_unpack_and_explicit_paths(tmp_path):
    archive = str(tmp_path / "image.zip")
    with patch("sys.platform", "darwin"):
        folder = Path(prepare_unpack(archive, None, False))
        assert folder == unpack_folder(archive)
        assert folder.name.endswith(".noindex") and mode(folder) == 0o700
        manifest = folder / "image.zip.unpack.json"
        manifest.touch()
        assert latest_manifest(archive) == manifest
        check_destination(str(folder / "nested" / "disk.dd"))
        with pytest.raises(ValueError, match="allow-indexing"):
            prepare_unpack(archive, str(tmp_path), False)
        assert prepare_unpack(archive, str(tmp_path), True) == str(tmp_path)
        link = tmp_path / "alias.noindex"
        link.symlink_to(tmp_path)
        with pytest.raises(ValueError, match="allow-indexing"):
            check_destination(str(link / "disk.dd"))
        folder.chmod(0o755)
        with pytest.raises(ValueError, match="private unpack"):
            prepare_unpack(archive, None, False)


def test_unpacked_member_and_manifest_private(tmp_path, capsys):
    from analizator.commands_unpack import _print
    from analizator.contracts.types import Artifact
    from analizator.unpack.run import UnpackResult, _write_manifest
    from analizator.unpack.writer import UnpackWriter

    writer = UnpackWriter(str(tmp_path), "file")
    writer.feed(Artifact("unpack", "unpack_data", "sub/file", None,
                         {"seq": 1, "offset": 0, "b64": "YQ==", "last": True}))
    assert mode(tmp_path / "sub") == 0o700
    assert mode(tmp_path / "sub/file") == 0o400
    manifest = tmp_path / "manifest.json"
    result = UnpackResult("file.zip", "zip", str(tmp_path), str(manifest), Digests(1, "", "", ""),
                          writer.files, errors=["bad\x1b[0m\nline"])
    _write_manifest(result, False, 0)
    assert mode(manifest) == 0o400
    _print(argparse.Namespace(json=False), result)
    assert r"bad\u001b[0m\u000aline" in capsys.readouterr().err


def test_cli_checks_explicit_output_before_opening_source(tmp_path, capsys):
    from analizator.cli import main

    with patch("sys.platform", "darwin"):
        assert main(["acquire", "unused", "--out", str(tmp_path / "outside.dd")]) == 1
    assert ".noindex" in capsys.readouterr().err
    assert not (tmp_path / "outside.dd").exists()
