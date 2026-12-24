"""Portable path policy tests and opt-in acceptance on actual Windows NTFS."""
import hashlib
import json
import os
import sys
import zipfile
from contextlib import contextmanager
from pathlib import Path

import pytest

from analizator.unpack import unpack_archive
from analizator.unpack import windows_output as output
from analizator.unpack.names import UnsafeName


def test_output_chain_contains_the_drive_and_each_parent():
    parts = output._output_chain(r"C:\cases\evidence")
    assert [str(p) for p in parts] == ["C:\\", "C:\\cases", "C:\\cases\\evidence"]


def test_only_absolute_drive_paths_are_supported():
    for path in (r"cases\evidence", r"C:cases\evidence", r"\\server\share\evidence"):
        with pytest.raises(UnsafeName, match="absolute local drive"):
            output._output_chain(path)


def test_pinned_ancestors_close_in_reverse_order(monkeypatch):
    events = []

    def drive(anchor):
        events.append(("drive", anchor))
        return 1

    def relative(parent, name, *, directory, create):
        assert directory and not create
        events.append(("open", parent, name))
        return parent + 1

    monkeypatch.setattr(output, "_open_drive", drive)
    monkeypatch.setattr(output, "_open_relative", relative)
    monkeypatch.setattr(output, "_check_directory", lambda handle: events.append(("check", handle)))
    monkeypatch.setattr(output, "_close", lambda handle: events.append(("close", handle)))
    with output.pin_output(r"C:\cases\evidence") as h:
        assert h == 3
        assert events[-1] == ("check", 3)
    assert events == [
        ("drive", "C:\\"), ("check", 1), ("open", 1, "cases"), ("check", 2),
        ("open", 2, "evidence"), ("check", 3), ("close", 3), ("close", 2), ("close", 1),
    ]


def test_writer_leaves_only_complete_members_with_mocked_handle_backend(tmp_path, monkeypatch):
    from analizator.contracts.types import Artifact
    from analizator.unpack import writer

    target = tmp_path / "nested.raw"
    target.write_bytes(b"old")
    new = tmp_path / "new.raw"

    class Stage:
        def __init__(self, path):
            self.path = path
            self.fd = os.open(tmp_path / "stage", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            self.temp = tmp_path / "stage"

        def commit(self):
            if self.path.exists():
                raise FileExistsError(self.path)
            self.temp.rename(self.path)

    @contextmanager
    def stage(root, parts):
        assert root == 12
        st = Stage(tmp_path / parts[-1])
        try:
            yield st
        finally:
            os.close(st.fd)
            st.temp.unlink(missing_ok=True)

    monkeypatch.setattr(output, "stage_output", stage)
    w = writer.UnpackWriter(str(tmp_path), "unused")
    # Keep POSIX setup for the portable test but route the write through the Windows path glue.
    w._win_root = 12
    monkeypatch.setattr(w, "_open_anchored", w._open_windows)
    try:
        for index, name in enumerate(("nested.raw", "new.raw"), 1):
            w.feed(Artifact("unpack", "unpack_data", name, None, {
                "seq": index, "offset": 0, "last": True, "b64": "bmV3",
            }))
    finally:
        w.close()
    assert target.read_bytes() == b"old"
    assert new.read_bytes() == b"new"
    assert "never overwritten" in w.files[0]["error"]
    assert w.files[1]["sha256"] == hashlib.sha256(b"new").hexdigest()


@pytest.mark.skipif(sys.platform != "win32", reason="requires actual Windows and NTFS")
@pytest.mark.skipif(not os.environ.get("ANALIZATOR_TEST_WINDOWS_UNPACK"),
                    reason="set ANALIZATOR_TEST_WINDOWS_UNPACK=1 on the Windows acceptance host")
def test_native_windows_zip_output(tmp_path):
    archive = tmp_path / "test.zip"
    out = tmp_path / "output"
    out.mkdir()
    existing = out / "keep.raw"
    existing.write_bytes(b"original")
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("keep.raw", b"do not replace")
        z.writestr("nested/image.raw", bytes(4096))
    result = unpack_archive(str(archive), out_dir=str(out))
    assert existing.read_bytes() == b"original"
    extracted = out / "nested" / "image.raw"
    assert extracted.read_bytes() == bytes(4096)
    assert result.unpacked == [str(extracted)]
    assert Path(result.manifest).parent == out
    manifest = json.loads(Path(result.manifest).read_text(encoding="utf-8"))
    assert [f["sha256"] for f in manifest["files"] if f["path"]] == [hashlib.sha256(bytes(4096)).hexdigest()]
    assert not list(out.rglob(".unpack-*.tmp"))
