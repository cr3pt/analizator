import dataclasses

import pytest

from analizator.contracts import (
    Artifact,
    AuditEvent,
    FileEntry,
    FileSystem,
    ImageInfo,
    ImageSource,
    IngestModule,
)


class _Img:
    def info(self):
        return ImageInfo("x", 0, "raw")

    def read_at(self, offset, size):
        return b""

    def close(self):
        pass


class _Fs:
    fs_type = "test"

    def walk(self, path="/"):
        return iter(())

    def stat(self, path):
        return FileEntry(path, 1, "file", 0)

    def read(self, path, offset, size):
        return b""

    def xattrs(self, path):
        return {}


class _Mod:
    name = "m"
    version = "1"

    def run(self, fs, emit):
        emit(Artifact("m", "k", "/"))


def test_protocols_structural():
    assert isinstance(_Img(), ImageSource)
    assert isinstance(_Fs(), FileSystem)
    assert isinstance(_Mod(), IngestModule)
    assert not isinstance(object(), ImageSource)


def test_types_are_frozen():
    entry = FileEntry("/a", 1, "file", 3)
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.size = 5  # type: ignore[misc]


def test_module_emits_artifact():
    out = []
    _Mod().run(_Fs(), out.append)
    assert out[0].module == "m"


def test_audit_event_defaults():
    ev = AuditEvent(0, "a", "open", "/img", "0" * 64)
    assert ev.sha256 is None and ev.details == {}
