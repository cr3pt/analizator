"""Platform hints do not infer an OS from the filesystem alone."""
from types import SimpleNamespace

import pytest

from analizator.contracts.types import FileEntry
from analizator.scan_scope import Scope, detect, mismatches
from analizator.worker.tasks.fs import TaskParamsError, validate

WINDOWS = {"/Windows/System32/config/SYSTEM", "/Windows/System32/config/SOFTWARE"}
MACOS = {"/System/Library/CoreServices/SystemVersion.plist"}
LINUX = {"/etc/os-release", "/etc/passwd"}


def profile(paths, fs_type, *, allocated=True):
    def stat(path):
        if path not in paths:
            raise OSError("no such path")
        return FileEntry(path, 1, "file", 100, allocated)
    return detect(SimpleNamespace(stat=stat, fs_type=fs_type))


@pytest.mark.parametrize(("paths", "fs_type", "want"), [
    (WINDOWS, "ntfs", "windows"), (MACOS, "apfs", "macos"), (LINUX, "ext4", "linux"),
    (WINDOWS | MACOS, "ntfs", "mixed"), ({"/Windows/System32/config/SYSTEM"}, "ntfs", "unknown"),
    (set(), "ntfs", "unknown"), (set(), "apfs", "unknown"),
])
def test_probe_uses_fixed_allocated_platform_paths(paths, fs_type, want):
    assert profile(paths, fs_type) == want


def test_deleted_markers_are_not_a_platform_signal():
    assert profile(WINDOWS, "ntfs", allocated=False) == "unknown"


def test_compatible_engines_and_mixed_volume_not_excluded():
    names = ["macho", "evtx", "apfsmeta", "mft", "signatures", "browsers", "yara", "clamav", "quarantine", "mail"]
    assert mismatches(Scope("windows", "ntfs"), names) == [("macho", "macos"), ("apfsmeta", "apfs"), ("quarantine", "unix")]
    assert mismatches(Scope("macos", "apfs"), names) == [("evtx", "windows"), ("mft", "ntfs")]
    for state in ("unknown", "mixed"):
        assert mismatches(Scope(state, "ntfs"), names) == [("apfsmeta", "apfs")]
    assert mismatches(Scope(), names) == []


def test_only_probe_accepts_layout_flag():
    assert validate({"op": "probe", "size": 20, "scan_layout": True})["scan_layout"] is True
    for extra in ({"op": "read", "scan_layout": True}, {"scan_layout": False}, {"scan_layout": 1}):
        with pytest.raises(TaskParamsError):
            validate({"op": "probe", "size": 20, **extra})


def test_worker_probe_emits_only_layout_metadata(monkeypatch):
    from analizator.worker.tasks.fs import run

    monkeypatch.setattr("analizator.worker.tasks.fs_crypto.layer", lambda ch, image, p, secret: image)
    monkeypatch.setattr("analizator.unlock.take_from_env", lambda: None)
    root = FileEntry("/Windows", 1, "dir", 0)

    def stat(path):
        assert path.startswith("/")
        if path not in WINDOWS:
            raise OSError("no such path")
        return FileEntry(path, 2, "file", 100)

    def no_read(*_):
        pytest.fail("the layout probe must not read file contents")

    fs = SimpleNamespace(fs_type="ntfs", stat=stat, walk=lambda _: iter([root]), read=no_read)
    emitted = []
    worker = SimpleNamespace(artifact=emitted.append, pull=no_read)
    run(worker, validate({"op": "probe", "size": 20, "scan_layout": True}), fs_factory=lambda *_: fs)
    assert [(a.kind, a.data) for a in emitted] == [
        ("fs_info", {"fs_type": "ntfs"}), ("scan_layout", {"platform": "windows"})]
