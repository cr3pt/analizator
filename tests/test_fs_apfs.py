# FILE: tests/test_fs_apfs.py
"""ApfsFileSystem against a fake pyfsapfs (API of libfsapfs-python 20261030). Real image: VALIDATION.md."""
import io
import stat

import pytest

from analizator.fs.apfs import ApfsFileSystem, ApfsOpenError, SourceFile, is_apfs
from analizator.worker.tasks import fs as task

NS = 1_700_000_000_000_000_000


class Img:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def info(self):
        return None

    def read_at(self, offset, size):
        return self.data[offset:offset + size]


class Xattr:
    def __init__(self, name, value):
        self.name, self.value = name, value

    def get_name(self):
        return self.name

    def get_size(self):
        return len(self.value)

    def read_buffer_at_offset(self, n, off):
        return self.value[off:off + n]


class Entry:
    def __init__(self, ident, name, mode, data=b"", kids=(), xattrs=()):
        self.ident, self.name, self.mode, self.data = ident, name, mode, data
        self.kids, self.xattrs = list(kids), list(xattrs)

    def get_identifier(self):
        return self.ident

    def get_name(self):
        return self.name

    def get_file_mode(self):
        return self.mode

    def get_size(self):
        return len(self.data)

    def get_number_of_sub_file_entries(self):
        return len(self.kids)

    def get_sub_file_entry(self, i):
        return self.kids[i]

    def read_buffer_at_offset(self, n, off):
        return self.data[off:off + n]

    def get_number_of_extended_attributes(self):
        return len(self.xattrs)

    def get_extended_attribute(self, i):
        return self.xattrs[i]

    def __getattr__(self, name):
        if name.endswith("_time_as_integer"):
            return lambda: 0 if "access" in name else NS + self.ident
        raise AttributeError(name)


QUAR = Xattr("com.apple.quarantine", b"0081;6553f100;Safari;")
ROOT = Entry(2, "", stat.S_IFDIR, kids=[
    Entry(16, "Users", stat.S_IFDIR, kids=[Entry(17, "a.txt", stat.S_IFREG, b"hello", xattrs=[QUAR])]),
    Entry(18, "link", stat.S_IFLNK, b"Users/a.txt"),
])


class Volume:
    def __init__(self, locked=False):
        self.locked, self.pw = locked, None

    def get_name(self):
        return "Macintosh HD"

    def is_locked(self):
        return self.locked

    def set_password(self, pw):
        self.pw = pw

    def unlock(self):
        self.locked = self.pw != "secret"
        return not self.locked

    def get_file_entry_by_path(self, path):
        node = ROOT
        for part in [p for p in path.split("/") if p]:
            node = next((k for k in node.kids if k.name == part), None)
            if node is None:
                return None
        return node


class Lib:
    def __init__(self, n=1, locked=False):
        self.n, self.locked, self.opened = n, locked, None
        lib = self

        class Container:
            def open_file_object(self, f):
                lib.opened = f
                if f.read(4) == b"BAD!":
                    raise OSError("not a container")

            def get_number_of_volumes(self):
                return lib.n

            def get_volume(self, i):
                return Volume(lib.locked)

        self.container = Container


def make(**kw):
    lib = Lib(**{k: v for k, v in kw.items() if k in ("n", "locked")})
    data = bytes(64)
    fs = ApfsFileSystem(Img(data), 0, len(data), kw.get("volume", 0), kw.get("password"), lib=lib)
    return fs, lib


def test_walk_stat_read_xattrs_and_times():
    fs, _ = make()
    entries = {e.path: e for e in fs.walk()}
    assert list(entries) == ["/Users", "/link", "/Users/a.txt"]  # children before descending
    a = entries["/Users/a.txt"]
    assert (a.kind, a.size, a.inode, a.mtime_ns, a.atime_ns) == ("file", 5, 17, NS + 17, None)
    assert entries["/link"].kind == "symlink" and entries["/Users"].size == 0
    assert fs.read("/Users/a.txt", 1, 100) == b"ello" and fs.read("/Users/a.txt", 9, 1) == b""
    assert fs.xattrs("/Users/a.txt") == {"com.apple.quarantine": QUAR.value}
    assert fs.stat("/Users/a.txt") == a and fs.added_time_ns("/Users/a.txt") == NS + 17
    assert [e.path for e in fs.walk("/Users")] == ["/Users/a.txt"]
    with pytest.raises(FileNotFoundError):
        fs.read("/nope", 0, 1)


def test_volume_selection_and_encryption():
    with pytest.raises(ApfsOpenError, match="no APFS volume 3"):
        make(volume=3)
    with pytest.raises(ApfsOpenError, match="locked"):
        make(locked=True)
    with pytest.raises(ApfsOpenError, match="unlock failed"):
        make(locked=True, password="wrong")
    fs, _ = make(locked=True, password="secret")
    assert fs.volume_name == "Macintosh HD"


def test_container_open_error_is_wrapped():
    lib = Lib()
    with pytest.raises(ApfsOpenError, match="not a container"):
        ApfsFileSystem(Img(b"BAD!" + bytes(60)), 0, 64, lib=lib)


def test_source_file_window_semantics():
    f = SourceFile(Img(b"0123456789"), 2, 5)
    assert f.read(3) == b"234" and f.tell() == 3 and f.read() == b"56" and f.read(4) == b""
    assert f.seek(-1, io.SEEK_END) == 4 and f.read() == b"6"
    assert f.seek(1) == 1 and f.get_size() == 5 and f.get_offset() == 1
    with pytest.raises(OSError):
        f.seek(-10, io.SEEK_CUR)


def test_is_apfs_and_open_fs_dispatch(monkeypatch):
    img = Img(bytes(32) + b"NXSB" + bytes(4096))
    assert is_apfs(img) and not is_apfs(Img(bytes(4200)))
    seen = {}

    class FakeApfs:
        def __init__(self, image, offset, size, volume, password=None, recovery_key=None):
            seen.update(offset=offset, size=size, volume=volume)

    monkeypatch.setattr("analizator.fs.apfs.ApfsFileSystem", FakeApfs)
    assert isinstance(task.open_fs(img, 4132, 2), FakeApfs) and seen == {"offset": 0, "size": 4132, "volume": 2}
