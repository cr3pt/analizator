import pytest

from analizator.contracts import FileSystem
from analizator.contracts.types import ImageInfo, Partition
from analizator.fs import FilesystemOpenError, TskFileSystem, TskVolume

S = 10**9


class _Name:
    def __init__(self, name, flags=1):
        self.name, self.flags = name, flags


class _Meta:
    def __init__(self, mtype, size=0, addr=1, **times):
        self.type, self.size, self.addr, self.flags = mtype, size, addr, 1
        for k in ("mtime", "atime", "ctime", "crtime"):
            setattr(self, k, times.get(k, 0))
        self.mtime_nano = times.get("mtime_nano", 0)


class _Info:
    def __init__(self, name=None, meta=None):
        self.name, self.meta = name, meta


class _Entry:
    def __init__(self, name, meta, flags=1, attrs=()):
        self.info = _Info(_Name(name, flags), meta)
        self._attrs = list(attrs)

    def __iter__(self):
        return iter(self._attrs)


class _Attr:
    def __init__(self, name, size, atype, aid):
        self.info = _Info()
        self.info.name, self.info.size, self.info.type, self.info.id = name, size, atype, aid


class _File:
    def __init__(self, meta, data=b"", attrs=()):
        self.info, self.data, self.attrs = _Info(None, meta), data, list(attrs)

    def read_random(self, offset, n, atype=None, aid=None):
        if atype is not None:
            return next(d for (nm, t, i, d) in self.attrs if (t, i) == (atype, aid))[offset : offset + n]
        return self.data[offset : offset + n]

    def __iter__(self):
        return iter(_Attr(nm, len(d), t, i) for (nm, t, i, d) in self.attrs)


def make_tsk(dirs, files, fail=False):
    class T:
        TSK_IMG_TYPE_EXTERNAL = 9
        TSK_FS_NAME_FLAG_ALLOC, TSK_FS_NAME_FLAG_UNALLOC = 1, 2
        TSK_FS_META_TYPE_REG, TSK_FS_META_TYPE_DIR, TSK_FS_META_TYPE_LNK = 1, 2, 3
        TSK_FS_TYPE_NTFS, TSK_FS_TYPE_EXT4, TSK_FS_TYPE_HFS = 10, 20, 30
        TSK_FS_META_FLAG_UNALLOC, TSK_FS_ATTR_TYPE_NTFS_DATA = 2, 128
        offsets = []

        class Img_Info:
            def __init__(self, url="", type=None):
                pass

        class FS_Info:
            def __init__(self, img, offset=0):
                if fail:
                    raise OSError("unsupported")
                T.offsets.append(offset)
                T.img = img
                self.info = type("I", (), {"ftype": T.TSK_FS_TYPE_NTFS})()

            def open_dir(self, path):
                if path not in dirs:
                    raise OSError("no dir")
                return iter(dirs[path])

            def open(self, path):
                if path not in files:
                    raise OSError("no file")
                return files[path]

    return T


class Img:
    def info(self):
        return ImageInfo("mem", 4096, "raw")

    def read_at(self, offset, size):
        return bytes([offset % 256]) * size


PART = Partition(1, 1048576, 4096, "gpt", "X")
D, R = 2, 1


def build():
    dirs = {
        "/": [
            _Entry(b".", _Meta(D, addr=5)),
            _Entry(b"docs", _Meta(D, addr=10, mtime=100, mtime_nano=7)),
            _Entry(b"a.txt", _Meta(R, 5, 11, mtime=50, crtime=0, atime=60, ctime=70)),
            _Entry(b"gone.bin", _Meta(R, 3, 12), flags=2),
            _Entry(b"bad\xff.txt", _Meta(R, 1, 13)),
            _Entry(b"nometa", None),
            _Entry(b"loop", _Meta(D, addr=10)),
        ],
        "/docs": [_Entry(b"..", _Meta(D, addr=5)), _Entry(b"b.txt", _Meta(R, 2, 14))],
        "/loop": [_Entry(b"never", _Meta(R, 1, 99))],
    }
    ads = [(b"Zone.Identifier", 128, 4, b"[ZoneTransfer]\nZoneId=3"), (b"$I30", 144, 5, b"x"),
           (None, 128, 0, b"main")]
    files = {"/a.txt": _File(_Meta(R, 5, 11), b"hello", ads)}
    return make_tsk(dirs, files)


def open_fs(tsk=None):
    return TskFileSystem(Img(), PART, tsk or build())


def test_protocol_and_type_and_offset():
    t = build()
    fs = TskFileSystem(Img(), PART, t)
    assert isinstance(fs, FileSystem) and fs.fs_type == "ntfs"
    assert t.offsets == [1048576]
    assert t.img.read(8, 2) == bytes([8]) * 2 and t.img.get_size() == 4096


def test_walk_paths_kinds_flags():
    entries = {e.path: e for e in open_fs().walk()}
    assert "/docs/b.txt" in entries and "/loop/never" not in entries
    assert not any(p.endswith(("/.", "/..")) for p in entries)
    assert entries["/docs"].kind == "dir" and entries["/a.txt"].kind == "file"
    assert entries["/gone.bin"].allocated is False
    assert "/bad\\xff.txt" in entries
    assert entries["/nometa"].inode == 0 and entries["/nometa"].allocated is False


def test_timestamps_ns_and_zero_is_none():
    entries = {e.path: e for e in open_fs().walk()}
    assert entries["/docs"].mtime_ns == 100 * S + 7
    a = entries["/a.txt"]
    assert (a.mtime_ns, a.atime_ns, a.ctime_ns, a.btime_ns) == (50 * S, 60 * S, 70 * S, None)


def test_read_clamps_and_validates():
    fs = open_fs()
    assert fs.read("/a.txt", 1, 3) == b"ell"
    assert fs.read("/a.txt", 3, 100) == b"lo"
    assert fs.read("/a.txt", 9, 5) == b""
    with pytest.raises(ValueError):
        fs.read("/a.txt", -1, 1)


def test_stat_and_missing():
    fs = open_fs()
    assert fs.stat("a.txt").size == 5
    with pytest.raises(FileNotFoundError):
        fs.stat("/nope")


def test_xattrs_named_streams_only():
    assert open_fs().xattrs("/a.txt") == {"Zone.Identifier": b"[ZoneTransfer]\nZoneId=3"}


def test_open_failure_and_unreadable_dir_recorded():
    with pytest.raises(FilesystemOpenError):
        TskFileSystem(Img(), PART, make_tsk({}, {}, fail=True))
    fs = TskFileSystem(Img(), PART, make_tsk({"/": [_Entry(b"d", _Meta(D, addr=3))]}, {}))
    assert [e.path for e in fs.walk()] == ["/d"] and "cannot open directory /d" in fs.errors[0]


def test_volume_opens_filesystem():
    assert TskVolume(Img(), PART, build()).open_filesystem().fs_type == "ntfs"


@pytest.mark.parametrize("path", ["/a.txt", "/a.txt:Zone.Identifier"])
def test_scanner_stream_reuses_one_open_and_reads_exact_chunks(monkeypatch, path):
    from analizator.detect import hashlist

    fs = open_fs()
    entry = fs.stat(path)
    expected = fs.read(path, 0, entry.size)
    open_file = fs._fs.open
    calls = []

    def opened(name):
        calls.append(name)
        return open_file(name)

    monkeypatch.setattr(fs._fs, "open", opened)
    monkeypatch.setattr(hashlist, "CHUNK", 2)
    chunks = list(hashlist.file_chunks(fs, entry))
    assert b"".join(chunks) == expected
    assert len(chunks) > 1 and all(0 < len(b) <= 2 for b in chunks)
    assert calls == ["/a.txt"]
    with pytest.raises(OSError, match="short read"):
        list(fs.stream_chunks(path, entry.size + 1, 2))
