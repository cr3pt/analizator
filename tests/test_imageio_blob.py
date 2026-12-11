"""Blob layer under the container readers (T-037a)."""
import pytest

from analizator.imageio.blob import FileBlob, FileDir, as_blob


def test_file_blob_reads_and_closes(tmp_path):
    p = tmp_path / "f.bin"
    p.write_bytes(b"0123456789")
    b = as_blob(str(p))
    assert isinstance(b, FileBlob) and b.size == 10 and b.name == str(p)
    assert b.pread(3, 4) == b"456" and b.pread(5, 8) == b"89"
    b.close()
    b.close()
    with pytest.raises(ValueError, match="closed"):
        b.pread(1, 0)
    assert as_blob(b) is b


@pytest.mark.parametrize("name", ["../x", "bands/../../etc/passwd", "bands/1G", "/etc/passwd", "Info.plist/x",
                                  "bands/", "bands/0123456789abcdef0"])
def test_file_dir_refuses_names_outside_the_bundle_layout(tmp_path, name):
    with pytest.raises(ValueError, match="invalid member"):
        FileDir(str(tmp_path)).open(name)


def test_file_dir_missing_member_and_fd_bound(tmp_path):
    (tmp_path / "bands").mkdir()
    for i in range(5):
        (tmp_path / "bands" / f"{i:x}").write_bytes(bytes([i]))
    d = FileDir(str(tmp_path), max_open=2)
    assert d.open("token") is None
    assert [d.open(f"bands/{i:x}").pread(1, 0) for i in range(5)] == [bytes([i]) for i in range(5)]
    assert len(d._open) <= 2
    d.close()
