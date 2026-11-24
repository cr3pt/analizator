import hashlib
import os

import pytest

from analizator.contracts import ImageSource
from analizator.imageio import RawImage


@pytest.fixture
def img_path(tmp_path):
    p = tmp_path / "t.dd"
    p.write_bytes(os.urandom(3 * 1024 * 1024 + 123))
    return str(p)


def _sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def test_is_image_source(img_path):
    with RawImage(img_path) as img:
        assert isinstance(img, ImageSource)
        assert img.info().size == os.path.getsize(img_path)
        assert img.info().format == "raw"


def test_read_at_matches_file(img_path):
    data = open(img_path, "rb").read()
    with RawImage(img_path) as img:
        assert img.read_at(10, 1000) == data[10:1010]
        assert img.read_at(len(data) - 5, 100) == data[-5:]
        assert img.read_at(len(data) + 10, 10) == b""


def test_invalid_args_and_closed(img_path):
    img = RawImage(img_path)
    with pytest.raises(ValueError):
        img.read_at(-1, 1)
    img.close()
    with pytest.raises(ValueError):
        img.read_at(0, 1)


def test_hash_and_mtime_unchanged_after_read(img_path):
    before, mtime = _sha(img_path), os.stat(img_path).st_mtime_ns
    with RawImage(img_path) as img:
        h = hashlib.sha256()
        for chunk in img.iter_chunks(4096):
            h.update(chunk)
        assert h.hexdigest() == before
    assert _sha(img_path) == before
    assert os.stat(img_path).st_mtime_ns == mtime


def test_fd_is_not_writable(img_path):
    with RawImage(img_path) as img:
        with pytest.raises(OSError):
            os.write(img._fd, b"x")
    assert not hasattr(RawImage, "write")
