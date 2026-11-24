import hashlib
import os

import pytest

from analizator.hashing import hash_chunks, hash_image


class _Mem:
    def __init__(self, data, truncate_at=None):
        self.data, self.cut = data, truncate_at

    def info(self):
        class _I:
            size = len(self.data)

        return _I()

    def read_at(self, offset, size):
        end = offset + size if self.cut is None else min(offset + size, self.cut)
        return self.data[offset:end]


def test_known_vectors_abc():
    d = hash_chunks([b"a", b"bc"])
    assert d.size == 3
    assert d.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert d.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert d.sha256 == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_empty():
    d = hash_chunks([])
    assert d.size == 0 and d.md5 == hashlib.md5(b"").hexdigest()


def test_hash_image_matches_hashlib_across_chunk_sizes():
    data = os.urandom(1_000_003)
    for chunk in (1, 4096, 1 << 20, 2_000_000):
        if chunk == 1:
            continue
        d = hash_image(_Mem(data), chunk)
        assert d.sha256 == hashlib.sha256(data).hexdigest()
        assert d.md5 == hashlib.md5(data).hexdigest()
        assert d.sha1 == hashlib.sha1(data).hexdigest()
        assert d.size == len(data)


def test_short_read_raises():
    with pytest.raises(OSError):
        hash_image(_Mem(os.urandom(5000), truncate_at=100), 1000)
