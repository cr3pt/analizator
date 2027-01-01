"""Cross-window reads through the worker cache, without a container decoder."""
from collections import OrderedDict
from pathlib import Path
from unittest.mock import Mock

import pytest

from analizator.worker import client, container


@pytest.mark.parametrize("module", [client, container])
@pytest.mark.parametrize("fallback", [False, True])
def test_cached_crossings(monkeypatch, module, fallback):
    if fallback:
        monkeypatch.setattr(module, "_join_blocks", None)
    elif module._join_blocks is None:
        pytest.skip("native join_blocks unavailable")
    else:
        join = Mock(wraps=module._join_blocks)
        monkeypatch.setattr(module, "_join_blocks", join)
    data = bytes(range(251)) * 5000
    ch = Mock()
    ch.read.side_effect = lambda o, n, file=0: data[o:o+n]
    if module is client:
        read = client.RemoteImage(ch, len(data), cache_windows=1).read_at
    else:
        blob = container._EwfBlob(ch, 0, len(data), OrderedDict(), capacity=4)

        def read(o, n):
            return blob.pread(n, o)
    for start in [65536 - 123, 196608, len(data) - 96001]:
        for length in (128, 16384, 32768, 131072, 262143):
            assert read(start, length) == data[start:start+length]
    if not fallback:
        assert join.called


def test_short_second_window_can_be_retried():
    ch = Mock()
    window = 256 << 10
    ch.read.side_effect = [b"a" * window, b"b", b"b" * window]
    img = client.RemoteImage(ch, 2 * window)
    with pytest.raises(client.RemoteReadError):
        img.read_at(window - 1, 32768)
    assert img.read_at(window - 1, 32768) == b"a" + b"b" * 32767
    assert ch.read.call_count == 3


def test_public_segment_warm_page_and_tail():
    data = (Path(__file__).parent / "data/ext2.E01").read_bytes()
    ch = Mock()
    ch.read.side_effect = lambda o, n, file: data[o:o+n]
    blob = container._EwfBlob(ch, 0, len(data), OrderedDict())
    for offset in (256, 256, len(data) - 11):
        assert blob.pread(4096, offset) == data[offset:offset+4096]
    ch.read.assert_called_once_with(0, len(data), 0)
