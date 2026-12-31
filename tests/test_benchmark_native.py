import tracemalloc
from tempfile import TemporaryFile
from unittest.mock import patch

import pytest

from scripts import benchmark_native as bench


@pytest.mark.parametrize("failure,backend", [(2, "Python"), (3, "Rust"), (15, "Rust")])
def test_timed_mismatch(failure, backend):
    results = (i == failure for i in range(16))
    with patch.object(bench.scan_priority, "_contains_key", object()):
        with pytest.raises(ValueError, match=backend):
            bench.measure("probe", bench.scan_priority, "_contains_key", lambda: next(results))


def test_new_mapping_per_run():
    key = bytes(32)
    with TemporaryFile() as f:
        f.write(key)
        f.flush()
        with patch.object(bench.scan_priority, "unpack", wraps=bench.scan_priority.unpack) as unpack:
            for _ in range(2):
                assert bench.mapped_queries(f.fileno(), [key, b"x" * 32]) == [True, False]
            first, second = [call.args[0] for call in unpack.call_args_list]
            assert first is not second and first.closed and second.closed


@pytest.mark.parametrize("size", [31, 33])
def test_invalid_mapping_size(size):
    key = bytes(32)
    # Do not rely on the file position left by a previous Windows mapping.
    with TemporaryFile() as f:
        f.write(bytes(size))
        f.flush()
        with pytest.raises(ValueError, match="invalid scan priority"):
            bench.mapped_queries(f.fileno(), [key])
        if not tracemalloc.is_tracing():
            with pytest.raises(ValueError, match="invalid scan priority"):
                bench.mapped_peak(f.fileno(), [key])
            assert not tracemalloc.is_tracing()
