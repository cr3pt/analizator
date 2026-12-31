from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml as xml
from analizator.artifacts.evtx_file import _tau_scalar

SECOND = 1_000_000_000
END = 32_535_216_000 * SECOND


def test_filetime_precision_and_tau() -> None:
    stamp = xml.FileTime(123456789)
    assert str(stamp) == "1970-01-01T00:00:00.123456789Z"
    assert _tau_scalar(stamp) == "1970-01-01T00:00:00.1234567Z"
    assert xml.filetime(0) is None


def test_filetime_calendar() -> None:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    for year in range(1970, 3001):
        for month in (1, 3, 12):
            boundary = datetime(year, month, 1, tzinfo=UTC)
            for delta in (-1, 0):
                day = boundary + timedelta(days=delta)
                if day < epoch:
                    continue
                ns = ((day - epoch).days * 86400 + 86399) * SECOND + 999999999
                assert str(xml.FileTime(ns)) == day.strftime("%Y-%m-%dT23:59:59.999999999Z")


def test_filetime_native_bounds() -> None:
    render = getattr(xml._NATIVE, "format_filetime", None)
    if render is None:
        pytest.skip("requires native FILETIME formatting")
    assert render(0) == "1970-01-01T00:00:00.000000000Z"
    assert render(END - 1) == "3000-12-31T23:59:59.999999999Z"
    for ns in (-1, END, (1 << 127) - 1):
        assert render(ns) is None


@pytest.mark.parametrize("ns", [-1, END, 1 << 140])
def test_filetime_python_fallback(ns: int) -> None:
    def result() -> str | type[Exception]:
        try:
            return str(xml.FileTime(ns))
        except (OverflowError, OSError, ValueError) as error:
            return type(error)

    with patch.object(xml, "_NATIVE", None):
        expected = result()
    assert result() == expected
