from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfoNotFoundError

import pytest

from analizator import timeutil as t


def ref_ns(dt):
    return int((dt - datetime(1970, 1, 1, tzinfo=UTC)).total_seconds()) * 10**9


def test_cocoa_matches_datetime_reference():
    assert t.from_cocoa(0) == ref_ns(datetime(2001, 1, 1, tzinfo=UTC))
    assert t.from_cocoa(700_000_000) == ref_ns(
        datetime(2001, 1, 1, tzinfo=UTC) + timedelta(seconds=700_000_000)
    )
    assert t.from_cocoa(1.5) == t.from_cocoa(1) + 500_000_000


def test_epoch_origins_map_to_unix_zero():
    assert t.from_filetime(116_444_736_000_000_000) == 0
    assert t.from_hfs(2_082_844_800) == 0
    assert t.from_webkit_us(11_644_473_600 * 10**6) == 0
    assert t.from_unix_ms(1) == 10**6 and t.from_unix_us(1) == 10**3


def test_filetime_and_webkit_reference_dates():
    d = datetime(2020, 5, 17, 12, 30, tzinfo=UTC)
    secs = int((d - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds())
    assert t.from_filetime(secs * 10**7) == ref_ns(d)
    assert t.from_webkit_us(secs * 10**6) == ref_ns(d)
    hfs = int((d - datetime(1904, 1, 1, tzinfo=UTC)).total_seconds())
    assert t.from_hfs(hfs) == ref_ns(d)


def test_imessage_seconds_and_nanoseconds_agree():
    assert t.from_imessage(700_000_000) == t.from_imessage(700_000_000 * 10**9)


def test_to_iso_utc_and_nanoseconds():
    assert t.to_iso(0) == "1970-01-01T00:00:00.000000000Z"
    assert t.to_iso(1_000_000_123) == "1970-01-01T00:00:01.000000123Z"


def test_to_iso_timezone_winter_and_summer():
    winter = ref_ns(datetime(2024, 1, 15, 12, 0, tzinfo=UTC))
    summer = ref_ns(datetime(2024, 7, 15, 12, 0, tzinfo=UTC))
    assert t.to_iso(winter, "Europe/Warsaw") == "2024-01-15T13:00:00.000000000+01:00"
    assert t.to_iso(summer, "Europe/Warsaw") == "2024-07-15T14:00:00.000000000+02:00"


def test_pre_epoch_value():
    assert t.to_iso(-10**9) == "1969-12-31T23:59:59.000000000Z"


@pytest.mark.parametrize("bad", ["Not/AZone"])
def test_unknown_timezone_raises(bad):
    with pytest.raises(ZoneInfoNotFoundError):
        t.to_iso(0, bad)


def test_source_clock_never_supplies_a_missing_or_unrecognized_offset():
    from analizator.timeutil import source_clock

    assert source_clock("2026-01-01T08:03:00.123456789-02:00")[1:] == (
        "2026-01-01T10:03:00.123456789Z", "explicit_offset",
    )
    for raw in ("2026-01-01T08:03:00", "2026-01-01T08:03:00-00:00", "2026-01-01T08:03:00+00:60"):
        assert source_clock(raw) == (raw, None, "unknown")
    assert source_clock(None) == (None, None, "not_recorded")
