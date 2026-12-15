# FILE: tests/test_datefilter.py
"""Date filter (T-060a): literal and relative bounds, operators, fields, reference time, sorting."""
import os

import pytest

from analizator.gui.column_filter import sort_rows
from analizator.gui.datefilter import (
    DateError,
    DateRule,
    image_reference,
    make_rule,
    parse_ctime,
    parse_relative,
    parse_when,
)

NS = 1_000_000_000
H = 3600 * NS
DAY = 24 * H
D15 = 1_797_292_800 * NS  # 15.12.2026 00:00 UTC


def test_literal_formats_and_zone():
    assert parse_when("15.12.2026") == parse_when("2026-12-15") == parse_when("15/12/2026") == D15
    assert parse_when("15.12.2026 14:30") == D15 + 14 * H + 30 * 60 * NS
    assert parse_when("  15.12.2026   14:30:05 ") == D15 + 14 * H + 1805 * NS
    assert parse_when("15.12.2026", "Europe/Warsaw") == D15 - H
    assert parse_when("15.12.2026", end=True) == D15 + DAY - 1
    assert parse_when("15.12.2026 14:30", end=True) == D15 + 14 * H + 31 * 60 * NS - 1
    assert parse_when("") is None
    for bad in ("31.02.2026", "wczoraj", "15.12", "48x"):
        with pytest.raises(DateError):
            parse_when(bad, ref_ns=D15)


def test_relative_to_reference():
    assert parse_relative("48h") == parse_relative("-48h") == parse_relative("2d") == -2 * DAY
    assert parse_relative("+2d") == 2 * DAY and parse_relative("1d12h") == -36 * H
    assert parse_relative("30 min") == -1800 * NS and parse_relative("1w") == -7 * DAY
    assert parse_relative("2 dni") == -2 * DAY and parse_relative("3 godz") == -3 * H
    assert parse_relative("15.12.2026") is None
    assert parse_when("48h", ref_ns=D15) == D15 - 2 * DAY and parse_when("obraz", ref_ns=D15) == D15
    assert parse_when("image", ref_ns=D15, end=True) == D15
    with pytest.raises(DateError, match="no reference"):
        parse_when("48h")


def test_operators_and_fields():
    before = make_rule("modified", "before", "15.12.2026")
    assert before.files({"mtime_ns": D15 - 1}) and not before.files({"mtime_ns": D15})
    assert not before.files({"btime_ns": D15 - 1})  # other field
    after = make_rule("any", "after", "15.12.2026")
    assert after.files({"atime_ns": D15 + DAY}) and not after.files({"mtime_ns": D15 + DAY - 1})
    between = make_rule("created", "between", "16.12.2026", "15.12.2026")  # swapped bounds
    assert between.start == D15 and between.stop == D15 + 2 * DAY - 1
    rel = make_rule("any", "between", "48h", "image", ref_ns=D15)
    assert rel.hit(D15 - 2 * DAY) and rel.hit(D15) and not rel.hit(D15 + 1) and not rel.hit(None)
    assert make_rule("any", "before", "") is None and make_rule("any", "between", "", " ") is None
    assert make_rule("any", "between", "15.12.2026", "").stop is None
    with pytest.raises(DateError):
        make_rule("any", "around", "15.12.2026")


def test_timeline_rule_uses_macb_letter():
    rule = DateRule("created", "after", D15, None)
    assert rule.timeline({"ts_ns": D15, "macb": "..CB"}) and not rule.timeline({"ts_ns": D15, "macb": "M..."})
    assert DateRule("any", "after", D15, None).timeline({"ts_ns": D15, "macb": ""})
    assert not rule.timeline({"ts_ns": "x", "macb": "B"})


def test_reference_from_e01_header_or_file(tmp_path):
    assert parse_ctime("Thu Jul 22 15:33:18 2021") == 1_626_967_998 * NS
    assert parse_ctime("Thu Jul 22 15:33:18 2021", "Europe/Warsaw") == 1_626_967_998 * NS - 2 * H
    assert parse_ctime("rubbish\x1b") is None
    assert image_reference("/nope", "Thu Jul 22 15:33:18 2021") == (1_626_967_998 * NS, "acquisition")
    f = tmp_path / "x.dd"
    f.write_bytes(b"x")
    os.utime(f, ns=(5 * NS, 7 * NS))
    ns, source = image_reference(str(f), "garbage")
    assert source in ("file created", "file modified") and ns
    if source == "file modified":
        assert ns == 7 * NS
    assert image_reference(str(tmp_path / "missing")) == (None, "")


def test_e01_acquiry_date_reaches_the_parent():
    pytest.importorskip("pyewf")
    from pathlib import Path

    from analizator.isolated import open_evidence

    img = Path(__file__).parent / "data" / "ext2.E01"
    with open_evidence(str(img)) as ev:
        assert ev.acquired() == "Thu Jul 22 15:33:18 2021"


def test_sort_rows_numbers_text_and_missing_last():
    rows = [{"t": "b", "n": 3}, {"t": "", "n": None}, {"t": "A", "n": 1}, {"t": "c", "n": 2}]
    assert [r["t"] for r in sort_rows(rows, "t")] == ["A", "b", "c", ""]
    assert [r["t"] for r in sort_rows(rows, "t", True)] == ["c", "b", "A", ""]
    assert [r["n"] for r in sort_rows(rows, "time", by="n")] == [1, 2, 3, None]
    mixed = [{"v": 10}, {"v": "9"}]
    assert [r["v"] for r in sort_rows(mixed, "v")] == [10, "9"]
