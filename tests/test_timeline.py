import io
import json

from analizator.contracts.types import Artifact, FileEntry
from analizator.timeline import build, from_entries, to_csv, to_json

S = 10**9


def test_macb_merge_same_timestamp():
    e = FileEntry("/a", 1, "file", 0, mtime_ns=1 * S, ctime_ns=1 * S, btime_ns=1 * S, atime_ns=2 * S)
    ev = sorted(from_entries([e]), key=lambda x: x.ts_ns)
    assert [(x.ts_ns, x.macb) for x in ev] == [(1 * S, "M.CB"), (2 * S, ".A..")]


def test_none_timestamps_skipped():
    assert from_entries([FileEntry("/a", 1, "file", 0)]) == []


def test_build_sorted_and_includes_artifacts():
    e = FileEntry("/b", 1, "file", 0, mtime_ns=5 * S)
    a = Artifact("plist", "launchagent", "/a", 3 * S, {"label": "x"})
    skipped = Artifact("m", "k", "/c", None)
    ev = build([e], [a, skipped])
    assert [x.source for x in ev] == ["plist", "fs"]
    assert json.loads(ev[0].detail) == {"label": "x"}


def test_csv_neutralizes_formula_injection():
    e = FileEntry("=cmd|' /C calc'!A0", 1, "file", 0, mtime_ns=S)
    buf = io.StringIO()
    to_csv(build([e], []), buf)
    lines = buf.getvalue().splitlines()
    assert lines[0] == (
        "timestamp,macb,source,kind,path,detail,timestamp_utc,source_time,source_time_utc,source_zone_status"
    )
    assert "'=cmd" in lines[1] and ",=cmd" not in lines[1]


def test_json_export_has_timestamp_with_tz():
    e = FileEntry("/a", 1, "file", 0, mtime_ns=0)
    buf = io.StringIO()
    to_json(build([e], []), buf, tz="Europe/Warsaw")
    rows = json.loads(buf.getvalue())
    assert rows[0]["timestamp"] == "1970-01-01T01:00:00.000000000+01:00"
    assert rows[0]["macb"] == "M..."
