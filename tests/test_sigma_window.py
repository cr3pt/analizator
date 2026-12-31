"""Parity of sliding counts and the evidence retained on a native-to-Python transition."""
from unittest.mock import patch

import pytest

from analizator.detect import windows_correlation as wc


@pytest.mark.parametrize("kind", ["event_count", "value_count"])
@pytest.mark.parametrize("nested", [False, True])
def test_sliding_counts(kind, nested):
    plan = wc.Plan(kind, ("host",), 64, distinct="user" if kind == "value_count" else "")
    inputs = []
    for i in range(1100):
        host = "a" if i % 4 else "b"
        user = f"user{i % 7}" if i != 701 else "\udcff"
        row = {"timestamp_ns": i // 4}
        hits = {1: wc.Evidence((i // 3, i + 10)), 2: wc.Evidence((i,))}
        inputs.append((row, {"host": host, "user": user}, hits))

    def run():
        scan = wc.Scan(plan, nested=nested)
        return [scan.add(*args) for args in inputs]

    with patch.object(wc, "_native", None):
        expected = run()
    assert run() == expected
    assert any(hit and hit.get("evidence_truncated" if nested else "omitted_artifact_ids") for hit in expected)


@pytest.mark.skipif(not hasattr(wc._native, "count_id"), reason="requires native window 0.13.4")
def test_shared_ids_and_fallback():
    plan = wc.Plan("value_count", (), 10, distinct="user")
    scan = wc.Scan(plan)
    assert scan.compact
    ids = [2**90 + i for i in range(131)]

    def add(i, stamp, user):
        return scan.add({"timestamp_ns": stamp}, {"user": user}, {0: wc.Evidence((ids[i],))})

    for i in range(129):
        result = add(i, 0, i % 2)
        assert result["count"] == min(i + 1, 2)
        assert result["artifact_ids"] == ids[:min(i, 127)] + [ids[i]]
        assert result["artifact_ids"][0] is ids[0]
    assert not scan.buckets[()].recent
    result = add(129, 10, "\udcff")
    assert scan.buckets[()].native is None
    assert result["count"] == 3 and result["omitted_artifact_ids"] == 2
    assert result["artifact_ids"] == ids[:127] + [ids[129]]
    result = add(130, 11, 0)
    assert result["count"] == 2 and result["artifact_ids"] == ids[129:]


def test_empty_and_out_of_domain_time():
    scan = wc.Scan(wc.Plan("event_count", (), 20))
    hits = {0: wc.Evidence((77,))}
    assert scan.add({"timestamp_ns": None}, {}, hits) is None
    assert scan.add({"timestamp_ns": -(2**127)}, {}, hits)["count"] == 1
    assert scan.add({"timestamp_ns": -(2**127) - 1}, {}, hits)["artifact_ids"] == [77, 77]
