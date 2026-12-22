"""EVTX rules run in the parent on records that came from an untrusted worker."""
import pytest

from analizator.detect.evtx_rules import load


def row(i, **data):
    return {"id": i, "source_path": "/Security.evtx", "timestamp_ns": i, "data": {
        "event_id": 1102, "channel": "Security", "computer": "h", "fields": {}, **data}}


@pytest.mark.parametrize("bad", [
    {"fields": "x"}, {"fields": [1]}, {"system_fields": 1}, {"tau_system": "x"}, {"tau_data": []},
    {"empty_system_fields": 1}, {"empty_system_fields": None}, {"user_paths": 1, "user_data": True}, {"user_paths": {"a": 1}, "user_data": True},
])
def test_malformed_record_is_counted_and_does_not_hide_the_next_one(bad):
    pack = load("builtin")
    hits = list(pack.match([row(1, **bad), row(2)]))
    assert [h.data["artifact_id"] for h in hits] == [2]
    assert pack.malformed == 1
    assert list(pack.match([row(3)])) and pack.malformed == 0
