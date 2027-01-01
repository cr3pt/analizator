from types import SimpleNamespace
from unittest.mock import patch

import pytest

from analizator.detect import evtx_rules as rules
from scripts.benchmark_evtx_routes import build, selections


def test_source_cache_snapshots_and_malformed_source():
    calls = []

    class Index:
        def candidates(self, product, categories, services):
            calls.append((categories, services))
            if "bad" in services:
                raise UnicodeError
            return [1] if "b" in services and "x" in categories else []

    group = [object(), object()]
    route = rules._Routes(Index())
    services, categories = {"a"}, {"x"}

    def selected():
        return list(rules._eligible(group, route, services, categories))

    assert selected() == selected() == []
    assert len(calls) == 1
    services.add("b")
    assert selected() == selected() == [group[1]]
    assert len(calls) == 2
    categories.clear()
    assert selected() == []
    services.add("bad")
    assert selected() == group
    services.clear()
    services.add("s" * 257)
    assert selected() == selected() == []
    assert len(calls) == 6


@pytest.mark.parametrize("name", selections(5))
def test_repeated_sources_still_match_each_event(name):
    pack = build(name, selections(5)[name], 64)
    rows = []
    for i, (channel, user) in enumerate([
        ("Security", "SYSTEM"), ("Security", "other"), ("Security", "SYSTEM"),
        ("sysmon", "SYSTEM"), ("Security", "SYSTEM"),
    ], 1):
        data = {"event_id": 4624, "channel": channel, "record_id": i,
                "fields": {"TargetUserName": user, "LogonType": "5"}}
        rows.append(dict(id=i, data=data, timestamp_ns=i, source_path=f"{i}.evtx"))
    rows.append(dict(id=6, data={"fields": 123}, timestamp_ns=6, source_path="bad.evtx"))
    with patch.object(rules, "_rule_index", None):
        expected = list(pack.match(rows))
    assert len(expected) == 66
    assert list(pack.match(rows)) == expected
    assert pack.malformed == 1 and not pack.skipped and not pack.incomplete
    assert list(pack.match(rows[:2])) == expected[:1]


def test_small_groups_do_not_build_an_index():
    group = [SimpleNamespace(rule=SimpleNamespace(logsource={"service": "security"}))] * 31
    assert rules._routes(group) is None


def test_route_benchmark_rejects_bad_group():
    with pytest.raises(ValueError, match="unexpected rule group"):
        build("Sigma", {"detection": {}}, 32)


@pytest.mark.parametrize("key", ["fields", "system_fields", "user_paths", "tau_data", "tau_system"])
def test_optional_event_maps_reject_even_empty_lists(key):
    assert rules.well_formed({key: None})
    assert rules.well_formed({key: {}})
    assert not rules.well_formed({key: []})


def test_malformed_nested_values_counted_before_routing():
    pack = build("Sigma", selections(5)["Sigma"], 1)
    events = [
        {"user_paths": {"first": [], "second": None}},
        {"empty_system_fields": None},
        {"empty_system_fields": {}},
        {"user_paths": {"first": [], "second": ["ok"]}, "empty_system_fields": []},
        {"event_id": 4624, "channel": "Security", "record_id": 5,
         "fields": {"TargetUserName": "SYSTEM", "LogonType": "5"}},
    ]
    rows = [dict(id=i, data=d, timestamp_ns=i, source_path="test.evtx")
            for i, d in enumerate(events, 1)]
    assert [hit.data["artifact_id"] for hit in pack.match(rows)] == [5]
    assert pack.malformed == 3
