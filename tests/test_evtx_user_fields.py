"""UserData paths must index repeated leaf tags across sibling branches."""
import gzip
from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml as xml
from analizator.artifacts import evtx_file as evtx
from analizator.artifacts.evtx_binxml import Node
from scripts.benchmark_evtx import SAMPLE


def test_nested_user_data():
    data = Node("UserData", children=[
        Node("β", children=["ignored", Node("K", children=[" x "]), Node("K", children=[False])]),
        Node("中", children=[Node("Ω", children=[Node("K", children=[[1, 2]])])]),
        Node("Empty"), Node("K", children=[None]),
    ])
    root = Node("Event", children=[Node("System"), data])
    with patch.object(xml, "_NATIVE", None):
        expected = evtx.to_event(root)
    event = evtx.to_event(root)
    assert event == expected and event is not None
    assert event["fields"] == {"K": ["x", "false", "1, 2", ""], "Empty": ""}
    assert event["user_paths"] == {"β.K": [("K", 0), ("K", 1)], "中.Ω.K": [("K", 2)],
                                   "Empty": [("Empty", 0)], "K": [("K", 3)]}
    collect = getattr(xml._NATIVE, "user_fields", None)
    if collect:
        assert collect(data.children, Node, evtx._str) == (event["fields"], event["user_paths"])


@pytest.mark.parametrize("last", [
    Node("K", {"Name": "K"}, [7]), Node("K", children=["a", "b"]), Node("\udcff"),
])
def test_late_fallback_preserves_paths(last):
    data = Node("UserData", children=[Node("K", children=["first"]), last])
    root = Node("Event", children=[Node("System"), data])
    with patch.object(xml, "_NATIVE", None):
        expected = evtx.to_event(root)
    assert evtx.to_event(root) == expected
    collect = getattr(xml._NATIVE, "user_fields", None)
    if collect:
        assert collect(data.children, Node, evtx._str) is None


@pytest.mark.parametrize("name, count", [("system", 10), ("security", 37)])
def test_complete_and_truncated_user_records(name, count):
    data = gzip.decompress(SAMPLE.with_name(f"{name}.evtx.gz").read_bytes())

    def read(raw):
        errors = []
        events = list(evtx.iter_file(lambda p, n: raw[p:p+n], len(raw), errors, name, with_offsets=True))
        return events, errors

    for raw in (data, data[:evtx.HEADER + evtx.CHUNK + 100]):
        with patch.object(xml, "_NATIVE", None):
            reference = read(raw)
        events, errors = read(raw)
        assert (events, errors) == reference
        if raw is data:
            assert not errors and sum(e["user_data"] for e in events) == count
        else:
            assert events and errors
