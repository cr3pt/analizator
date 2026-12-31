from typing import Any
from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml, evtx_file
from analizator.artifacts.evtx_binxml import FileTime, GuidValue, HexValue, Node


def extract(data: Node) -> tuple[dict[str, Any], dict[str, Any]]:
    overrides: dict[str, Any] = {"existing": 1}
    return evtx_file._fields(data, None, overrides), overrides


def test_flat_fields_keep_typed_tau_values() -> None:
    values = ["\u2003x\x00y\t", "\udcff", 0, False, None, [1, True], FileTime(123456789),
              HexValue("0x000B"), GuidValue("ABC")]
    data = Node("EventData", children=[
        "ignored", Node("Data", {"Name": "empty"}),
        *(Node("Data", {"Name": str(i)}, [v]) for i, v in enumerate(values)),
    ])
    with patch.object(evtx_binxml, "_NATIVE", None):
        expected = extract(data)
    fields, overrides = extract(data)
    assert (fields, overrides) == expected
    assert list(fields) == list(expected[0])
    assert fields["empty"] == "" and fields["0"] == "x\x00y"
    assert overrides["0"] == values[0] and overrides["3"] is False
    assert overrides["7"] == "0xb" and overrides["8"] == "abc"
    collect = getattr(evtx_binxml._NATIVE, "flat_fields", None)
    if collect is not None:
        assert collect(data.children, Node, evtx_file._str, evtx_file._tau_scalar) is not None


@pytest.mark.parametrize("last", [
    Node("Data", {"Name": "A"}, [2]),
    Node("Data", {"Name": ""}, [3]),
    Node("Data", {}, [4]),
    Node("Data", {"Name": "B"}, ["a", "b"]),
    Node("Data", {"Name": "B"}, [Node("Leaf", children=["x"])]),
])
def test_complex_fields_fall_back_as_a_unit(last: Node) -> None:
    data = Node("EventData", children=[Node("Data", {"Name": "A"}, [1]), last])
    with patch.object(evtx_binxml, "_NATIVE", None):
        expected = extract(data)
    assert extract(data) == expected
    collect = getattr(evtx_binxml._NATIVE, "flat_fields", None)
    if collect is not None:
        assert collect(data.children, Node, evtx_file._str, evtx_file._tau_scalar) is None


def test_invalid_hex_does_not_publish_partial_overrides() -> None:
    data = Node("EventData", children=[
        Node("Data", {"Name": "A"}, [1]), Node("Data", {"Name": "B"}, [HexValue("invalid")]),
    ])
    overrides: dict[str, Any] = {}
    with pytest.raises(ValueError):
        evtx_file._fields(data, None, overrides)
    if hasattr(evtx_binxml._NATIVE, "flat_fields"):
        assert not overrides
