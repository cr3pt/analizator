from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml as xml
from analizator.artifacts.evtx_binxml import HexValue, Node
from analizator.artifacts.evtx_file import to_event


def system() -> dict[str, Node]:
    values = {"EventID": 4624, "EventRecordID": 2**64 - 1, "Level": 4,
              "Channel": "\u2003\t", "Computer": " β\x00host ", "Version": 0,
              "Task": 1, "Opcode": 0, "Keywords": HexValue("0x000B")}
    return {key: Node(key, children=[value]) for key, value in values.items()}


def test_scalar_system_values() -> None:
    fields = system()
    root = Node("Event", children=[Node("System", children=list(fields.values()))])
    collect = getattr(xml._NATIVE, "system_values", None)
    if collect is not None:
        assert collect(fields) is not None
    with patch.object(xml, "_NATIVE", None):
        expected = to_event(root)
    event = to_event(root)
    assert event == expected and event is not None
    assert event["record_id"] == 2**64 - 1 and event["level"] == "information"
    assert event["empty_system_fields"] == ["Channel"]
    assert event["computer"] == "β\x00host"
    assert event["system_fields"]["Keywords"] == "0x000B"


@pytest.mark.parametrize(("key", "items"), [
    ("EventID", [True]), ("EventRecordID", [2**64]), ("Level", [-1]),
    ("Level", ["４"]), ("Channel", ["a", Node("Ignore"), "b"]),
    ("Computer", []), ("Task", [False]), ("Keywords", None),
])
def test_unusual_system_values(key: str, items: list[object] | None) -> None:
    fields = system()
    if items is None:
        del fields[key]
    else:
        fields[key].children = items
    root = Node("Event", children=[Node("System", children=list(fields.values()))])
    collect = getattr(xml._NATIVE, "system_values", None)
    if collect is not None:
        assert collect(fields) is None
    with patch.object(xml, "_NATIVE", None):
        expected = to_event(root)
    assert to_event(root) == expected
