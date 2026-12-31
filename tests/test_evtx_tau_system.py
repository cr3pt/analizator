from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml as xml
from analizator.artifacts.evtx_binxml import FileTime, GuidValue, HexValue, Node
from analizator.artifacts.evtx_file import _tau_system


def test_tau_types_selection_and_order() -> None:
    fields = {
        "Execution": Node("Execution", {"ThreadID": 0, "ProcessID": True, "other": 1}),
        "Provider": Node("Provider", {"Guid": GuidValue("ABC"), "Name": "ignore"}),
        "TimeCreated": Node("TimeCreated", {"SystemTime": FileTime(123456789)}),
        "Correlation": Node("Correlation", {"ActivityID": HexValue("0x00AB"), "RelatedActivityID": None}),
        "Security": Node("Security", {"UserID": "ć\x00\udcff"}),
        "EventID": Node("EventID", {"Qualifiers": [True, 1], "EventSourceName": "A"}),
        "Other": Node("Other", {"UserID": 1}),
    }
    expected = [
        ("Provider_attributes.Guid", "abc"),
        ("TimeCreated_attributes.SystemTime", "1970-01-01T00:00:00.1234567Z"),
        ("Execution_attributes.ThreadID", 0),
        ("Execution_attributes.ProcessID", True),
        ("Correlation_attributes.ActivityID", "0xab"),
        ("Correlation_attributes.RelatedActivityID", ""),
        ("Security_attributes.UserID", "ć\x00\udcff"),
        ("EventID_attributes.Qualifiers", "true, 1"),
        ("EventID_attributes.EventSourceName", "A"),
    ]
    assert list(_tau_system(fields).items()) == expected
    with patch.object(xml, "_NATIVE", None):
        assert list(_tau_system(fields).items()) == expected


def test_tau_reuses_keys_but_keeps_results_separate() -> None:
    first = _tau_system({"Security": Node("Security", {"UserID": "a"})})
    second = _tau_system({"Security": Node("Security", {"UserID": "b"})})
    assert next(iter(first)) is next(iter(second))
    first.clear()
    assert second == {"Security_attributes.UserID": "b"}
    assert _tau_system({}) == {}


def test_tau_malformed_hex() -> None:
    fields = {"Correlation": Node("Correlation", {"ActivityID": HexValue("invalid")})}
    with pytest.raises(ValueError):
        _tau_system(fields)
