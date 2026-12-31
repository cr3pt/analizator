"""Parity of Windows field references across the two rule dialects."""
import itertools
from unittest.mock import patch

import pytest

from analizator.detect import windows_sigma as rules

pytestmark = pytest.mark.skipif(rules._field_refs is None, reason="requires native field references 0.13.1")


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("op", ["fieldref", "equalsfield", "endswithfield", "fieldref|contains",
                                "fieldref|startswith", "fieldref|endswith"])
def test_reference_matrix(native, op):
    values = (None, "", "A", "a", "ABC", "ß", "SS", "İ", "i", "\udcff", 1, "1", False,
              [], ["a", None, "B"], [None], ["ß", "ss"], ["A"] * 257)
    for extra in ("", "|all", "|cased", "|neq", "|all|neq"):
        spec = "X|" + op + extra
        refs = "Y" if "neq" in extra and not native else ["Y", "Z"]
        with patch.object(rules, "_field_refs", None):
            reference = rules._field(spec, refs, native=native)
        actual = rules._field(spec, refs, native=native)
        for left, right in itertools.product(values, repeat=2):
            event = {"X": left, "Y": right, "Z": "a"}
            assert actual(event) == reference(event)
        for event in ({}, {"X": "a"}, {"Y": "a"}, {"X": "A", "Z": "a"}):
            assert actual(event) == reference(event)


def test_native_decisions_and_delegation():
    compare = rules._field_refs("X", ["Y", "Z"], 3, False, True)
    assert compare({"X": ["abc", "xyz"], "Y": "BC", "Z": [None, "z"]}) is True
    assert compare({"X": ["abc"], "Y": "bc", "Z": "xyz"}) is False
    assert compare({"X": "ß", "Y": "SS"}) is None
    assert compare({"X": 1, "Y": "1"}) is None
    assert compare({"X": "\udcff", "Y": "a"}) is None
    with pytest.raises(ValueError):
        rules._field_refs("X", ["Y"], 4, True, False)
