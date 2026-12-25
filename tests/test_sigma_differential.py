from collections import Counter

import pytest

from scripts.check_sigma_differential import LOGONS, categorize, rule


@pytest.mark.parametrize(("name", "native", "reference", "expected", "category"), [
    ("routine", LOGONS, LOGONS, LOGONS, "agreement"),
    ("routine", (), LOGONS, LOGONS, "match"),
    ("profile_control", (), LOGONS, (), "profile"),
    ("trimmed_literal", LOGONS, (), (), "data_projection"),
    ("padded_literal", (), LOGONS, LOGONS, "data_projection"),
    ("padded_literal", LOGONS, LOGONS, LOGONS, "agreement"),
])
def test_separates_profile_from_projection_and_match(name, native, reference, expected, category):
    missing = {"native": list(LOGONS), "reference": list(LOGONS)}
    process_names = {"native": ["Advapi"] * 2, "reference": ["Advapi  "] * 2}
    assert categorize(name, Counter(native), Counter(reference), Counter(expected), missing, process_names) == category


def test_missing_field_is_not_a_nonmatching_present_field():
    missing = {"native": [], "reference": list(LOGONS)}
    assert categorize("missing_field", Counter(), Counter(), Counter(), missing, {}) == "data_projection"


def test_fixture_rule_preserves_literal_padding():
    doc = rule(1, "padding", "security", "LogonProcessName", "Advapi  ")
    assert doc["detection"]["select"]["LogonProcessName"] == "Advapi  "
