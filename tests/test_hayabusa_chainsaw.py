import json
from collections import Counter
from subprocess import CompletedProcess

import pytest

from scripts.check_hayabusa_chainsaw import count_hits, hayabusa_hits, probes

RULE = probes()[0][1]["id"]


def test_comparison_uses_unique_rule_ids_and_explicit_channels():
    all_probes = probes()
    assert len({doc["id"] for _, doc, _ in all_probes}) == len(all_probes)
    assert len(all_probes[0][2]) == 10
    assert {doc["detection"]["select"]["Channel"] for _, doc, _ in all_probes} == {"Security", "System"}


@pytest.mark.parametrize("record", [31790, "31791", True])
def test_unexpected_record_does_not_count(record):
    with pytest.raises(ValueError, match="record ID"):
        count_hits([(RULE, record)], RULE)


def test_hits_use_rule_uuid_and_preserve_multiplicity():
    hits = [(RULE, 31791), (RULE, 31791), (RULE, 31793)]
    assert count_hits(hits, RULE) == Counter({31791: 2, 31793: 1})
    with pytest.raises(ValueError, match="UUID"):
        count_hits(hits, "different rule")


def test_hayabusa_report_distinguishes_unloaded_from_zero_hits(tmp_path):
    output = tmp_path / "response.jsonl"
    output.write_text("\n")
    for args in [(0, "Total detection rules: 0", ""), (0, "Total detection rules: 1", "[ERROR] bad input"),
                 (1, "Total detection rules: 1", ""), (0, "Total detection rules: 10", "")]:
        result = CompletedProcess([], args[0], f"Version: 4.5.2\n{args[1]}\n", args[2])
        with pytest.raises(ValueError, match="exactly one rule"):
            hayabusa_hits(result, output, RULE)
    result = CompletedProcess([], 0, "Version: 4.5.2\n\x1b[0mTotal detection rules: 1\x1b[0m\n", "")
    assert not hayabusa_hits(result, output, RULE)
    output.write_text(json.dumps({"RuleID": RULE, "RecordID": 31791}) + "\n")
    assert hayabusa_hits(result, output, RULE) == Counter({31791: 1})
