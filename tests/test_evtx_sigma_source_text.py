"""DFIR-33: use recorded whitespace in ordinary Sigma, without changing source records."""
from copy import deepcopy

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import Pack
from tests.test_multihost_case import fixture_evtx


def test_binary_evtx_padding_matches_only_exact_sigma_literal():
    timestamp = 1_800_000_000 * 10_000_000
    blob = fixture_evtx("LAB", "Security", 100, [
        (timestamp, 4624, {"LogonProcessName": "Advapi  "}),
        (timestamp, 4624, {"LogonProcessName": "Advapi"}),
        (timestamp, 4624, {"SomeOtherField": "Advapi  "}),
    ])
    errors = []
    events = list(iter_file(lambda off, n: blob[off:off + n], len(blob), errors, "/Security.evtx"))
    assert not errors and len(events) == 3
    assert events[0]["fields"]["LogonProcessName"] == "Advapi"
    assert events[0]["tau_data"]["LogonProcessName"] == "Advapi  "
    saved = deepcopy(events)
    rows = [{"id": number, "source_path": "/Security.evtx", "timestamp_ns": event["time_ns"], "data": event}
            for number, event in enumerate(events, 1)]
    pack = Pack()
    for title, text, native in (("Exact padded", "Advapi  ", False),
                                ("Exact unpadded", "Advapi", False),
                                ("Existing Hayabusa", "Advapi", True)):
        doc = {"title": title, "id": title, "level": "informational",
               "logsource": {"product": "windows", "service": "security"},
               "detection": {"select": {"EventID": 4624, "LogonProcessName": text}, "condition": "select"}}
        if native:
            doc["ruletype"] = "hayabusa"
        pack.add(doc, title)
    hits = {(a.data["title"], a.data["record_id"]) for a in pack.match(rows)}
    assert hits == {("Exact padded", 100), ("Exact unpadded", 101),
                    ("Existing Hayabusa", 100), ("Existing Hayabusa", 101)}
    assert events == saved
