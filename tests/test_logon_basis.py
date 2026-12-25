import json

import pytest

from analizator.detect.logon_basis import basis_labels
from analizator.detect.logons import correlate
from analizator.gui.logon_model import correlation_basis
from tests.test_logons import event
from tests.test_windows_sessions import event as session_event
from tests.test_windows_sessions import target, use


@pytest.mark.parametrize(("events", "rule", "predicate", "ids"), [
    ([event(1), event(2)], "repeated_failures", "failure_threshold", [1, 2]),
    ([event(1), event(2, user="bob")], "possible_spray", "distinct_accounts", [1, 2]),
    ([event(1), event(2), event(3, eid=4624)], "success_after_failures", "success_after_failure", [1, 2, 3]),
    ([event(1, eid=4624), event(2, eid=4624, host="srv2")], "multiple_hosts", "distinct_success_hosts", [1, 2]),
    ([session_event(1, 4624), use(2), target(3)], "possible_lateral_movement", "unique_use_candidate", [1, 2, 3]),
])
def test_supported_rules_retain_source_ids_and_record_checked_predicates(events, rule, predicate, ids):
    result = correlate(events, threshold=2)
    hit, = [a for a in result.alerts if a.data["rule"] == rule]
    assert hit.data["artifact_ids"] == ids
    basis = hit.data["basis"]
    assert predicate in basis["checked"]
    assert "within_window" in basis["checked"]
    assert {"authorization", "clock_accuracy", "log_coverage"} <= set(basis["not_checked"])
    assert basis_labels(basis)
    assert not result.unavailable_checks


def test_unavailable_conditions_are_not_negative_results_or_fabricated_findings():
    no_time = event(2, eid=4624)
    no_time["timestamp_ns"] = None
    no_guid = use(7)
    del no_guid["data"]["fields"]["TargetLogonGuid"]
    invalid_session = use(8)
    del invalid_session["data"]["fields"]["SubjectLogonId"]
    result = correlate([event(1, mode=None), no_time, event(3, ip="-"),
                        event(4, mode=2), event(5, recovered=True, ip="-"),
                        session_event(6, 4624), no_guid, invalid_session, target(9)], threshold=2)
    assert not result.alerts
    assert result.unavailable_checks == {
        "logon_type_missing": 1, "network_logon_time_missing": 1, "network_identity_unavailable": 1,
        "credential_use_link_fields_unavailable": 1, "credential_use_session_id_unavailable": 1,
    }


def test_closed_session_and_old_or_malformed_basis():
    session, = correlate([session_event(1, 4624), session_event(5, 4634)]).sessions
    basis = session.data["basis"]
    assert basis["checked"] == ["same_open_session"]
    assert "ip_attribution" not in basis["not_checked"]
    assert basis_labels({"version": 1, "checked": ["<html>"], "not_checked": ["log_coverage"]}) is None
    assert basis_labels({**basis, "version": True}) is None
    assert correlation_basis({"detail": json.dumps({"rule": "possible_lateral_movement"})}) == (
        "No recorded explanation for this result."
    )


def test_reanalysis_does_not_backfill_or_duplicate_a_saved_legacy_alert():
    from dataclasses import replace

    from analizator.casedb import CaseDB

    hit, = correlate([event(1), event(2)], threshold=2).alerts
    legacy = replace(hit, data={k: v for k, v in hit.data.items() if k != "basis"})
    db = CaseDB(":memory:")
    try:
        assert db.append_logon_results([legacy]) == (1, 0)
        assert db.append_logon_results([hit]) == (0, 0)
        row, = db.artifacts("logon_alert")
        assert row["data"] == legacy.data
    finally:
        db.close()
