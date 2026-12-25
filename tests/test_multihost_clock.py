"""Binary EVTX regression: clock display and apparent similarity are not identity."""
import hashlib
import json
from pathlib import Path

import pytest

from analizator import commands_fs
from analizator.audit import verify
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.detect.external import KIND, LINK_KIND
from analizator.gui.casedata import CaseView
from analizator.timeutil import to_iso
from tests.test_multihost_case import EPOCH, FILETIME_EPOCH, GUID, _fixture_backend, fixture_evtx

TICKS = 10**7
BASE = EPOCH * TICKS
PRINCIPAL = {"TargetDomainName": "LAB", "TargetUserName": "alex", "IpAddress": "192.0.2.4", "LogonType": "3"}


@pytest.fixture
def offline_case(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    case = tmp_path / "clock.noindex"
    originals = {}

    def cli(*args):
        assert main([*args, "--case", str(case), "--json"]) == 0
        output = capsys.readouterr()
        return json.loads(output.out)

    def scan(name, rows):
        path = tmp_path / (name + ".evtx")
        raw = fixture_evtx(name, "Security", 1, rows)
        path.write_bytes(raw)
        originals[path] = hashlib.sha256(raw).digest()
        flags = [f"--no-{flag}" for _, flag in commands_fs.SCAN_DETECTORS if flag != "evtx"]
        summary = cli("scan", str(path), *flags)
        assert summary["status"] == "complete" and summary["artifacts"] == {"evtx": len(rows)}
        return path

    yield case, cli, scan
    assert verify(str(case / "audit.jsonl")).ok
    assert all(hashlib.sha256(path.read_bytes()).digest() == digest for path, digest in originals.items())


@pytest.mark.parametrize(("offset", "guid", "expect_hop"), [
    (3 * TICKS, GUID, True),                  # inclusive window boundary
    (3 * TICKS + 1, GUID, False),             # first representable instant outside the window
    (-1, GUID, False),                        # 100 ns earlier according to the destination clock
    (0, GUID, False),                         # ties cannot establish the required order
    (TICKS, "", False),                       # same IP/account and close in time, no join key
    (None, GUID, False),                      # EVTX FILETIME zero: no usable time, not Unix epoch
], ids=["boundary", "outside-100ns", "backwards", "tie", "no-guid", "missing-time"])
def test_hop_does_not_infer_a_clock_correction(offline_case, offset, guid, expect_hop):
    case, cli, scan = offline_case
    use_at = BASE + TICKS
    target_at = use_at + offset if offset is not None else -FILETIME_EPOCH
    scan("JUMP", [
        (BASE, 4624, {**PRINCIPAL, "TargetLogonId": "0x12"}),
        (use_at, 4648, {"SubjectDomainName": "LAB", "SubjectUserName": "alex",
                        "SubjectLogonId": "0x12", "TargetServerName": "FILES",
                        "TargetDomainName": "LAB", "TargetUserName": "alex", "TargetLogonGuid": GUID}),
    ])
    scan("FILES", [(target_at, 4624, {**PRINCIPAL, "TargetLogonId": "0x42", "LogonGuid": guid})])
    before = CaseView(str(case)).artifacts("Asia/Tokyo")
    rows = {json.loads(r["detail"])["computer"]: r for r in before if json.loads(r["detail"])["event_id"] == 4624}
    dest = rows["FILES"]
    assert dest["ts_ns"] == (target_at * 100 if offset is not None else None)

    args = ("correlate", "--window", "3", "--threshold", "2")
    first = cli(*args)
    findings = first["findings"]
    hops = [a for a in findings if a["rule"] == "possible_lateral_movement"]
    if expect_hop:
        hop, = hops
        use, = [r for r in before if json.loads(r["detail"])["event_id"] == 4648]
        assert hop["artifact_ids"] == [rows["JUMP"]["id"], use["id"], dest["id"]]
        assert "clock_accuracy" in hop["basis"]["not_checked"]
    else:
        assert not hops
    if not guid:
        # A sharing-IP alert is a different finding, never proof of a host transition.
        assert [a["rule"] for a in findings] == ["multiple_hosts"]
    if offset is None:
        assert first["unavailable_checks"]["network_logon_time_missing"] == 1

    assert first["audit_ok"] and first["stored"] == len(findings)
    assert (again := cli(*args))["findings"] == findings and again["stored"] == 0
    after = {r["id"]: r for r in CaseView(str(case)).artifacts("Europe/Warsaw")}
    assert all((after[r["id"]]["timestamp_utc"], after[r["id"]]["detail"]) == (r["timestamp_utc"], r["detail"])
               for r in before)


def test_unknown_source_zone_does_not_link_an_aggregate_member(offline_case, tmp_path):
    case, cli, scan = offline_case
    stamp = BASE * 100
    scan("JUMP", [(BASE, 4624, {**PRINCIPAL, "TargetLogonId": "0x12"})])
    scan("FILES", [(BASE, 4624, {**PRINCIPAL, "TargetLogonId": "0x42"})])
    base = json.loads((Path(__file__).parent / "data/import-regression/chainsaw-initial.json").read_text(
        encoding="utf-8"))
    aggregate, = base
    doc, = aggregate["documents"]
    system = doc["data"]["Event"]["System"]
    system.update(Computer="FILES", Channel="Security", EventID=4624, EventRecordID=1)
    known = to_iso(stamp)
    unknown = known.removesuffix("Z")

    def import_report(name, time):
        system["TimeCreated_attributes"]["SystemTime"] = time
        aggregate["timestamp"] = known  # wrapper cannot supply the member's missing zone
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(base), encoding="utf-8")
        return cli("import-detections", "--engine", "chainsaw", "--input", str(path))

    first = import_report("unknown", unknown)
    assert (first["stored"], first["linked"], first["unlinked"]) == (1, 0, 1)
    rematch = cli("rematch-detections")
    assert rematch["insufficient_source"] == 1 and rematch["stored"] == 0
    second = import_report("explicit", known)
    assert (second["stored"], second["linked"], second["unlinked"]) == (1, 1, 0)

    db = CaseDB(str(case / "case.db"), readonly=True)
    try:
        by_time = {a["data"]["source_time"]: a for a in db.artifacts(KIND)}
        exact = by_time[known]["data"]["artifact_id"]
        target, = [r for r in db.iter_evtx() if r["id"] == exact]
        assert target["data"]["computer"] == "FILES"  # not same-time, same-record-ID JUMP
        assert by_time[unknown]["timestamp_ns"] is None
        assert "artifact_id" not in by_time[unknown]["data"] and not db.artifacts(LINK_KIND)
    finally:
        db.close()

    rows = {r["id"]: r for r in CaseView(str(case)).artifacts("Asia/Tokyo")}
    assert rows[by_time[unknown]["id"]]["source_time"] == unknown
    assert not rows[by_time[unknown]["id"]]["timestamp_utc"]
    assert rows[by_time[known]["id"]]["timestamp_utc"] == known
