"""Compare native rule formats against the pinned Chainsaw security_sample.evtx."""
import argparse
import hashlib
from pathlib import Path
from typing import Any

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import Pack

# WithSecureOpenSource/chainsaw 4a37bb184298fd55b626effa0f98d9d48e3cef06, tests/evtx
SHA256 = "f6a166616d7463c29ff49210bb9323a948a9f109102ba0ab8f1bbca992390d4c"
# clo_hunt_r_any_logon.txt: two SYSTEM logons, both type 5, less than 5 seconds apart.
LOGONS = [31794, 31799]


def selections(logon_type: int | None) -> dict[str, dict[str, Any]]:
    fields: dict[str, Any] = {"EventID": 4624}
    tau: dict[str, Any] = {"Event.System.EventID": 4624}
    sql = "SELECT * FROM logs WHERE EventID=4624"
    zircolite: dict[str, Any] = {"schema_version": 1}
    if logon_type is not None:
        fields["TargetUserName"] = "SYSTEM"
        tau["Event.EventData.TargetUserName"] = "SYSTEM"
        zircolite.update(schema_version=5, required_sql_functions=["sigma_unicode_like"])
        sql += (" AND CASE WHEN typeof(TargetUserName)='text' THEN sigma_unicode_like(TargetUserName, 'system') "
                "ELSE TargetUserName LIKE 'system' ESCAPE '\\' END")
        fields["LogonType"] = logon_type
        tau["int(Event.EventData.LogonType)"] = logon_type
        sql += f" AND LogonType={logon_type}"
    detection = {"selection": fields, "condition": "selection"}
    return {
        "Hayabusa": {"ruletype": "Hayabusa", "detection": detection},
        "Sigma": {"detection": detection},
        "Tau": {"kind": "evtx", "filter": {"condition": "selection", "selection": tau}},
        "Zircolite": {**zircolite, "rule": [sql]},
    }


def check(data: bytes) -> list[str]:
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("Expected the pinned Chainsaw security_sample.evtx")
    errors: list[str] = []
    events = list(iter_file(lambda off, n: data[off:off + n], len(data), errors, "security_sample.evtx"))
    if len(events) != 10 or len({e["record_id"] for e in events}) != 10:
        errors.append("Expected ten distinct event records")
    rows = [{"id": i, "data": e, "timestamp_ns": e["time_ns"], "source_path": "security_sample.evtx"}
            for i, e in enumerate(events, 1)]
    records = {row["id"]: row["data"]["record_id"] for row in rows}
    for kind, expected in [(None, LOGONS), (5, LOGONS), (10, [])]:
        for name, spec in selections(kind).items():
            pack = Pack()
            pack.add({"title": name, **spec}, name)
            actual = sorted(records[h.data["artifact_id"]] for h in pack.match(rows))
            if pack.skipped or actual != expected:
                errors.append(f"{name} type={kind}: expected {expected}, got {actual}, skipped={pack.skipped}")

    # A two-event burst feeds a second count. Check both the endpoint and original evidence.
    for seconds, expected_chain in [(3, []), (5, [(LOGONS[-1], LOGONS)])]:
        pack = Pack()
        pack.add({"title": "login", "name": "login", **selections(None)["Sigma"]}, "login")
        for name, source, threshold in [("pair", "login", 2), ("chain", "pair", 1)]:
            pack.add({"title": name, "name": name, "correlation": {
                "type": "event_count", "rules": [source], "timespan": f"{seconds}s",
                "group-by": ["TargetUserName"], "condition": {"gte": threshold}}}, name)
        chain = [(records[h.data["artifact_id"]], [records[i] for i in h.data["artifact_ids"]])
                 for h in pack.match(rows)]
        if pack.skipped or chain != expected_chain:
            errors.append(f"Sigma {seconds}s: expected {expected_chain}, got {chain}, skipped={pack.skipped}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path, help="Chainsaw tests/evtx/security_sample.evtx")
    args = parser.parse_args()
    errors = check(args.sample.read_bytes())
    for error in errors:
        print(error)
    if not errors:
        print("OK: 10 records, 12 selection checks, 2 nested Sigma checks")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
