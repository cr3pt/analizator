"""Re-run the published Zircolite correlation-plan export through the real case CLI."""
import json
from collections import Counter
from contextlib import closing
from datetime import datetime
from pathlib import Path

from analizator.cli import main
from analizator.commands import Case
from analizator.contracts import Artifact

FIXTURE = Path(__file__).parent / "data" / "zircolite-dfir36"


def test_compiled_offline_plans_match_pinned_reference(tmp_path, capsys):
    authority = json.loads((FIXTURE / "reference.json").read_text())
    compiled = FIXTURE / "plans.json"
    documents = json.loads(compiled.read_text())
    directory = tmp_path / "synthetic.noindex"

    with closing(Case(str(directory), "test", allow_indexing=False)) as case:
        for line in (FIXTURE / "dfir36.jsonl").read_text().splitlines():
            event = json.loads(line)
            data = {"event_id": event["EventID"], "record_id": event["EventRecordID"],
                    "channel": event["Channel"]}
            if "Computer" in event:
                data["computer"] = event["Computer"]
            ts = int(datetime.fromisoformat(event["SystemTime"]).timestamp()) * 1_000_000_000
            case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "/fixture.evtx", ts, data))

    assert main(["evtx-rules", "--case", str(directory), "--rules", str(compiled), "--fail-on-partial"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["rules"] == {"zircolite": 2}
    assert summary["skipped"] == 0
    assert summary["stored"] == 5
    assert summary["plan_diagnostics"] == {
        f"{compiled.name}#{n}": authority[doc["id"]]["diagnostics"] for n, doc in enumerate(documents, 1)
    }

    def packed(payload):
        return json.dumps(payload, sort_keys=True)

    actual = Counter()
    with closing(Case(str(directory), None, allow_indexing=False)) as case:
        records = {row["id"]: row["data"]["record_id"] for row in case.db.iter_evtx()}
        for row in case.db.artifacts("evtx_rule_match"):
            hit = row["data"]
            actual[hit["rule_id"], packed(dict(
                group=hit["group"], start=hit["window_start"], end=hit["window_end"], metric=hit["correlation"],
                count=hit["count"], records=sorted(records[i] for i in hit["artifact_ids"])))] += 1
    expected = Counter((rule_id, packed(alert)) for rule_id, ref in authority.items() for alert in ref["alerts"])
    assert actual == expected
