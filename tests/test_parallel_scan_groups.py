from threading import Barrier

import pytest

from analizator.contracts.types import Artifact
from analizator.parallel_scan_groups import divide, run
from analizator.worker.tasks.fs_scan import scan_steps


def test_parallel_groups_keep_checkpoint_order_and_shell_pair():
    detectors = ["yara", "evtx", "system", "cron", "signatures", "shellhistory", "mft", "trash"]
    lanes = divide(detectors, 3)
    assert [step for lane in lanes for step in scan_steps(lane)] == scan_steps(detectors)
    assert any("shellhistory" in lane and "cron" in lane for lane in lanes)


def test_group_producer_starts_without_separate_count():
    from analizator.contracts.types import FileEntry
    from analizator.worker.tasks.fs import TaskParamsError, validate
    from analizator.worker.tasks.fs_progress import Tracker
    from analizator.worker.tasks.fs_scan import scan_artifacts

    logs = []
    walks = []

    class Fs:
        def walk(self):
            walks.append(1)
            assert logs[-1]["phase"] == "step"
            yield FileEntry("/ordinary.txt", 1, "file", 4)

        def read(self, *_):
            return b"data"

    params = validate({"op": "scan", "size": 20, "detectors": ["signatures"], "scan_no_precount": True})
    assert list(scan_artifacts(Fs(), params, [], tracker=Tracker(logs.append))) == []
    assert walks == [1] and [entry["phase"] for entry in logs if entry["phase"] == "count"] == []
    with pytest.raises(TaskParamsError):
        validate({**params, "cursor": [1, "a" * 64]})


def test_parallel_groups_really_overlap_but_publish_in_order():
    rendezvous = Barrier(2, timeout=2)
    order = []

    def group(name):
        def task(artifact, progress):
            rendezvous.wait()
            artifact(Artifact("detect.test", "match", "/" + name))
            progress({"phase": "complete", "name": name, "warnings": []})
            return [name]

        return task

    run([group("first"), group("second")], lambda a: order.append(a.source_path),
        lambda: lambda p: order.append(p["name"]), order.extend)
    assert order == ["/first", "first", "first", "/second", "second", "second"]


def test_parallel_group_failure_does_not_finish_that_group():
    def failed(*_):
        raise ValueError("broken worker")

    seen = []
    with pytest.raises(ValueError, match="broken worker"):
        run([failed, lambda *_: []], lambda _: None, lambda: lambda _: None, seen.extend)
    assert not seen


@pytest.mark.integration
@pytest.mark.parametrize("preliminary", [False, True])
def test_native_evtx_and_independent_detectors(preliminary, noindex_dir, monkeypatch, capsys):
    import gzip
    import hashlib
    import json
    import os
    from contextlib import closing
    from pathlib import Path

    path = os.environ.get("ANALIZATOR_TEST_GROUP_FIXTURE")
    if not path:
        pytest.skip("native trial needs the generated NTFS/EVTX fixture")
    pytest.importorskip("pytsk3")
    from analizator import commands_fs, known, parallel_digests
    from analizator.casedb import CaseDB
    from analizator.cli import main
    from analizator.detect.hashlist import HashDB
    from analizator.fsbackend import WorkerFs
    from analizator.scan_resources import available_memory

    db = noindex_dir / "group-nsrl.db"
    sample = Path(__file__).parent / "data/evtx/security.evtx.gz"
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("synthetic-nsrl", "good", [hashlib.sha256(gzip.decompress(sample.read_bytes())).hexdigest()])
    monkeypatch.setattr(known, "MAX_SIZE", 4 << 20)
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [
        ("detect.signature", "signatures"), ("windows.mft", "mft"), ("windows.evtx", "evtx"),
        ("windows.logfile", "logfile"), ("windows.ntfsindex", "ntfsindex"),
    ])
    args = ["scan", path, "--hashdb", str(db), "--progress", "--json"]
    if preliminary:
        args.append("--preliminary")
    baseline = None
    size = min(2 << 30, available_memory() * 4 // 5 // 3 - (64 << 20))
    assert size >= 256 << 20
    for parallel in (False, True):
        config = parallel_digests.Plan(3, size) if parallel else None
        monkeypatch.setattr(WorkerFs, "group_plan", lambda _, chosen=config: chosen)
        case = noindex_dir / f"groups-{int(parallel)}.noindex"
        rc = main([*args, "--case", str(case)])
        output = capsys.readouterr()
        assert rc == 0, output.err
        summary = json.loads(output.out)
        assert summary["known_files"] == 1
        assert summary["artifacts"]["mft"] > 0 and summary["artifacts"]["evtx"] > 0
        assert ("scanning independent detectors with 3 workers" in output.err) == parallel
        with closing(CaseDB(str(case / "case.db"), readonly=True)) as case_db:
            events = sorted((a["source_path"], a["timestamp_ns"] or 0, a["data"]["record_id"])
                            for a in case_db.artifacts() if a["module"] == "windows.evtx")
        assert len(events) == summary["artifacts"]["evtx"] and all(e[0] == "/Security.evtx" for e in events)
        if baseline is not None:
            assert (summary, events) == baseline
        baseline = summary, events


def test_mixed_scan_uses_one_budget_for_all_running_processes():
    from analizator.parallel_digests import HOST_RESERVE, LANE_RESERVE, together

    gib = 1 << 30
    budget = 32 * gib * 4 // 5 - HOST_RESERVE
    extra = {"clamav": gib, "yara": 0, "groups": 64 << 20}
    plans = together(100 * gib, 16, 32 * gib, 6 * gib, 6 * gib, structural=4)
    assert set(plans) == set(extra)
    assert all(plan.workers >= 2 for plan in plans.values())
    assert plans["groups"].workers <= 4
    assert sum(plan.workers for plan in plans.values()) <= 15
    assert sum(plan.workers * (plan.lane_bytes + LANE_RESERVE + extra[name])
               for name, plan in plans.items()) <= budget
    assert not together(100 * gib, 6, 32 * gib, 6 * gib, 6 * gib, structural=4)
    assert not together(100 * gib, 16, 12 * gib, 6 * gib, 6 * gib, structural=4)
    assert not together(0, 16, 32 * gib, 6 * gib, 6 * gib, structural=4)


def test_later_group_does_not_wait_just_to_show_progress():
    from threading import Event

    finished = Event()
    updates = []

    def first(artifact, progress):
        assert finished.wait(2)
        return []

    def second(artifact, progress):
        for i in range(500):
            progress({"phase": "step", "files": i})
        finished.set()
        return []

    run([first, second], lambda _: None, lambda: updates.append, lambda _: None)
    assert updates == [{"phase": "step", "files": 499}]


def test_later_worker_failure_interrupts_earlier_wait():
    from threading import Barrier, Event

    from analizator.worker.open_progress import current_progress

    ready, saw_cancel = Barrier(2, timeout=2), Event()

    def first(_sink, _progress):
        ready.wait()
        control = current_progress()
        assert control is not None
        for _ in range(100):
            if control.cancelled():
                saw_cancel.set()
                return []
            saw_cancel.wait(0.01)
        raise TimeoutError("earlier worker never received cancellation")

    def later(_sink, _progress):
        ready.wait()
        raise ValueError("later worker failed")

    with pytest.raises(ValueError, match="later worker failed"):
        run([first, later], lambda _: None, lambda: lambda _: None, lambda _: None)
    assert saw_cancel.is_set()
