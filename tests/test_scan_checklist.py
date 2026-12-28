import os
from threading import Event

import pytest

from analizator.parallel_scan_groups import run
from analizator.scan_checklist import CHANNEL, Checklist, decode

PREFIX = "steps-" + "0" * 32 + ":"


def _events(text):
    return [decode(line.removeprefix(PREFIX)) for line in text.splitlines() if line.startswith(PREFIX)]


def test_checklist_uses_only_valid_stage_events(monkeypatch, capsys):
    monkeypatch.setenv(CHANNEL, PREFIX)
    progress = Checklist()
    progress.plan(["hashes", "ransomware", "yara_recognized"], done=["hashes"], skipped=["yara_recognized"])
    progress.observe(1, {"phase": "plan", "files": 4, "bytes": 42, "seconds": 0.1, "steps": ["ransomware"]})
    step = {"phase": "step", "step": 0, "files": 0, "bytes": 0}
    progress.observe(1, step)
    progress.observe(1, step)
    progress.observe(1, {"phase": "complete", "name": "unplanned"})
    progress.observe(1, {"phase": "complete", "name": "ransomware"})
    progress.observe(1, step)
    progress.mark("ransomware", "done")
    first = _events(capsys.readouterr().err)
    assert first == [
        {"rows": [["hashes", "done"], ["ransomware", "pending"], ["yara_recognized", "skipped"]]},
        {"name": "ransomware", "state": "active", "process_slots": 1},
        {"name": "ransomware", "state": "processed"},
        {"name": "ransomware", "state": "done"},
    ]
    progress.plan(["hashes", "ransomware"], done=["hashes"])
    assert _events(capsys.readouterr().err) == [{"rows": [["hashes", "done"], ["ransomware", "pending"]]}]
    for text in ('{"name":"bad path","state":"done"}', '{"name":"hashes","state":"forged"}',
                 '{"rows":[["hashes","done"],["hashes","pending"]]}', '{"name":"hashes","state":[]}',
                 '{"name":"hashes","state":"active","process_slots":true}',
                 '{"name":"hashes","state":"active","process_slots":0}',
                 '{"name":"hashes","state":"active","process_slots":4097}',
                 '{"name":"hashes","state":"done","process_slots":2}',
                 "[" * 5000):
        assert decode(text) is None


def test_parallel_worker_checklist_can_finish_before_earlier_checkpoint(monkeypatch, capsys):
    monkeypatch.setenv(CHANNEL, PREFIX)
    checklist = Checklist()
    checklist.plan(["signatures", "ransomware"])
    late_done = Event()
    recorded = []

    def make_task(name):
        def task(_sink, progress):
            progress({"phase": "plan", "files": 4, "bytes": 42, "seconds": 0.1, "steps": [name]})
            progress({"phase": "step", "step": 0, "files": 0, "bytes": 0})
            if name == "signatures":
                assert late_done.wait(timeout=5)
            progress({"phase": "complete", "name": name, "warnings": []})
            if name == "ransomware":
                late_done.set()
            return []
        return task

    def begin():
        def accept(msg):
            if msg["phase"] == "complete":
                recorded.append(msg["name"])
                checklist.mark(msg["name"], "done")
        return accept

    run([make_task("signatures"), make_task("ransomware")], lambda _: None, begin, lambda _: None,
        observe=checklist.observe)
    events = _events(capsys.readouterr().err)
    assert recorded == ["signatures", "ransomware"]
    assert events.index({"name": "ransomware", "state": "processed"}) < events.index(
        {"name": "signatures", "state": "done"})


@pytest.mark.parametrize("preliminary", [False, True])
def test_scan_cli_publishes_actual_checklist_for_a_synthetic_case(tmp_path, monkeypatch, capsys, preliminary):
    from analizator import commands_fs
    from analizator.cli import main
    from analizator.detect.hashlist import HashDB
    from analizator.imageio.raw import RawImage
    from analizator.partitions import scan
    from tests.test_cli_fs import FakeFs

    path = tmp_path / "synthetic.dd"
    path.write_bytes(bytes(32768))
    monkeypatch.setenv(CHANNEL, PREFIX)
    # No native worker in this fixture: the source is synthetic and the file tree comes from FakeFs.
    monkeypatch.setattr(commands_fs, "open_evidence", lambda path, **_kwargs: RawImage(path))
    monkeypatch.setattr(commands_fs, "scan_partitions", lambda image, _sandbox: scan(image))
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda _img, _part: FakeFs())
    names = {"ransomware", "signatures"} if preliminary else {"ransomware"}
    disabled = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name not in names]
    options = []
    if preliminary:
        hash_path = str(tmp_path / "empty.db")
        HashDB(hash_path).close()
        options = ["--preliminary", "--hashdb", hash_path]
    assert main(["scan", os.fspath(path), "--case", str(tmp_path / "case.noindex"), *disabled, *options]) == 0
    events = _events(capsys.readouterr().err)
    if preliminary:
        assert {"rows": [["open_source", "done"], ["hashes", "pending"], ["signatures_unrecognized", "pending"],
                         ["ransomware", "pending"], ["signatures_recognized", "pending"],
                         ["finalize", "pending"]]} in events
        assert {"name": "hashes", "state": "done"} in events
        assert {"name": "signatures_recognized", "state": "skipped"} in events
        assert {"name": "signatures_recognized", "state": "done"} not in events
    else:
        assert {"rows": [["open_source", "done"], ["ransomware", "pending"], ["finalize", "pending"]]} in events
    assert {"name": "ransomware", "state": "active", "process_slots": 1} in events
    assert {"name": "ransomware", "state": "done"} in events
    assert events[-1] == {"name": "finalize", "state": "done"}


def test_health_counts_only_new_work_and_reports_full_later_queue(monkeypatch, capsys):
    import analizator.scan_checklist as protocol

    monkeypatch.setenv(CHANNEL, PREFIX)
    monkeypatch.setattr("analizator.parallel_scan_groups.QUEUE_WARNING_POLLS", 1)
    now = [0.0]
    monkeypatch.setattr(protocol.time, "monotonic", lambda: now[0])
    health = Checklist()
    progress = {"phase": "step", "step": 0, "files": 4, "bytes": 42}
    health.observe(1, progress)
    health.observe(1, {**progress, "files": 5})  # throttled
    now[0] = 10
    health.observe(1, {**progress, "files": 5})  # repeated message is not progress
    health.observe(1, {**progress, "files": 6})
    assert _events(capsys.readouterr().err) == [{"work": True}, {"work": True}]

    from analizator.contracts.types import Artifact
    from analizator.parallel_scan_groups import QUEUE_LIMIT

    blocked = Event()

    def first(_sink, _progress):
        assert blocked.wait(2)
        return []

    health.plan(["signatures", "evtx"])
    capsys.readouterr()

    def later(sink, progress):
        progress({"phase": "plan", "steps": ["evtx"], "files": 4, "bytes": 42, "seconds": 0.1})
        progress({"phase": "step", "step": 0, "files": 0, "bytes": 0})
        progress({"phase": "queue", "waiting": False})  # spoofed worker message, ignored
        for _ in range(QUEUE_LIMIT + 1):
            sink(Artifact("detect.test", "match", "/sample"))
        return []

    def observe(lane, event):
        health.observe(lane, event)
        if event == {"phase": "queue", "waiting": True}:
            blocked.set()

    run([first, later], lambda _: None, lambda: lambda _: None, lambda _: None, observe=observe)
    assert _events(capsys.readouterr().err) == [
        {"name": "evtx", "state": "active", "process_slots": 1},
        {"lane": 1, "waiting": True, "name": "evtx"},
        {"lane": 1, "waiting": False},
    ]
    assert decode('{"work":1}') is None
    assert decode('{"lane":999,"waiting":true}') is None
    assert decode('{"lane":1,"waiting":true,"name":"/not/a/stage"}') is None
    assert decode('{"lane":1,"waiting":false,"name":"evtx"}') is None


def test_worker_allocation_updates_an_active_stage_and_is_reset_on_replan(monkeypatch, capsys):
    monkeypatch.setenv(CHANNEL, PREFIX)
    checklist = Checklist()
    names = ["hashes", "yara_recognized", "evtx"]
    checklist.plan(names)
    checklist.mark("hashes", "active")
    step = {"phase": "step", "step": 0, "files": 0, "bytes": 0}

    def plan(lane, name, **extra):
        checklist.observe(lane, {"phase": "plan", "steps": [name], "files": 0, "bytes": 0, "seconds": 0, **extra})
        checklist.observe(lane, step)
        checklist.observe(lane, step)

    plan(-1, "hashes", process_slots=8)
    plan(0, "yara_recognized", process_slots=5)
    plan(1, "evtx")
    active = [event for event in _events(capsys.readouterr().err) if event.get("state") == "active"]
    assert active == [
        {"name": "hashes", "state": "active"},
        {"name": "hashes", "state": "active", "process_slots": 8},
        {"name": "yara_recognized", "state": "active", "process_slots": 5},
        {"name": "evtx", "state": "active", "process_slots": 1},
    ]
    checklist.plan(names)
    plan(0, "yara_recognized")  # resource retry falls back to one process
    assert _events(capsys.readouterr().err)[-1] == {
        "name": "yara_recognized", "state": "active", "process_slots": 1,
    }


def test_candidate_discovery_reports_progress_without_a_match(monkeypatch, capsys):
    monkeypatch.setenv(CHANNEL, PREFIX)
    checklist = Checklist()
    checklist.plan(["tcc"])
    checklist.mark("tcc", "active", process_slots=2)
    report = {"phase": "discovery", "name": "tcc", "walked": 1073, "candidates": 0, "enumerating": True}
    checklist.observe(-1, report, worker_only=False)
    checklist.observe(-1, {**report, "candidates": 2000}, worker_only=False)
    checklist.mark("tcc", "done")
    checklist.observe(-1, report, worker_only=False)
    assert _events(capsys.readouterr().err)[2:] == [
        {"work": True},
        {"name": "tcc", "walked": 1073, "candidates": 0, "enumerating": True},
        {"name": "tcc", "state": "done"},
    ]
    assert decode('{"name":"tcc","walked":1,"candidates":2,"enumerating":true}') is None
