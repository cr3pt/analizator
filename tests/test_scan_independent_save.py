"""Disk scan checkpoints are committed by stage, not by launch order."""
import json
import sqlite3
from contextlib import closing, nullcontext
from threading import Event
from time import sleep

import pytest

from analizator import commands_fs
from analizator.cli import main
from analizator.contracts.types import Artifact, Partition
from analizator.fsbackend import WorkerFs
from analizator.parallel_digests import Plan
from analizator.scan_resume import Checkpoint
from analizator.worker.open_progress import current_progress

MODULES = {"macho": "detect.macho", "profiles": "macos.profiles", "btm": "macos.btm"}


@pytest.mark.parametrize("parallel_resume", [True, False])
def test_completed_stage_survives_earlier_stalled_stage_and_two_partial_cursors(
        tmp_path, monkeypatch, capsys, parallel_resume):
    image = tmp_path / "source.raw"
    image.write_bytes(b"fixture")
    case = tmp_path / "case.noindex"
    part = Partition(0, 0, 8 << 30, "none", "")
    paused = {"macho": Event(), "btm": Event()}
    allow_resume = False
    visits = []

    def article(name, item):
        return Artifact(MODULES[name], name, f"/{name}/{item}", data={"severity": "info"})

    def task(name, resume, emit, progress):
        visits.append((name, resume))
        if not allow_resume and name != "profiles":
            emit(article(name, "saved-prefix"))
            progress({"phase": "file_cursor", "name": name, "cursor": [1, "a" * 64], "warnings": []})
            emit(article(name, "not-yet-saved"))
            control = current_progress()
            assert control is not None
            for _ in range(500):
                if control.cancelled():
                    return []
                sleep(0.01)
            raise AssertionError("parallel stages did not shut down")
        if not allow_resume:
            assert all(event.wait(3) for event in paused.values())
        elif name != "profiles":
            assert resume == {"name": name, "cursor": [1, "a" * 64]}
        emit(article(name, "final"))
        progress({"phase": "complete", "name": name, "warnings": []})
        return []

    def planned(lane, names, _plan, _priority, _read_lock, file_resume):
        assert len(names) == 1

        def execute(emit, progress):
            lane.fs_type = "ntfs"
            return task(names[0], file_resume, emit, progress)

        return execute, 1

    def serial(lane, names, emit, *_, on_progress, file_resume=None, **_kwargs):
        assert allow_resume and len(names) == 1  # both saved cursors must reach their respective stages
        lane.fs_type = "ntfs"
        return task(names[0], file_resume, emit, on_progress)

    original_stage = Checkpoint.stage
    original_publish = Checkpoint.publish

    def stage(job, art, **kwargs):
        original_stage(job, art, **kwargs)
        if art.source_path.endswith("/not-yet-saved"):
            paused[art.kind].set()

    def interrupt(job, state=None, **kwargs):
        original_publish(job, state, **kwargs)
        if not allow_resume and state and state["done"] == ["profiles"]:
            assert set(state["file_cursors"]) == {"macho", "btm"}
            assert set(state["counts"]) == set(MODULES)
            assert state["severity"] == {"info": 3}
            raise KeyboardInterrupt

    def rows():
        with closing(sqlite3.connect(case / "case.db")) as db:
            return set(db.execute("SELECT source_path FROM artifacts").fetchall())

    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((None, WorkerFs(None, part), part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [(v, k) for k, v in MODULES.items()])
    monkeypatch.setattr(WorkerFs, "mixed_plan", lambda *_: {})
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda *_: None)
    monkeypatch.setattr(WorkerFs, "group_plan", lambda *_: Plan(3, 1 << 30) if not allow_resume or parallel_resume else None)
    monkeypatch.setattr(WorkerFs, "_stage_task", planned)
    monkeypatch.setattr(WorkerFs, "scan", serial)
    monkeypatch.setattr(Checkpoint, "stage", stage)
    monkeypatch.setattr(Checkpoint, "publish", interrupt)

    args = ["scan", str(image), "--case", str(case), "--json"]
    with pytest.raises(KeyboardInterrupt):
        main(args)
    assert rows() == {("/macho/saved-prefix",), ("/btm/saved-prefix",), ("/profiles/final",)}

    allow_resume = True
    assert main(args) == 0
    assert sum(name == "profiles" for name, _ in visits) == 1
    assert rows() == {("/macho/saved-prefix",), ("/btm/saved-prefix",), ("/profiles/final",),
                      ("/macho/final",), ("/btm/final",)}
    result = json.loads(capsys.readouterr().out)
    assert result["artifacts"] == {"macho": 2, "profiles": 1, "btm": 2}
    assert result["by_severity"] == {"info": 5}


def test_lane_rows_and_cursor_are_atomic_on_sqlite_write_failure(tmp_path):
    from analizator.casedb import CaseDB

    with closing(CaseDB(str(tmp_path / "case.db"))) as db:
        conn = db._db
        job = Checkpoint(conn, "scan:test")
        job.stage(Artifact("one", "one", "/earlier"), lane=1)
        job.publish({"done": ["one"]}, lane=1)
        conn.execute("""CREATE TRIGGER reject_state BEFORE INSERT ON case_meta
                        WHEN NEW.key = 'scan:test' BEGIN SELECT RAISE(ABORT, 'disk write failed'); END""")
        job.stage(Artifact("two", "two", "/later"), lane=2)
        with pytest.raises(sqlite3.IntegrityError, match="disk write failed"):
            job.publish({"done": ["one", "two"]}, lane=2)
        assert [row["source_path"] for row in db.artifacts()] == ["/earlier"]
        assert json.loads(conn.execute("SELECT value FROM case_meta WHERE key='scan:test'").fetchone()[0]) == {
            "done": ["one"]
        }
