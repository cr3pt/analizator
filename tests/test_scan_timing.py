import json
from pathlib import Path

from analizator.case_scans import read
from analizator.scan_timing import StageTimes, decode_timing


def test_overlapping_stages_retry_and_reused_checkpoint():
    t = [0]
    clock = StageTimes(lambda: t[0] * 1_000_000_000)
    clock.plan({"open_source": "pending"})
    clock.mark("open_source", "active")
    t[0] = 2
    clock.plan({"open_source": "done", "signatures": "done", "macho": "pending", "profiles": "pending"})
    t[0] = 3
    clock.mark("macho", "active")
    t[0] = 4
    clock.mark("profiles", "active")
    t[0] = 5
    clock.mark("macho", "active")  # repeated progress never resets the start
    clock.mark("profiles", "processed")
    t[0] = 7
    clock.mark("profiles", "done")
    t[0] = 8
    clock.plan({"open_source": "done", "signatures": "done", "macho": "pending", "profiles": "done"})
    t[0] = 9
    clock.mark("macho", "active")
    t[0] = 12
    clock.mark("macho", "done")
    total, rows = clock.snapshot()
    assert total == 12_000
    assert rows == (("open_source", "done", 2_000), ("signatures", "reused", None),
                    ("macho", "done", 8_000), ("profiles", "done", 3_000))
    assert sum(ms or 0 for _, _, ms in rows) > total
    assert decode_timing(json.loads(json.dumps((total, rows)))) == (total, rows)
    assert decode_timing([10, [["macho", "done", 11]]]) is None
    assert decode_timing([10, [["macho", "done", 1], ["macho", "done", 2]]]) is None


def test_cli_saves_stage_timing_in_verified_case_without_gui_channel(tmp_path, monkeypatch):
    from analizator import commands_fs
    from analizator.cli import main
    from analizator.imageio.raw import RawImage
    from analizator.partitions import scan
    from analizator.scan_checklist import CHANNEL
    from tests.test_cli_fs import FakeFs

    path = tmp_path / "synthetic.dd"
    path.write_bytes(bytes(32768))
    monkeypatch.delenv(CHANNEL, raising=False)
    monkeypatch.setattr(commands_fs, "open_evidence", lambda path, **_kwargs: RawImage(path))
    monkeypatch.setattr(commands_fs, "scan_partitions", lambda image, _sandbox: scan(image))
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda _img, _part: FakeFs())
    disabled = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "ransomware"]
    case = tmp_path / "case.noindex"
    assert main(["scan", str(path), "--case", str(case), *disabled]) == 0
    runs, verified = read(Path(case))
    assert verified and len(runs) == 1
    assert runs[0].timing is not None
    total, rows = runs[0].timing
    assert [name for name, _, _ in rows] == ["open_source", "ransomware", "finalize"]
    assert all(state == "done" and ms is not None and 0 <= ms <= total for _, state, ms in rows)
