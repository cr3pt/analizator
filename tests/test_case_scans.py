from contextlib import closing

from analizator.case_scans import read
from analizator.commands import Case


def test_only_verified_finalized_scan_runs_are_listed(tmp_path):
    folder = tmp_path / "case.noindex"
    path = "/Volumes/Removed/test.E01"
    with closing(Case(str(folder), "test", False)) as case:
        case.audit.append("test", "scan_start", path, details={"run_id": "stopped", "partition": 9})
        case.audit.append("test", "scan_done", path, details={"run_id": "unpaired", "status": "complete"})
        case.audit.append("test", "scan_start", path, details={
            "run_id": "one", "partition": 7, "volume": 0, "shadow": 3,
            "detectors": ["yara", "yara", "unknown", "signatures"], "preliminary": True,
        })
        case.audit.append("test", "scan_done", path, details={
            "run_id": "one", "artifacts": {"test": 0}, "errors": 0, "status": "complete",
        })
        case.audit.append("test", "scan_start", path, details={
            "run_id": "two", "partition": 9, "volume": 0, "detectors": ["mft"],
        })
        case.audit.append("test", "scan_done", "/different.img", details={"run_id": "two", "status": "complete"})
        case.audit.append("test", "scan_done", path, details={
            "run_id": "two", "status": "partial", "artifacts": {"test": 2}, "errors": 1,
        })
        case.audit.append("test", "memory_scan_done", "/memory.raw",
                          details={"counts": {"item": 3}, "errors": 0})
    rows, verified = read(folder)
    assert verified
    assert [(r.mode, r.status, r.artifacts) for r in rows] == [
        ("memory", "complete", 3), ("full", "partial", 2), ("preliminary", "complete", 0)]
    assert rows[-1].disk_source() == [path, 7, 0, None, 3]
    assert rows[-1].detectors == ("yara", "signatures")
    with (folder / "audit.jsonl").open("a") as out:
        out.write("broken\n")
    assert read(folder) == ((), False)
