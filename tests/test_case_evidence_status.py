import json

from analizator.audit import AuditLog
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.commands import EXIT_INTEGRITY
from analizator.contracts.types import ImageInfo
from analizator.hashing import Digests

DIGEST = Digests(4, "1" * 32, "2" * 40, "3" * 64)


def _registered(db, path, *, digests=DIGEST):
    return db.add_evidence(ImageInfo(str(path), 4, "raw", 512), digests)


def _record(log, action, path, checked, *, digest=DIGEST.sha256):
    log.append("examiner", action, str(path), sha256=digest, details={
        "format": "raw", "size": 4, "verified": checked, "bad_sectors": 0,
    })


def _snapshot(folder):
    return {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in folder.iterdir()}


def test_evidence_status_separates_historical_verification_and_availability(tmp_path, capsys):
    case = tmp_path / "case #%"
    case.mkdir()
    present, missing, unverified, mismatch = (tmp_path / f"{n}.dd" for n in "present missing unverified mismatch".split())
    present.write_bytes(b"data")
    db = CaseDB(str(case / "case.db"))
    first = _registered(db, present)
    second = _registered(db, missing)
    different = _registered(db, tmp_path / "other" / present.name)
    db.close()

    log = AuditLog(str(case / "audit.jsonl"))
    _record(log, "acquire_done", present, True)
    _record(log, "acquire_done", missing, True)
    _record(log, "acquire_unverified", unverified, None)
    _record(log, "acquire_mismatch", mismatch, False)
    _record(log, "acquire_done", tmp_path / "another.dd", True, digest="0" * 64)
    before = _snapshot(case)
    args = ["evidence-status", "--case", str(case), "--json"]
    assert main(args) == 0
    data = json.loads(capsys.readouterr().out)
    assert all(r["availability"] == "not_checked" for r in data["evidence"])
    assert main([*args, "--check-paths"]) == 0
    data = json.loads(capsys.readouterr().out)
    rows = {r["path"]: r for r in data["evidence"]}
    assert data["audit"]["ok"] and not data["content_rechecked"]
    assert rows[str(present)]["digest_scope"] == "logical_media"
    assert (rows[str(present)]["evidence_id"], rows[str(present)]["verification"],
            rows[str(present)]["availability"]) == (first, "verified_at_acquisition", "path_present")
    assert (rows[str(missing)]["evidence_id"], rows[str(missing)]["verification"],
            rows[str(missing)]["availability"]) == (second, "verified_at_acquisition", "unavailable")
    other = rows[str(tmp_path / "other" / present.name)]
    assert other["evidence_id"] == different and other["verification"] == "not_verified"
    assert other["digest_scope"] == "unknown"
    assert rows[str(unverified)]["verification"] == "unverified" and rows[str(unverified)]["evidence_id"] is None
    assert rows[str(mismatch)]["verification"] == "mismatch" and rows[str(mismatch)]["audit_line"] == 4
    assert _snapshot(case) == before
    assert present.read_bytes() == b"data"


def test_broken_audit_does_not_confer_verification_and_creates_nothing(tmp_path, capsys):
    db = CaseDB(str(tmp_path / "case.db"))
    path = tmp_path / "disk.dd"
    _registered(db, path)
    db.close()
    audit = tmp_path / "audit.jsonl"
    log = AuditLog(str(audit))
    _record(log, "acquire_done", path, True)
    with audit.open("a", encoding="utf-8") as fh:
        fh.write("{}\n")
    before = _snapshot(tmp_path)
    assert main(["evidence-status", "--case", str(tmp_path), "--json"]) == EXIT_INTEGRITY
    data = json.loads(capsys.readouterr().out)
    assert not data["audit"]["ok"]
    row, = data["evidence"]
    assert row["verification"] == "not_verified" and row["audit_line"] is None
    assert row["digest_scope"] == "unknown"
    assert _snapshot(tmp_path) == before


def test_inventory_does_not_create_database(tmp_path, capsys):
    assert main(["evidence-status", "--case", str(tmp_path), "--json"]) != 0
    assert not list(tmp_path.iterdir())

def test_scope_is_based_on_bound_audit_event_not_on_file_name(tmp_path, capsys):
    db = CaseDB(str(tmp_path / "case.db"))
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    for name, fmt, action, details in (
        ("misleading.dd", "ad1", "ad1_added", {}),
        ("misleading.ad1", "raw", "hash_done", {}),
        ("misleading.e01", "memory", "hash_done", {"format": "memory"}),
        ("no-provenance.ad1", "ad1", None, {}),
        ("no-digest.raw", "raw", None, {}),
    ):
        path = str(tmp_path / name)
        db.add_evidence(ImageInfo(path, 4, fmt, 512), DIGEST if name != "no-digest.raw" else None)
        if action:
            log.append("examiner", action, path, sha256=DIGEST.sha256, details={"size": 4, **details})
    db.close()
    assert main(["evidence-status", "--case", str(tmp_path), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["evidence"]
    assert [row["digest_scope"] for row in rows] == ["physical_segments", "logical_media", "memory_file",
                                                      "unknown", None]


def test_legacy_and_invalid_range_metadata_remain_explicit(tmp_path, capsys):
    db = CaseDB(str(tmp_path / "case.db"))
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    for name, metadata in (
        ("legacy", {"bad_sectors": 3}),
        ("invalid", {"bad_sectors": 3, "sector_size": 512, "zero_filled_ranges": [[512, 3]]}),
        ("full", {"bad_sectors": 0}),
        ("unknown", {}),
    ):
        path = str(tmp_path / name)
        db.add_evidence(ImageInfo(path, 2048, "raw", 512), DIGEST)
        log.append("examiner", "acquire_done", path, sha256=DIGEST.sha256,
                   details={"size": 2048, "format": "raw", "verified": True, **metadata})
    db.close()
    assert main(["evidence-status", "--case", str(tmp_path), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["evidence"]
    assert [r["read_status"] for r in rows] == ["zero_filled_at_acquisition", "zero_filled_at_acquisition",
                                               "full_read_at_acquisition", "unknown"]
    assert [r["zero_filled_ranges"] for r in rows] == [None, None, [], None]
    assert [r["ranges_complete"] for r in rows] == [None, None, True, None]


def test_two_matching_acquisitions_do_not_attribute_coverage(tmp_path, capsys):
    path = tmp_path / "same-zero-copy.dd"
    db = CaseDB(str(tmp_path / "case.db"))
    _registered(db, path)
    db.close()
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    _record(log, "acquire_done", path, True)
    log.append("examiner", "acquire_done", str(path), sha256=DIGEST.sha256, details={
        "format": "raw", "size": 4, "verified": True, "bad_sectors": 1,
        "sector_size": 512, "zero_filled_ranges": [[0, 1]],
    })
    assert main(["evidence-status", "--case", str(tmp_path), "--json"]) == 0
    registered, first, second = json.loads(capsys.readouterr().out)["evidence"]
    assert registered["read_status"] == "unknown" and registered["audit_line"] is None
    assert first["evidence_id"] is None and first["read_status"] == "full_read_at_acquisition"
    assert second["evidence_id"] is None and second["zero_filled_ranges"] == [[0, 1]]
