import json
import os

import pytest

from analizator.audit import GENESIS, AuditLog, read_head, verify
from analizator.contracts.types import AuditEvent


def _log(tmp_path, n=3):
    p = str(tmp_path / "audit.jsonl")
    log = AuditLog(p)
    for i in range(n):
        log.append("analyst", "open", f"/img{i}", sha256="a" * 64, details={"i": i})
    return p, log


def test_chain_verifies(tmp_path):
    p, log = _log(tmp_path)
    res = verify(p)
    assert res.ok and res.entries == 3 and res.head == log.head != GENESIS


def test_empty_or_missing_log_is_ok(tmp_path):
    assert verify(str(tmp_path / "none")).ok


def test_modified_entry_detected(tmp_path):
    p, _ = _log(tmp_path)
    lines = open(p, encoding="utf-8").read().splitlines()
    rec = json.loads(lines[1])
    rec["event"]["target"] = "/evil"
    lines[1] = json.dumps(rec, sort_keys=True)
    open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    res = verify(p)
    assert not res.ok and res.line == 2 and res.error == "entry hash mismatch"


def test_deleted_entry_detected(tmp_path):
    p, _ = _log(tmp_path)
    lines = open(p, encoding="utf-8").read().splitlines()
    open(p, "w", encoding="utf-8").write("\n".join([lines[0], lines[2]]) + "\n")
    res = verify(p)
    assert not res.ok and res.line == 2 and res.error == "broken chain link"


def test_reopen_continues_chain(tmp_path):
    p, log = _log(tmp_path, 2)
    log2 = AuditLog(p)
    assert log2.head == log.head
    log2.append("analyst", "hash", "/img0")
    assert verify(p).entries == 3


def test_record_rejects_wrong_prev_hash(tmp_path):
    p, log = _log(tmp_path, 1)
    with pytest.raises(ValueError):
        log.record(AuditEvent(1, "a", "x", "t", GENESIS))
    log.record(AuditEvent(1, "a", "x", "t", log.head))
    assert verify(p).entries == 2


def test_corrupt_log_refuses_to_open(tmp_path):
    p, _ = _log(tmp_path, 1)
    open(p, "a").write("garbage\n")
    with pytest.raises(ValueError):
        AuditLog(p)


def test_head_sidecar_written_and_used(tmp_path):
    p, log = _log(tmp_path, 2)
    assert read_head(p) == log.head != GENESIS
    assert open(p + ".head", encoding="utf-8").read().strip() == log.head
    assert verify(p).ok


def test_sidecar_missing_falls_back_to_full_scan(tmp_path):
    p, _ = _log(tmp_path)
    os.remove(p + ".head")
    assert verify(p).ok


def test_stale_or_forged_sidecar_detected(tmp_path):
    p, log = _log(tmp_path, 2)
    open(p + ".head", "w", encoding="utf-8").write("f" * 64 + "\n")
    res = verify(p)
    assert not res.ok and res.error == "sidecar head mismatch"
    assert res.entries == 2 and res.head == log.head and res.line is None


def test_two_writers_keep_one_chain(tmp_path):
    """T-050: a background scan and the GUI append to one case: each reads the chain head again."""
    from analizator.audit import AuditLog, verify

    path = str(tmp_path / "audit.jsonl")
    scan, gui = AuditLog(path), AuditLog(path)
    scan.append("e", "scan_start", "img")
    gui.append("e", "tag", "img:/a")
    gui.append("e", "note", "img:/b")
    scan.append("e", "scan_done", "img")
    res = verify(path)
    assert res.ok and res.entries == 4 and res.head == scan.head


def test_append_refuses_corrupt_tail(tmp_path):
    import pytest

    from analizator.audit import AuditLog

    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    log.append("e", "a", "t")
    path.write_text(path.read_text().replace('"a"', '"b"'))
    with pytest.raises(ValueError, match="last entry"):
        log.append("e", "c", "t")


def test_recover_interrupted_sidecar_update(tmp_path, monkeypatch):
    from pathlib import Path

    from analizator import audit

    p, log = _log(tmp_path, 1)
    original = audit._atomic_text

    def stop_after_journal(path, text):
        if path == p + ".head":
            raise OSError("simulated interruption updating the sidecar")
        original(path, text)

    with monkeypatch.context() as m:
        m.setattr(audit, "_atomic_text", stop_after_journal)
        with pytest.raises(OSError):
            log.append("analyst", "scan_done", "/img0")
    log_before = Path(p).read_bytes()
    assert not verify(p).ok
    recovered = AuditLog(p)
    assert Path(p).read_bytes() == log_before
    assert verify(p).ok and verify(p).entries == 2 and read_head(p) == recovered.head
    assert not os.path.exists(p + ".pending-head")


def test_recover_interruption_before_journal_append(tmp_path, monkeypatch):
    from analizator import audit

    p, log = _log(tmp_path, 1)
    original = open

    def stop_before_journal(path, mode="r", **kwargs):
        if path == p and mode == "a":
            raise OSError("simulated interruption before appending")
        return original(path, mode, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(audit, "open", stop_before_journal, raising=False)
        with pytest.raises(OSError):
            log.append("analyst", "scan_done", "/img0")
    recovered = AuditLog(p)
    assert verify(p).ok and verify(p).entries == 1 and read_head(p) == recovered.head
    assert not os.path.exists(p + ".pending-head")
