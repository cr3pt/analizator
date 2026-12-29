"""NTFS detector output is not limited by its internal RAM buffer."""
from types import SimpleNamespace

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard import ntfs_logfile, ntfs_mft


def test_logfile_never_drops_unique_records_after_the_cache_limit(monkeypatch):
    ps = 4096
    monkeypatch.setattr(ntfs_logfile, "RECENT_LSNS", 2)
    monkeypatch.setattr(ntfs_logfile, "parse_restart", lambda _: SimpleNamespace(log_page_size=ps, data_offset=64))
    monkeypatch.setattr(ntfs_logfile, "parse_page", lambda *_, **_opt: [SimpleNamespace(lsn=i) for i in range(3)])
    errors = []
    _, recs = ntfs_logfile.iter_logfile(lambda _o, n: b"RCRD".ljust(n, b"\0"), 5 * ps, errors)
    assert [r.lsn for r in recs] == [0, 1, 2]
    assert len(errors) == 1 and "may appear more than once" in errors[0]

def test_mft_streams_candidates_after_the_buffer_fills(monkeypatch):
    monkeypatch.setattr(ntfs_mft, "FINDING_BUFFER", 2)
    monkeypatch.setattr(ntfs_mft, "record_size", lambda _: 1024)
    monkeypatch.setattr(ntfs_mft, "_volume", lambda *_: Artifact("test", "volume", "/$MFT"))
    monkeypatch.setattr(ntfs_mft, "_data", lambda _: {})
    monkeypatch.setattr(ntfs_mft.Paths, "add", lambda *_: None)
    monkeypatch.setattr(ntfs_mft.Paths, "parent_path", lambda *_: "/")
    recs = [SimpleNamespace(base=0, in_use=False, names=["x"], si={}, best_name=lambda: None, number=n)
            for n in range(ntfs_mft.FIRST_USER, ntfs_mft.FIRST_USER + 3)]
    monkeypatch.setattr(ntfs_mft, "iter_records", lambda *_: enumerate(recs, ntfs_mft.FIRST_USER))
    fs = SimpleNamespace(stat=lambda p: FileEntry(p, 0, "file", 4096), read=lambda *_: b"")
    errors = []
    assert [x.kind for x in ntfs_mft.scan_mft(fs, (), errors)].count("mft_deleted") == 3 and not errors


def test_usn_explicitly_reports_unparsed_records_and_missing_bytes():
    import struct

    from analizator.plugins.standard import ntfs_usn

    record = struct.pack("<IH", 64, 4).ljust(64, b"\0")
    errors = []
    assert list(ntfs_usn.iter_usn(lambda o, n: record[o:o+n], 2 * len(record), errors=errors)) == []
    assert any("bytes 64–127" in error for error in errors)
    assert any("version 4 record(s) not decoded; first at byte 0" in error for error in errors)
