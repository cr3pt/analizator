"""Disk scan performance invariants and fail-closed resume checks."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from analizator.contracts.types import FileEntry
from analizator.fs.tsk import TskFileSystem
from analizator.plugins.standard.signatures import SIGNATURES, _matches, identify, scan_signatures
from analizator.scan_eta import ScanEta
from analizator.worker.tasks.fs_progress import Tracker
from analizator.worker.tasks.fs_scan import scan_artifacts
from analizator.worker.tasks.scan_index import ScanIndex, signature_entries


class FastScanTests(unittest.TestCase):
    def test_walk(self):
        items = [FileEntry(f"/{i}.pdf", i, "file", 100) for i in range(10)]
        for budget, expected in [(100_000, 1), (1024, 3)]:
            fs = SimpleNamespace(walk=Mock(side_effect=lambda: iter(items)), read=Mock(return_value=b"%PDF-"))
            modules = {"signatures": ("analizator.plugins.standard.signatures", ("scan_signatures",) * 2)}
            with patch("analizator.worker.tasks.fs_scan.SIMPLE", modules):
                params = {"detectors": ["signatures"], "index_bytes": budget}
                self.assertEqual(list(scan_artifacts(fs, params, [], tracker=Tracker(lambda _: None))), [])
            self.assertEqual(fs.walk.call_count, expected)
            self.assertEqual(fs.read.call_count, 20)

    def test_resumed_detector_announced_before_import(self):
        reports = []
        fs = SimpleNamespace(walk=lambda: iter(()))
        with patch("importlib.import_module", side_effect=ImportError("fixture")), self.assertRaises(ImportError):
            list(scan_artifacts(fs, {"detectors": ["quarantine"]}, [], tracker=Tracker(reports.append)))
        self.assertEqual(reports[-2]["steps"][0], "quarantine")
        self.assertEqual(reports[-1], {"phase": "step", "step": 0, "files": 0, "bytes": 0})

    def test_preliminary_detector_starts_before_metadata_walk(self):
        reports = []

        def walk():
            self.assertEqual(reports[-1], {"phase": "step", "step": 0, "files": 0, "bytes": 0})
            yield FileEntry("/document.pdf", 1, "file", 100)

        fs = SimpleNamespace(walk=walk, read=lambda *_: b"%PDF-")
        params = {"detectors": ["signatures"], "priority_phase": "unrecognized"}
        self.assertEqual(list(scan_artifacts(fs, params, [], tracker=Tracker(reports.append),
                                             priority_data=b"")), [])
        self.assertEqual(reports[0]["files"], 0)
        self.assertEqual(reports[-2]["files"], 1)
        self.assertFalse(any(report["phase"] == "count" for report in reports))

    def test_partial_walk(self):
        items = [FileEntry(f"/{i}", i, "file", 100) for i in range(10)]
        index = ScanIndex(SimpleNamespace(walk=lambda: iter(items)), 100_000)
        self.assertEqual(next(index.walk()), items[0])
        self.assertIsNone(index.entries)
        self.assertEqual(list(index.walk()), items)
        self.assertEqual(list(index.walk()), items)

    def test_headers(self):
        fs = SimpleNamespace(fs_type="ntfs", read_inode=Mock(return_value=b"data"), read=Mock(return_value=b"ads"))
        fs.read_header = lambda e, size: TskFileSystem.read_header(fs, e, size)
        entries = [FileEntry("/noext", 1, "file", 9), FileEntry("/test.jpg", 2, "file", 4),
                   FileEntry("/test.jpg:other.pdf", 2, "file", 3)]
        self.assertEqual(len(list(scan_signatures(fs, entries))), 2)
        fs.read_inode.assert_called_once_with(2, 0, 64)
        fs.read.assert_called_once_with("/test.jpg:other.pdf", 0, 64)
        fs.read_inode.side_effect = OSError()
        self.assertEqual(fs.read_header(entries[1], 64), b"ads")

    def test_identical_priority(self):
        for byte in range(256):
            for tail in [b"", b"000ftyp", b"Z" + bytes(58) + b"\x80\0\0\0"]:
                header = bytes([byte]) + tail
                self.assertEqual(identify(header), next((s for s in SIGNATURES if _matches(s, header)), None))

    def test_no_prefix_guess(self):
        items = [FileEntry(f"/{i}", i, "file", 100) for i in range(3)]
        marks = []
        with patch("analizator.worker.tasks.scan_index.SAVE_INTERVAL", 0):
            list(signature_entries(iter(items), None, lambda n, digest: marks.append([n, digest])))
        for changed in [items[:1], items[::-1]]:
            with self.assertRaises(ValueError):
                list(signature_entries(iter(changed), marks[1], Mock()))
        self.assertEqual(list(signature_entries(iter(items), marks[1], Mock())), items[2:])

    def test_eta(self):
        clock = Mock(return_value=0)
        eta = ScanEta(clock=clock)
        eta.feed(dict(phase="plan", steps=["signatures", "launchd"], files=1000, bytes=1000, seconds=1))
        eta.feed(dict(phase="step", step=0, files=0, bytes=0))
        clock.return_value = 100
        eta.feed(dict(phase="step", step=0, files=500, bytes=0))
        self.assertEqual(eta.remaining(), 101)



def test_serial_worker_starts_detectors_without_a_full_precount(monkeypatch):
    from analizator.contracts.types import Partition
    from analizator.fsbackend import WorkerFs
    from analizator.worker.tasks.fs import validate

    fs = WorkerFs(None, Partition(0, 0, 1 << 20, "none", ""))

    def worker(_fs, params, **kwargs):
        p = validate({"size": 1 << 20, "progress": True, **params})
        assert p["scan_no_precount"] is True
        return []

    monkeypatch.setattr(WorkerFs, "_run", worker)
    assert fs.scan(["yara"], lambda _: None) == []


def test_disk_eta_does_not_invent_an_end_time_when_there_is_no_count():
    eta = ScanEta(clock=lambda: 10.0)
    eta.feed({"phase": "plan", "steps": ["signatures"], "files": 0, "bytes": 0, "seconds": 0})
    eta.feed({"phase": "step", "step": 0, "files": 321, "bytes": 1000})
    assert eta.status() == "signatures · 321 entries"
