"""One malformed forensic date must not invalidate the entire IPC stream."""
import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from analizator.commands import Case
from analizator.contracts.types import Artifact, FileEntry
from analizator.ipc.frames import read_frame
from analizator.ipc.messages import (
    WORKER_TO_PARENT,
    ArtifactMsg,
    ErrorMsg,
    ProtocolError,
    decode,
    encode,
)
from analizator.scan_resume import checkpoint
from analizator.worker.client import Channel


class SafeTimeTests(unittest.TestCase):
    def test_wire(self):
        for ts in (1 << 63, -(1 << 63) - 1, -11644473600000000000, 1.5, True, "bad"):
            art = Artifact("browser", "browser_visit", "/History", ts, {"title": "kept"})
            with self.assertRaisesRegex(ProtocolError, "timestamp_ns must be an integer"):
                decode(encode(ArtifactMsg(art)), WORKER_TO_PARENT)
            out = BytesIO()
            ch = Channel(BytesIO(), out)
            ch.artifact(art)
            ch.artifact(Artifact("test", "next", "/x", 0))
            out.seek(0)
            self.assertIsInstance(decode(read_frame(out), WORKER_TO_PARENT), ErrorMsg)
            got = decode(read_frame(out), WORKER_TO_PARENT).artifact
            self.assertIsNone(got.timestamp_ns)
            self.assertEqual(got.data["title"], "kept")
            self.assertEqual(got.data["_invalid_timestamp_ns"]["value"], repr(ts))
            self.assertEqual(decode(read_frame(out), WORKER_TO_PARENT).artifact.timestamp_ns, 0)
        for ts in (None, -(1 << 63), 0, (1 << 63) - 1):
            art = Artifact("test", "event", "/", ts)
            self.assertIs(art.normalized_time(), art)

    def test_entry(self):
        out = BytesIO()
        Channel(BytesIO(), out).entry(FileEntry("/x", 1, "file", 2, mtime_ns=1 << 63, atime_ns=7))
        out.seek(0)
        self.assertIsInstance(decode(read_frame(out), WORKER_TO_PARENT), ErrorMsg)
        entry = decode(read_frame(out), WORKER_TO_PARENT).entry
        self.assertEqual((entry.mtime_ns, entry.atime_ns), (None, 7))

    def test_resume(self):
        done = ["signatures", "launchd", "quarantine", "tcc", "dsstore"]
        with TemporaryDirectory() as d:
            path = str(Path(d, "case.noindex"))
            case = Case(path, "test", False)
            with checkpoint(case, "disk", ["disk"]) as job:
                job.stage(Artifact("test", "old", "/a", 1))
                job.publish({"done": done})
            case.close()
            case = Case(path, "test", False)
            try:
                with checkpoint(case, "disk", ["disk"]) as job:
                    self.assertEqual(job.state["done"], done)
                    job.stage(Artifact("test", "bad", "/b", 1 << 63))
                    job.stage(Artifact("test", "new", "/c", 2))
                    job.publish()
                self.assertEqual([case.db.artifact(i)["timestamp_ns"] for i in (1, 2, 3)], [1, None, 2])
            finally:
                case.close()
