"""Call counts and isolation of the first GUI directory listing."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from analizator.contracts.types import FileEntry, Partition
from analizator.fs.tsk import TskFileSystem
from analizator.gui import model
from analizator.worker.tasks import fs


class OpenTests(unittest.TestCase):
    def setUp(self):
        image = Mock()
        table = SimpleNamespace(partitions=(Partition(7, 0, 4096, "demo", ""),))
        with patch.object(model, "open_evidence", return_value=image), patch.object(
            model, "scan_partitions", return_value=table
        ):
            self.session = model.Session("disk")
        self.addCleanup(self.session.close)
        self.enterContext(patch.object(model.commands_fs, "USE_WORKER", True))
        self.backend = self.enterContext(patch.object(model, "WorkerFs")).return_value
        self.backend.fs_type = "ntfs"

        def browse(path, sink):
            sink(FileEntry("/data", 42, "dir", 0))
            return {"/data": "Files"}

        self.backend.browse.side_effect = browse

    def test_prefetch_once(self):
        self.assertEqual(self.session.open_partition(7, prefetch_root=True), "ntfs")
        self.assertEqual(self.session.children()[0].path, "/data")
        self.assertEqual(self.session.folder_kinds, {"/data": "Files"})
        self.backend.probe.assert_not_called()
        self.backend.browse.assert_called_once()
        self.session.children()
        self.assertEqual(self.backend.browse.call_count, 2)

    def test_probe_invalidates_previous_listing(self):
        self.session.open_partition(7, prefetch_root=True)
        self.session.open_partition(7, snapshot=("vss", 1))
        self.backend.probe.assert_called_once()
        self.session.children()
        self.assertEqual(self.backend.browse.call_count, 2)
        with self.assertRaisesRegex(ValueError, "no partition 9"):
            self.session.open_partition(9)
        with self.assertRaisesRegex(ValueError, "no partition opened"):
            self.session.children()

    def test_catalog_takes_precedence(self):
        self.session.open_partition(7, prefetch_root=True)
        catalog = Mock()
        catalog.ready.return_value = True
        self.session.catalog = catalog
        self.assertEqual(self.session.children(), [])
        catalog.check.assert_called_once_with(self.session.img)
        catalog.browse.assert_called_once()

    def test_worker_probe_never_lists_root(self):
        def walk(path):
            yield FileEntry("/data", 42, "dir", 0)
            raise AssertionError("probe continued past first entry")

        ch = Mock()
        with patch("analizator.unlock.take_from_env", return_value=None), patch(
            "analizator.worker.tasks.fs_crypto.layer", side_effect=lambda ch, img, p, secret: img
        ):
            fs.run(ch, fs.validate({"op": "probe", "size": 4096}),
                   lambda *_: SimpleNamespace(fs_type="ntfs", walk=walk))
        ch.entry.assert_not_called()
        self.assertEqual(ch.artifact.call_args.args[0].kind, "fs_info")

    def test_tsk_direct_children_do_not_open_subdirectories(self):
        tsk = TskFileSystem.__new__(TskFileSystem)
        tsk.fs_type = "ntfs"
        tsk._tsk = SimpleNamespace(TSK_FS_META_TYPE_REG=1, TSK_FS_META_TYPE_DIR=2, TSK_FS_NAME_FLAG_UNALLOC=1)
        name = SimpleNamespace(name=b"empty", flags=0)
        meta = SimpleNamespace(addr=1, size=0, type=2)
        entry = SimpleNamespace(info=SimpleNamespace(name=name, meta=meta))
        tsk._fs = Mock()
        tsk._fs.open_dir.side_effect = lambda path: [entry] if path == "/" else []
        self.assertEqual([e.path for e in fs.children(tsk, "/")], ["/empty"])
        tsk._fs.open_dir.assert_called_once_with(path="/")
        self.assertEqual([e.path for e in tsk.walk("/")], ["/empty"])
        self.assertEqual(tsk._fs.open_dir.call_count, 3)


class OpenDispatch(unittest.TestCase):
    def test_partition_window_and_worker_protocol(self):
        import tempfile
        from pathlib import Path

        from analizator.imageio.raw import RawImage
        from analizator.ipc.messages import ReadRequest

        directory = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(directory) / "disk.raw"
        path.write_bytes(bytes(512) + b"vol!" + bytes(4092))
        image = RawImage(str(path))
        self.addCleanup(image.close)
        table = SimpleNamespace(partitions=(Partition(7, 512, 4096, "demo", ""),))
        operations = []

        def fake_fs(view, part):
            self.assertEqual(view.read_at(0, 4), b"vol!")
            return SimpleNamespace(fs_type="demo", walk=lambda path: iter([FileEntry("/doc", 1, "file", 0)]))

        def dispatch(task, limits, handler, *, params, on_artifact, on_entry, sandbox, **kwargs):
            self.assertTrue(sandbox)
            operations.append(params["op"])
            ch = SimpleNamespace(artifact=on_artifact, entry=on_entry,
                                 read=lambda off, size: handler(ReadRequest(1, off, size)))
            fs.run(ch, fs.validate(params), fake_fs)
            return SimpleNamespace(status="ok", errors=[])

        self.enterContext(patch.object(model.commands_fs, "USE_WORKER", True))
        self.enterContext(patch.object(model, "open_evidence", return_value=image))
        scan = self.enterContext(patch.object(model, "scan_partitions", return_value=table))
        self.enterContext(patch("analizator.worker.supervisor.run_worker", side_effect=dispatch))
        self.enterContext(patch("analizator.unlock.take_from_env", return_value=None))
        self.enterContext(patch("analizator.worker.tasks.fs_crypto.layer",
                                side_effect=lambda ch, img, p, secret: img))
        session = model.Session(str(path))
        self.assertEqual(session.open_partition(7), "demo")
        self.assertEqual(session.open_partition(7, prefetch_root=True), "demo")
        self.assertEqual(session.children()[0].path, "/doc")
        self.assertEqual(operations, ["probe", "browse"])
        scan.assert_called_once_with(image)
