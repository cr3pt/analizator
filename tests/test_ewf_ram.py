"""Only synthetic bytes are used by the subprocess protocol fixture."""
import subprocess
import sys
from concurrent.futures import Future
from types import SimpleNamespace

import pytest

from analizator import scan_ram
from analizator.contracts.types import Artifact, Partition
from analizator.ewf_ram import Lane
from analizator.fsbackend import WorkerFs
from analizator.ipc.messages import ReadRequest
from analizator.isolated import IsolatedImage
from analizator.worker import supervisor
from analizator.worker.evidence import image_handler
from analizator.worker.tasks.ewf_ram import TASK

SIZE = 1048579
SCRIPT = """
import sys
from types import SimpleNamespace
from analizator.worker.tasks import ewf_ram
class Synthetic:
    def info(self):
        return SimpleNamespace(size=1048579)
    def read_at(self, offset, n):
        if offset <= 7 < offset+n:
            raise OSError("bad sector")
        return bytes(i % 251 for i in range(offset, offset+n))
    def close(self):
        pass
ewf_ram.open_container = lambda *args: Synthetic()
sys.exit(ewf_ram.main(sys.stdin.buffer,sys.stdout.buffer,{"container":"e01","size":1048579}))
"""


def synthetic(module, limits, on_read, *, on_artifact, sandbox, params):
    assert sandbox and module == TASK and params["size"] == SIZE
    with subprocess.Popen([sys.executable, "-c", SCRIPT], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            supervisor._pump(proc, supervisor._Guard(proc), limits, supervisor._Sinks(on_read, on_artifact))
        finally:
            proc.kill()
    return supervisor.WorkerResult("ok")


class FakeImage(IsolatedImage):
    def __init__(self):
        self.kind, self.sandbox = "e01", True

    def info(self):
        return SimpleNamespace(size=SIZE)

    def handler(self):
        return None


def test_sandbox_protocol_precise_retry_and_reuse(monkeypatch):
    monkeypatch.setattr(scan_ram, "BLOCK", 1048576)
    monkeypatch.setattr(scan_ram, "available_memory", lambda: 10 << 30)
    monkeypatch.setattr(supervisor, "run_worker", synthetic)
    img = FakeImage()
    fs = WorkerFs(img, Partition(1, 0, SIZE, "test", ""))
    with scan_ram.scan_ram(fs):
        cache = fs._scan_blocks
        handler = image_handler(img, length=SIZE, cache=cache)
        assert handler(ReadRequest(1, 10, 4)) == bytes(range(10, 14))
        with pytest.raises(OSError):
            handler(ReadRequest(2, 6, 3))
        assert cache.unreadable == {(6, 3)}
        assert cache.read_at(SIZE-3, 3) == bytes(i % 251 for i in range(SIZE-3, SIZE))
        assert cache.read_at(SIZE-3, 3) and cache.loaded == 3
        assert cache.logical_retry(8, SIZE-8) == bytes(i % 251 for i in range(8, SIZE))
    assert fs._scan_blocks is None


def test_decoder_start_failure_preserves_original_path(monkeypatch):
    monkeypatch.setattr(scan_ram, "available_memory", lambda: 10 << 30)
    monkeypatch.setattr(supervisor, "run_worker", lambda *a, **k: supervisor.WorkerResult("sandbox"))
    fs = WorkerFs(FakeImage(), Partition(1, 0, SIZE, "test", ""))
    with scan_ram.scan_ram(fs):
        assert fs._scan_blocks is None


@pytest.mark.parametrize("offset,content", [(12, "YQ=="), (11, "YWI=")])
def test_bad_decoder_reply_is_never_published(offset, content):
    lane = Lane(None)
    result = Future()
    lane.current = (11, 1, result)
    with pytest.raises(OSError):
        lane.accept(Artifact(TASK, "bytes", "/", data={"offset": offset, "bytes": content}))
    assert not result.done()


def test_logical_sector_validation():
    from analizator.worker.tasks.fs import TaskParamsError, validate

    params = {"op": "probe", "size": SIZE, "logical_sector": 4096}
    assert validate(params)["logical_sector"] == 4096
    with pytest.raises(TaskParamsError):
        validate({**params, "logical_sector": 0})


def test_decoder_dies_during_request(monkeypatch):
    from analizator.ewf_ram import COMMAND, MAX_FILE, Decoders

    def crash(module, limits, lane, **kwargs):
        lane(ReadRequest(1, 0, COMMAND.size, MAX_FILE))
        return supervisor.WorkerResult("crashed")

    monkeypatch.setattr(supervisor, "run_worker", crash)
    pool = Decoders(FakeImage(), 1)
    try:
        assert pool.start()
        with pytest.raises(OSError):
            pool.read(0, 100)
        with pytest.raises(OSError):
            pool.read(1, 10)
    finally:
        pool.close()


def test_concurrent_parsers_decode_resident_block_once(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    from analizator.ewf_ram import COMMAND, MAX_FILE

    calls = []

    def decode(module, limits, lane, *, on_artifact, **kwargs):
        while raw := lane(ReadRequest(1, 0, COMMAND.size, MAX_FILE)):
            start, length = COMMAND.unpack(raw)
            calls.append((start, length))
            on_artifact(Artifact(TASK, "bytes", "/", data={"offset": start, "bytes": "YWJjZA=="}))
        return supervisor.WorkerResult("ok")

    monkeypatch.setattr(scan_ram, "BLOCK", 4)
    monkeypatch.setattr(scan_ram, "available_memory", lambda: 10 << 30)
    monkeypatch.setattr(supervisor, "run_worker", decode)
    img = FakeImage()
    img.info = lambda: SimpleNamespace(size=8, sector_size=512)
    fs = WorkerFs(img, Partition(1, 1, 6, "test", ""))
    with scan_ram.scan_ram(fs):
        def read(i):
            handler = image_handler(img, offset=1, length=6, cache=fs._scan_blocks)
            return handler(ReadRequest(i, 1, 4))

        with ThreadPoolExecutor(8) as pool:
            assert list(pool.map(read, range(1, 65))) == [b"cdab"] * 64
        assert sorted(calls) == [(0, 4), (4, 4)]
