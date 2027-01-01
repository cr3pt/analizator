import io
import os
import subprocess
import sys
import textwrap

import pytest

from analizator.ipc.frames import FrameError, read_frame, write_frame, write_read_result
from analizator.ipc.messages import (
    MAX_ID,
    MAX_READ,
    PARENT_TO_WORKER,
    WORKER_TO_PARENT,
    Hello,
    ReadRequest,
    ReadResult,
    decode,
    encode,
)


def test_real_pipe_roundtrip_with_a_subprocess_worker():
    worker = textwrap.dedent("""
        import sys
        from analizator.ipc.frames import read_frame, write_frame
        from analizator.ipc.messages import *
        out, inp = sys.stdout.buffer, sys.stdin.buffer
        write_frame(out, encode(Hello("echo", "1")))
        write_frame(out, encode(ReadRequest(1, 10, 4)))
        reply = decode(read_frame(inp), PARENT_TO_WORKER)
        write_frame(out, encode(Done(len(reply.data))))
    """)
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    p = subprocess.Popen([sys.executable, "-c", worker], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    hello = decode(read_frame(p.stdout), WORKER_TO_PARENT)
    req = decode(read_frame(p.stdout), WORKER_TO_PARENT)
    assert hello == Hello("echo", "1") and req == ReadRequest(1, 10, 4)
    write_read_result(p.stdin, ReadResult(req.id, b"ABCD"))
    done = decode(read_frame(p.stdout), WORKER_TO_PARENT)
    p.stdin.close()
    assert p.wait(timeout=10) == 0 and done.count == 4 and read_frame(p.stdout) is None
    p.stdout.close()


@pytest.mark.parametrize("size", [0, 1, 2, 3, 65535, MAX_READ])
def test_read_result_wire_compatibility(size):
    data = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
    actual, reference = io.BytesIO(), io.BytesIO()
    for ident in (0, MAX_ID):
        reply = ReadResult(ident, data)
        write_read_result(actual, reply)
        write_frame(reference, encode(reply))
    assert actual.getvalue() == reference.getvalue()
    actual.seek(0)
    for ident in (0, MAX_ID):
        assert decode(read_frame(actual), PARENT_TO_WORKER) == ReadResult(ident, data)
    assert read_frame(actual) is None


@pytest.mark.parametrize("ident,size", [(-1, 0), (True, 1), (MAX_ID + 1, 0), (1, MAX_READ + 1)])
def test_invalid_read_result_writes_nothing(ident, size):
    out = io.BytesIO()
    with pytest.raises(FrameError):
        write_read_result(out, ReadResult(ident, bytes(size)))
    assert not out.getvalue()
