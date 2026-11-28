import os
import subprocess
import sys
import textwrap

from analizator.ipc.frames import read_frame, write_frame
from analizator.ipc.messages import (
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
    write_frame(p.stdin, encode(ReadResult(req.id, b"ABCD")))
    done = decode(read_frame(p.stdout), WORKER_TO_PARENT)
    p.stdin.close()
    assert p.wait(timeout=10) == 0 and done.count == 4 and read_frame(p.stdout) is None
    p.stdout.close()
