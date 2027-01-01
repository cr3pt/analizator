import io
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from analizator.ipc.frames import FrameError, read_frame, read_reply, write_frame, write_read_result
from analizator.ipc.messages import (
    MAX_ID,
    MAX_READ,
    PARENT_TO_WORKER,
    WORKER_TO_PARENT,
    Hello,
    ProtocolError,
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


def test_channel_reads_public_and_synthetic_frames_without_json(monkeypatch):
    from analizator.worker.client import Channel

    def unexpected(*args, **kwargs):
        pytest.fail("canonical response reached the JSON parser")

    stream = io.BytesIO()
    samples = [(Path(__file__).parent / "data/ext2.E01").read_bytes(), bytes(range(256)) * 4096, b""]
    for ident, data in enumerate(samples, 1):
        write_read_result(stream, ReadResult(ident, data))
    stream.seek(0)
    channel = Channel(stream, io.BytesIO())
    monkeypatch.setattr("analizator.ipc.frames.json.loads", unexpected)
    for data in samples:
        assert channel.read(0, len(data)) == data
    assert read_reply(stream, 4) is None


def _wire(payload):
    return io.BytesIO(len(payload).to_bytes(4, "big") + payload)


@pytest.mark.parametrize("data", [
    b'"', b'AA==","data":"AA==', b'AA==","extra":"', b'AA==!', b'AA', b'\xff', b'AA==\n',
    b'A' * ((MAX_READ // 3 + 1) * 4), b'A' * ((MAX_READ // 3 + 2) * 4),
], ids=["quote", "duplicate", "extra", "alphabet", "padding", "utf8", "newline", "decoded", "encoded"])
def test_invalid_read_reply_preserves_protocol_errors(data):
    payload = b'{"v":1,"type":"read_result","id":1,"data":"' + data + b'"}'
    with pytest.raises((FrameError, ProtocolError)) as original:
        decode(read_frame(_wire(payload)), PARENT_TO_WORKER)
    with pytest.raises(type(original.value)) as current:
        read_reply(_wire(payload), 1)
    assert str(original.value) == str(current.value)


def test_reply_fallback_and_channel_guards():
    from analizator.worker.client import Channel, RemoteReadError

    payload = br'{"v":1,"type":"read_result","id":1,"data":"\/w=="}'
    assert read_reply(_wire(payload), 1) == ReadResult(1, b"\xff")
    with pytest.raises(ProtocolError):
        read_reply(_wire(payload.replace(b'"v":1', b'"v":2')), 1)
    for ident, length in [(2, 1), (1, 0)]:
        stream = io.BytesIO()
        write_read_result(stream, ReadResult(ident, b"x"))
        with pytest.raises(RemoteReadError):
            Channel(io.BytesIO(stream.getvalue()), io.BytesIO()).read(0, length)
        with pytest.raises(FrameError):
            read_reply(io.BytesIO(stream.getvalue()[:-1]), ident)
    with pytest.raises(FrameError):
        read_reply(io.BytesIO(b"\x80\x00\x00\x01x"), 1)
