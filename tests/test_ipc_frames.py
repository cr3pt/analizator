import io
import json
import struct

import pytest

from analizator.ipc.frames import MAX_FRAME, FrameError, read_frame, write_frame


def frame(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


class Trickle(io.BytesIO):
    """Returns at most one byte per read: exercises short reads."""

    def read(self, n=-1):
        return super().read(1 if n and n > 0 else n)


def test_roundtrip_several_frames_then_clean_eof():
    buf = io.BytesIO()
    write_frame(buf, {"a": 1})
    write_frame(buf, {"b": "zolw \u017c"})
    buf.seek(0)
    assert read_frame(buf) == {"a": 1}
    assert read_frame(buf) == {"b": "zolw \u017c"}
    assert read_frame(buf) is None


def test_short_reads_are_reassembled():
    buf = io.BytesIO()
    write_frame(buf, {"k": "v" * 1000})
    assert read_frame(Trickle(buf.getvalue())) == {"k": "v" * 1000}


@pytest.mark.parametrize("raw", [b"\x00", b"\x00\x00\x00", frame(b'{"a":1}')[:-1], struct.pack(">I", 10) + b"{}"])
def test_truncated_input_is_an_error(raw):
    with pytest.raises(FrameError, match="truncated"):
        read_frame(io.BytesIO(raw))


def test_zero_length_and_oversized_rejected_before_reading_payload():
    with pytest.raises(FrameError, match="outside"):
        read_frame(io.BytesIO(struct.pack(">I", 0)))
    huge = io.BytesIO(struct.pack(">I", MAX_FRAME + 1))
    with pytest.raises(FrameError, match="outside"):
        read_frame(huge)
    assert huge.tell() == 4
    with pytest.raises(FrameError, match="outside"):
        read_frame(io.BytesIO(struct.pack(">I", 0xFFFFFFFF)))


def test_custom_limit_applies():
    with pytest.raises(FrameError, match="outside"):
        read_frame(io.BytesIO(frame(b'{"a":"' + b"x" * 100 + b'"}')), max_frame=50)


@pytest.mark.parametrize("payload", [
    b"\xff\xfe", b"{not json}", b"[1,2]", b'"str"', b"123", b"null",
    b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}', b'{"a":1,"a":2}',
])
def test_bad_payloads_are_frame_errors(payload):
    with pytest.raises(FrameError):
        read_frame(io.BytesIO(frame(payload)))


def test_deep_nesting_does_not_crash_the_parent():
    payload = b'{"a":' + b"[" * 200_000 + b"]" * 200_000 + b"}"
    with pytest.raises(FrameError, match="invalid JSON"):
        read_frame(io.BytesIO(frame(payload)))


def test_enormous_integer_is_rejected():
    payload = b'{"a":' + b"9" * 50_000 + b"}"
    with pytest.raises(FrameError):
        read_frame(io.BytesIO(frame(payload)))


def test_write_refuses_oversized_and_nan():
    with pytest.raises(FrameError, match="exceeds limit"):
        write_frame(io.BytesIO(), {"a": "x" * 200}, max_frame=100)
    with pytest.raises(ValueError):
        write_frame(io.BytesIO(), {"a": float("nan")})


def test_wire_format_is_big_endian_length_then_compact_json():
    buf = io.BytesIO()
    write_frame(buf, {"a": 1})
    assert buf.getvalue() == b"\x00\x00\x00\x07" + b'{"a":1}'
    assert json.loads(buf.getvalue()[4:]) == {"a": 1}
