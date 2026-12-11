import base64

import pytest

from analizator.contracts.types import Artifact, FileEntry
from analizator.ipc.messages import (
    MAX_ARTIFACT_JSON,
    MAX_ATTACK_ITEMS,
    MAX_READ,
    PARENT_TO_WORKER,
    PROTOCOL_VERSION,
    WORKER_TO_PARENT,
    ArtifactMsg,
    Done,
    EntryMsg,
    ErrorMsg,
    Hello,
    ProtocolError,
    ReadRequest,
    ReadResult,
    decode,
    encode,
)

ART = Artifact("detect.x", "k", "/a/b", 5, {"severity": "high", "n": [1, {"z": None}]}, ("T1543.001",))


@pytest.mark.parametrize("msg,allowed", [
    (Hello("detect.launchd", "1"), WORKER_TO_PARENT),
    (ReadRequest(7, 4096, 512), WORKER_TO_PARENT),
    (ErrorMsg(None, "boom"), WORKER_TO_PARENT),
    (ErrorMsg(3, "bad read"), PARENT_TO_WORKER),
    (ArtifactMsg(ART), WORKER_TO_PARENT),
    (ArtifactMsg(Artifact("m", "k", "/p")), WORKER_TO_PARENT),
    (Done(12), WORKER_TO_PARENT),
    (EntryMsg(FileEntry("/a/\u017c", 2**40, "file", 7, False, 1, None, -5, 2**62)), WORKER_TO_PARENT),
    (EntryMsg(FileEntry("/d", 0, "dir", 0)), WORKER_TO_PARENT),
    (ReadResult(7, bytes(range(256))), PARENT_TO_WORKER),
    (ReadResult(8, b""), PARENT_TO_WORKER),
])
def test_roundtrip(msg, allowed):
    wire = encode(msg)
    assert wire["v"] == PROTOCOL_VERSION
    assert decode(wire, allowed) == msg


def test_direction_is_enforced_both_ways():
    with pytest.raises(ProtocolError, match="not allowed"):
        decode(encode(ReadResult(1, b"x")), WORKER_TO_PARENT)
    with pytest.raises(ProtocolError, match="not allowed"):
        decode(encode(ReadRequest(1, 0, 1)), PARENT_TO_WORKER)
    with pytest.raises(ProtocolError, match="not allowed"):
        decode(encode(Done()), PARENT_TO_WORKER)


@pytest.mark.parametrize("v", [0, 2, "1", None, 1.0, True])
def test_wrong_version_rejected(v):
    wire = encode(ReadRequest(1, 0, 1))
    wire["v"] = v
    with pytest.raises(ProtocolError, match="version"):
        decode(wire, WORKER_TO_PARENT)


def test_missing_version_and_unknown_type():
    with pytest.raises(ProtocolError):
        decode({"type": "done", "count": 0}, WORKER_TO_PARENT)
    for t in ("nope", None, 5, ["done"]):
        with pytest.raises(ProtocolError, match="not allowed"):
            decode({"v": 1, "type": t}, WORKER_TO_PARENT)


@pytest.mark.parametrize("field,value", [
    ("id", -1), ("id", True), ("id", 1.5), ("id", "1"), ("id", 2**53),
    ("offset", -1), ("offset", None), ("length", -1), ("length", MAX_READ + 1), ("length", False),
])
def test_read_request_fields_are_strict(field, value):
    wire = encode(ReadRequest(1, 0, 1))
    wire[field] = value
    with pytest.raises(ProtocolError):
        decode(wire, WORKER_TO_PARENT)


def test_read_request_limits_are_inclusive():
    assert decode(encode(ReadRequest(0, 0, MAX_READ)), WORKER_TO_PARENT).length == MAX_READ
    assert decode(encode(ReadRequest(2**53 - 1, 2**53 - 1, 0)), WORKER_TO_PARENT).length == 0


def test_extra_and_missing_fields_rejected():
    wire = encode(ReadRequest(1, 0, 1))
    with pytest.raises(ProtocolError, match="unexpected fields"):
        decode({**wire, "path": "/etc/passwd"}, WORKER_TO_PARENT)
    del wire["offset"]
    with pytest.raises(ProtocolError, match="unexpected fields"):
        decode(wire, WORKER_TO_PARENT)


@pytest.mark.parametrize("data", [123, None, "!!!!", "QQ", "QUJD\n", "QUJD ", "\u017c", "A" * (MAX_READ * 2)])
def test_read_result_data_must_be_strict_base64(data):
    wire = encode(ReadResult(1, b"x"))
    wire["data"] = data
    with pytest.raises(ProtocolError):
        decode(wire, PARENT_TO_WORKER)


def test_read_result_size_limit():
    ok = base64.b64encode(b"x" * MAX_READ).decode()
    assert len(decode({"v": 1, "type": "read_result", "id": 1, "data": ok}, PARENT_TO_WORKER).data) == MAX_READ
    big = base64.b64encode(b"x" * (MAX_READ + 1)).decode()
    with pytest.raises(ProtocolError):
        decode({"v": 1, "type": "read_result", "id": 1, "data": big}, PARENT_TO_WORKER)


def test_strings_are_bounded_and_typed():
    with pytest.raises(ProtocolError):
        decode(encode(Hello("x" * 5000, "1")), WORKER_TO_PARENT)
    wire = encode(Hello("m", "1"))
    wire["module"] = 5
    with pytest.raises(ProtocolError):
        decode(wire, WORKER_TO_PARENT)


@pytest.mark.parametrize("patch", [
    {"data": []}, {"data": "x"}, {"attack": {}}, {"attack": [1]}, {"timestamp_ns": "5"},
    {"timestamp_ns": 2**63}, {"timestamp_ns": 1.5}, {"timestamp_ns": True}, {"kind": None},
])
def test_artifact_fields_are_validated(patch):
    wire = {**encode(ArtifactMsg(ART)), **patch}
    with pytest.raises(ProtocolError):
        decode(wire, WORKER_TO_PARENT)


def test_artifact_data_size_limit():
    # The limit is on the SERIALIZED characters of data (json.dumps with
    # separators=(",", ":") and ensure_ascii=False). {"v": "..."} adds an 8-
    # character envelope, so a value of MAX-8 characters serializes to exactly
    # MAX characters and must be accepted; one more character must be rejected.
    at_boundary = "x" * (MAX_ARTIFACT_JSON - 8)
    ok = decode({**encode(ArtifactMsg(ART)), "data": {"v": at_boundary}}, WORKER_TO_PARENT)
    assert len(ok.artifact.data["v"]) == MAX_ARTIFACT_JSON - 8
    with pytest.raises(ProtocolError, match="serialized characters"):
        decode({**encode(ArtifactMsg(ART)), "data": {"v": at_boundary + "x"}}, WORKER_TO_PARENT)


def test_artifact_data_size_limit_rejects_oversized():
    with pytest.raises(ProtocolError, match="serialized characters"):
        decode({**encode(ArtifactMsg(ART)), "data": {"v": "x" * (MAX_ARTIFACT_JSON + 1)}}, WORKER_TO_PARENT)


def test_attack_list_is_bounded():
    at = tuple(f"T{i}" for i in range(MAX_ATTACK_ITEMS))
    assert decode(encode(ArtifactMsg(Artifact("m", "k", "/p", attack=at))), WORKER_TO_PARENT).artifact.attack == at
    with pytest.raises(ProtocolError, match="more than"):
        decode(encode(ArtifactMsg(Artifact("m", "k", "/p", attack=at + ("T99",)))), WORKER_TO_PARENT)


def test_negative_timestamp_allowed_and_error_id_may_be_null():
    msg = ArtifactMsg(Artifact("m", "k", "/p", -5))
    assert decode(encode(msg), WORKER_TO_PARENT) == msg
    assert decode({"v": 1, "type": "error", "id": None, "message": "m"}, WORKER_TO_PARENT).id is None


def test_encode_rejects_foreign_objects():
    with pytest.raises(ProtocolError, match="cannot encode"):
        encode("hello")


ENTRY = encode(EntryMsg(FileEntry("/a", 1, "file", 3)))


@pytest.mark.parametrize("patch", [
    {"kind": "socket"}, {"allocated": 1}, {"size": -1}, {"inode": True}, {"path": "x" * 5000},
    {"mtime_ns": 1.5}, {"extra": 1},
])
def test_entry_rejects_malformed_fields(patch):
    with pytest.raises(ProtocolError):
        decode({**ENTRY, **patch}, WORKER_TO_PARENT)


def test_entry_missing_field_and_wrong_direction():
    with pytest.raises(ProtocolError):
        decode({k: v for k, v in ENTRY.items() if k != "btime_ns"}, WORKER_TO_PARENT)
    with pytest.raises(ProtocolError):
        decode(ENTRY, PARENT_TO_WORKER)
