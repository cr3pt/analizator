"""Read logical EWF from worker-supplied blobs; paths in evidence are labels."""
import base64
from collections import OrderedDict
from dataclasses import asdict
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.hashing import hash_chunks
from analizator.imageio.logical_ewf import (
    MAX_DEPTH,
    MAX_ENTRIES,
    MAX_RANGE,
    describe,
    locate,
    open_logical,
    read,
    walk,
)
from analizator.ipc.messages import MAX_ID
from analizator.worker.client import Channel
from analizator.worker.container import _EwfBlob

TASK = "analizator.worker.tasks.logical_ewf"
MAX_SEGMENTS = 256


def validate(p: Any) -> None:
    if type(p) is not dict or p.get("op") not in ("tree", "read", "hash"):
        raise ValueError("invalid logical EWF operation")
    selecting = p["op"] != "tree"
    want = {"op", "segments"}
    if selecting:
        want |= {"entry"}
    if p["op"] == "read":
        want |= {"offset", "length"}
    if set(p) != want or (type(p["segments"]) is not int or not 1 <= p["segments"] <= MAX_SEGMENTS):
        raise ValueError("invalid logical EWF parameters")
    index = p.get("entry")
    if selecting and (type(index) is not list or not 1 <= len(index) <= MAX_DEPTH
                      or any(type(i) is not int or not 0 <= i < MAX_ENTRIES for i in index)):
        raise ValueError("invalid logical EWF entry ID")
    if p["op"] == "read" and (type(p["offset"]) is not int or not 0 <= p["offset"] <= MAX_ID
                               or type(p["length"]) is not int or not 0 <= p["length"] <= MAX_RANGE):
        raise ValueError("invalid logical EWF range")


def process(ch: Channel, params: dict[str, Any]) -> None:
    blobs = []
    pages: OrderedDict[tuple[int, int], bytes] = OrderedDict()
    for i in range(params["segments"]):
        size = ch.stat(i)
        if type(size) is not int or not 0 < size <= MAX_ID:
            raise OSError("missing logical EWF segment")
        blobs.append(_EwfBlob(ch, i, size, pages))

    def emit(kind: str, data: dict[str, Any]) -> None:
        ch.artifact(Artifact(TASK, kind, "/", None, data))

    with open_logical(blobs) as root:
        if params["op"] == "tree":
            count = 0
            for entry, _ in walk(root):
                emit("item", {**asdict(entry), "index": list(entry.index)})
                count += 1
            emit("total", {"count": count})
            return
        index = tuple(params["entry"])
        item = locate(root, index)
        entry = describe(item, index)
        if entry.storage not in ("stream", "empty_stream"):
            raise OSError("entry has no verified readable logical stream")
        if params["op"] == "read":
            data = read(item, params["offset"], params["length"])
            emit("data", {"data": base64.b64encode(data).decode("ascii")})
        else:
            digest = hash_chunks(read(item, offset, min(MAX_RANGE, entry.size - offset))
                                 for offset in range(0, entry.size, MAX_RANGE))
            if digest.size != entry.size:
                raise OSError("logical EWF stream changed")
            emit("digest", asdict(digest))


def main(inp: BinaryIO, out: BinaryIO, params: Any) -> int:
    ch = Channel(inp, out)
    ch.hello(TASK, __version__)
    try:
        validate(params)
        process(ch, params)
    except (ValueError, KeyError, OSError, RuntimeError) as exc:
        # Never pass libewf diagnostic strings containing evidence labels to the host log.
        ch.error(f"logical EWF: {type(exc).__name__}")
        ch.done()
        return 1
    ch.done()
    return 0
