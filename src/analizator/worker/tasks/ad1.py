"""AD1 tree, stream digests and bounded preview requests. No evidence paths cross IPC."""

import base64
from dataclasses import asdict
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.hashing import CHUNK, hash_chunks
from analizator.ipc.messages import MAX_ID
from analizator.worker.client import Channel, RemoteImage

TASK = "analizator.worker.tasks.ad1"
MAX_PREVIEW = 512 << 10


class _Segment:
    """Clamp cache windows to EOF as required by EvidenceReadHandler."""

    name = "<AD1>"
    closed = False

    def __init__(self, ch: Channel, size: int):
        self.size = size
        self._source = RemoteImage(ch, size)

    def pread(self, n: int, offset: int) -> bytes:
        return self._source.read_at(offset, n)

    def close(self) -> None:
        self.closed = True
        self._source.close()


def validate(p: Any) -> None:
    if not isinstance(p, dict) or p.get("op") not in ("tree", "read", "hash", "ftk"):
        raise ValueError("invalid AD1 operation")
    keys = {"size"} if p["op"] != "read" else {"size", "key", "offset", "length"}
    if set(p) != keys | {"op"} or any(
        type(p[k]) is not int or not 0 <= p[k] <= MAX_ID for k in keys
    ):
        raise ValueError("invalid AD1 parameters")
    if not p["size"] or p.get("length", 0) > MAX_PREVIEW:
        raise ValueError("invalid AD1 size")


def main(inp: BinaryIO, out: BinaryIO, params: Any) -> int:
    from analizator.imageio.ad1 import AD1

    ch = Channel(inp, out)
    ch.hello(TASK, __version__)
    try:
        validate(params)
        image = AD1(_Segment(ch, params["size"]))
        if params["op"] == "tree":
            items = image.items
            for item in items:
                ch.artifact(
                    Artifact(
                        TASK,
                        "item",
                        "/",
                        None,
                        {
                            "key": item.key,
                            "parent": item.parent,
                            "name": item.name,
                            "kind": item.kind,
                            "size": item.size,
                        },
                    )
                )
            ch.artifact(Artifact(TASK, "total", "/", None, {"count": len(items)}))
        elif params["op"] == "ftk":
            md5, sha1 = image.ftk_logical_digests()
            ch.artifact(Artifact(TASK, "ftk_logical", "/", None, {"md5": md5, "sha1": sha1}))
        elif params["op"] == "hash":
            for item in image.items:
                if item.kind == 5:
                    continue
                digest = hash_chunks(
                    image.read_at(item.key, offset, min(CHUNK, item.size - offset))
                    for offset in range(0, item.size, CHUNK)
                )
                if digest.size != item.size:
                    raise OSError("short AD1 stream")
                ch.artifact(
                    Artifact(
                        TASK,
                        "digest",
                        "/",
                        None,
                        {
                            "key": item.key,
                            "parent": item.parent,
                            "name": item.name,
                            "kind": item.kind,
                            **asdict(digest),
                        },
                    )
                )
        else:
            raw = image.read_at(params["key"], params["offset"], params["length"])
            ch.artifact(
                Artifact(TASK, "data", "/", None, {"bytes": base64.b64encode(raw).decode("ascii")})
            )
    except (ValueError, KeyError, OSError) as exc:
        ch.error(f"AD1: {type(exc).__name__}")
        ch.done()
        return 1
    ch.done()
    return 0
