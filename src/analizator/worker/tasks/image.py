# FILE: src/analizator/worker/tasks/image.py
"""Whole-image task in the sandboxed worker (T-037c): decode a container served file by file.

Ops (params: {"op": ..., "container": <kind>}):
- info: one "image_info" artifact: decoded size, sector size, partition table
- hash: one "image_digests" artifact: MD5/SHA-1/SHA-256 of the decoded media
"""
from dataclasses import asdict
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.client import Channel
from analizator.worker.container import KINDS, open_container

META_MODULE = "worker.image"
OPS = frozenset({"info", "hash"})


def validate(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or set(params) != {"op", "container"}:
        raise ValueError("params must be {op, container}")
    if params["op"] not in OPS or params["container"] not in KINDS:
        raise ValueError(f"bad op or container kind: {params['op']!r}, {params['container']!r}")
    return params


def run(ch: Channel, p: dict[str, Any]) -> None:
    img = open_container(ch, p["container"])
    info = img.info()
    if p["op"] == "info":
        from analizator.partitions import scan

        table = scan(img)
        ch.artifact(Artifact(META_MODULE, "image_info", "/", None, {
            "size": info.size, "sector_size": info.sector_size, "scheme": table.scheme,
            "warnings": list(table.warnings)[:64], "partitions": [asdict(x) for x in table.partitions][:1024],
            "stored_hashes": dict(getattr(img, "stored_hashes", dict)())}))
    else:
        from analizator.hashing import hash_image

        d = hash_image(img)
        ch.artifact(Artifact(META_MODULE, "image_digests", "/", None, asdict(d)))


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.image", __version__)
    try:
        run(ch, p)
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        ch.error(f"image task failed: {type(exc).__name__}: {exc}")
        ch.done()
        return 1
    ch.done()
    return 0
