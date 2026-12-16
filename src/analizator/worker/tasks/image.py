# FILE: src/analizator/worker/tasks/image.py
"""Whole-image task in the sandboxed worker (T-037c): decode a container served file by file.

Ops (params: {"op": ..., "container": <kind>}; kind "raw" adds "size" and "sector": the parent then
serves the image bytes themselves, so only the partition table is parsed here):
- info: one "image_info" artifact: decoded size, sector size, partition table
- hash: one "image_digests" artifact: MD5/SHA-1/SHA-256 of the decoded media
"""
from dataclasses import asdict
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.client import Channel, RemoteImage
from analizator.worker.container import KINDS, open_container

META_MODULE = "worker.image"
OPS = frozenset({"info", "hash"})


def validate(params: Any) -> dict[str, Any]:
    raw = isinstance(params, dict) and params.get("container") == "raw"
    keys = {"op", "container", "size", "sector"} if raw else {"op", "container"}
    if isinstance(params, dict) and params.get("op") == "hash" and params.get("progress") is True:
        keys.add("progress")
    if not isinstance(params, dict) or set(params) != keys:
        raise ValueError(f"params must be {sorted(keys)}")
    if params["op"] not in OPS or not (raw or params["container"] in KINDS):
        raise ValueError(f"bad op or container kind: {params['op']!r}, {params['container']!r}")
    if raw and (params["op"] != "info" or any(type(params[k]) is not int or params[k] <= 0
                                               for k in ("size", "sector"))):
        raise ValueError("raw: only info, with positive size and sector")
    return params


def run(ch: Channel, p: dict[str, Any], secret: str | None = None) -> None:
    raw = p["container"] == "raw"
    img = RemoteImage(ch, p["size"], p["sector"]) if raw else open_container(ch, p["container"], secret)
    info = img.info()
    if p["op"] == "info":
        from analizator.partitions import scan

        table = scan(img)
        ch.artifact(Artifact(META_MODULE, "image_info", "/", None, {
            "size": info.size, "sector_size": info.sector_size, "scheme": table.scheme,
            "warnings": list(table.warnings)[:64], "partitions": [asdict(x) for x in table.partitions][:1024],
            "stored_hashes": dict(getattr(img, "stored_hashes", dict)()),
            "acquired": str(getattr(img, "acquired", str)())}))
    else:
        from analizator.hashing import hash_image

        def report(done: int) -> None:
            ch.artifact(Artifact(META_MODULE, "hash_progress", "/", None, {"done": done}))

        d = hash_image(img, progress=report if p.get("progress") else None)
        ch.artifact(Artifact(META_MODULE, "image_digests", "/", None, asdict(d)))


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    from analizator.unlock import take_from_env

    secret = take_from_env()  # out of os.environ before any evidence is parsed (encrypted DMG password)
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.image", __version__)
    try:
        run(ch, p, secret)
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        ch.error(f"image task failed: {type(exc).__name__}: {exc}")
        ch.done()
        return 1
    ch.done()
    return 0
