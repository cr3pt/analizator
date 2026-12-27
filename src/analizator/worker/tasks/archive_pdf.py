"""Inspect a ZIP or plain TAR over read-only IPC; no archive files are written."""
import io
from typing import Any, BinaryIO

from analizator import __version__
from analizator.unpack.pdf_inspect import FORMATS, MAX_ARCHIVE, inspect, validate_selection
from analizator.worker.client import Channel, RemoteImage
from analizator.worker.tasks.unpack import _RemoteFile


def validate(params: Any) -> dict[str, Any]:
    if (type(params) is not dict or set(params) - {"hash_only"} != {"format", "size", "list_only", "selected"}
            or params["format"] not in FORMATS or type(params["size"]) is not int
            or not 0 < params["size"] <= MAX_ARCHIVE):
        raise ValueError("invalid archive PDF inspection options")
    validate_selection(params["list_only"], params["selected"])
    if "hash_only" in params and (params["hash_only"] is not True or params["list_only"] or len(params["selected"]) != 1):
        raise ValueError("archive hashing requires precisely one entry")
    return params


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.archive_pdf", __version__)
    try:
        with io.BufferedReader(_RemoteFile(RemoteImage(ch, p["size"]), p["size"]), 128 << 10) as fh:
            inspect(fh, p["format"], p["list_only"], p["selected"], ch.artifact, hash_only=p.get("hash_only", False))
    except Exception as exc:  # noqa: BLE001 - contain untrusted archive parsing and report failure
        ch.error(f"archive inspection failed ({type(exc).__name__}): {str(exc)[:240]}")
        ch.done()
        return 1
    ch.done()
    return 0
