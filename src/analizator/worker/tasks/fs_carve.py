# FILE: src/analizator/worker/tasks/fs_carve.py
"""Worker op "carve" (T-033b): signature carving over unallocated space or the whole partition."""
from typing import Any

from analizator.contracts.types import Artifact
from analizator.worker.client import Channel, RemoteImage

META_MODULE = "worker.fs"


def run_carve(ch: Channel, image: RemoteImage | Any, p: dict[str, Any], fs: Any) -> None:
    from analizator.carve import carve_messages

    errors: list[str] = []
    query = p.get("query", "")
    if query and getattr(fs, "fs_type", None) != "ntfs":
        raise ValueError("carve text requires NTFS with a verifiable allocation bitmap")
    if fs is None:
        ch.artifact(Artifact(META_MODULE, "fs_info", "/", None, {"fs_type": "raw"}))
        ranges = [(0, p["size"])]
    elif hasattr(fs, "deleted_size"):  # pytsk3 backend
        from analizator.fs.tsk_alloc import unallocated_ranges

        ranges = unallocated_ranges(fs, limit=p["size"])
    else:
        raise ValueError(f"unallocated space is not known for {fs.fs_type}; carve with scope 'all'")
    if query:
        from analizator.carve_text import text_messages

        messages = text_messages(image.read_at, ranges, query, p["max_hits"], errors)
    else:
        messages = carve_messages(image.read_at, ranges, p["types"], errors)
    for a in messages:
        ch.artifact(a)
    for msg in dict.fromkeys([*errors, *getattr(fs, "errors", [])]):
        ch.error(msg)
