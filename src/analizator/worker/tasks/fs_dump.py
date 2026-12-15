# FILE: src/analizator/worker/tasks/fs_dump.py
"""Op "dump" of the fs task (T-065): stream the decoded (and, with a secret, decrypted) bytes of
the window to the parent, which hashes and writes them (`analizator convert`)."""
import base64
from typing import Any

from analizator.contracts.types import Artifact
from analizator.worker.client import Channel

META_MODULE = "worker.fs"
KIND = "image_chunk"
CHUNK = 512 << 10  # base64 of one chunk fits one IPC frame (1 MiB of serialized text)


def run_dump(ch: Channel, image: Any, size: int) -> None:
    off = 0
    while off < size:
        n = min(CHUNK, size - off)
        data = bytes(image.read_at(off, n))
        if len(data) != n:
            raise ValueError(f"short read at {off}: {len(data)} of {n} bytes")
        ch.artifact(Artifact(META_MODULE, KIND, "/", None, {"offset": off, "b64": base64.b64encode(data).decode()}))
        off += n
