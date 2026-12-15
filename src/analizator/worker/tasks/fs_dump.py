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


CONTROL = (1 << 48) - 1  # Stat on this file index = "next read request" (T-070 serve mode)
LEN_BITS = 20  # request = offset << LEN_BITS | length; offsets below 8 TiB


def run_serve(ch: Channel, image: Any, size: int) -> None:
    """Serve reads of the decoded window until the parent answers None (T-070 `expose`)."""
    while (cmd := ch.stat(CONTROL)) is not None:
        off, n = cmd >> LEN_BITS, cmd & ((1 << LEN_BITS) - 1)
        if not 0 < n <= CHUNK or off >= size:
            raise ValueError(f"bad serve request {off}+{n}")
        data = bytes(image.read_at(off, min(n, size - off)))
        ch.artifact(Artifact(META_MODULE, KIND, "/", None, {"offset": off, "b64": base64.b64encode(data).decode()}))
