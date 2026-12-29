"""One persistent sandboxed EWF handle. Only logical bytes leave the decoder."""
import base64
import struct
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.ipc.messages import MAX_FILE
from analizator.worker.client import Channel
from analizator.worker.container import open_container

TASK = "analizator.worker.tasks.ewf_ram"
COMMAND = struct.Struct(">QI")
PIECE = 512 << 10


def serve(ch: Channel, image: Any, size: int) -> None:
    if image.info().size != size:
        raise ValueError("logical EWF size changed")
    while raw := ch.read(0, COMMAND.size, MAX_FILE):
        start, length = COMMAND.unpack(raw)
        if not 0 < length <= 8 << 20 or start + length > size:
            raise ValueError("invalid EWF range")
        try:
            block = image.read_at(start, length)
            if len(block) != length:
                raise OSError("short EWF read")
        except OSError:
            ch.artifact(Artifact(TASK, "unreadable", "/", data={"offset": start}))
            continue
        for pos in range(0, length, PIECE):
            data = base64.b64encode(block[pos:pos + PIECE]).decode("ascii")
            ch.artifact(Artifact(TASK, "bytes", "/", data={"offset": start + pos, "bytes": data}))
        del block


def main(inp: BinaryIO, out: BinaryIO, params: dict[str, Any]) -> int:
    ch = Channel(inp, out)
    ch.hello(TASK, __version__)
    if params["container"] not in ("e01", "ex01"):
        raise ValueError("unsupported decoder")
    image = open_container(ch, params["container"])
    try:
        serve(ch, image, params["size"])
    finally:
        image.close()
    ch.done()
    return 0
