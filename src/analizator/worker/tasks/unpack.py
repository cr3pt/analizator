# FILE: src/analizator/worker/tasks/unpack.py
"""Worker task "unpack" (T-048): decode an archive served by the parent and stream its members back.

params: {"format": <archive format>, "size": <archive bytes>}. The password (if any) arrives only
in the environment (unlock.SECRET_ENV). Messages: `worker.unpack/unpack_data` chunks
{seq, offset, b64, last[, size, mtime, error]} with source_path = member name ("" = the single
stream); `unpack_skip` {seq, reason} for members not unpacked.
"""
import base64
import io
import zlib
from typing import IO, Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.ipc.messages import MAX_READ
from analizator.unpack.members import FORMATS, UNSUPPORTED, Member, PasswordError, iter_members
from analizator.worker.client import Channel, RemoteImage

META_MODULE = "worker.unpack"
CHUNK = 512 << 10
MAX_MEMBERS = 1_000_000


def validate(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or set(params) != {"format", "size"}:
        raise ValueError("params must be {format, size}")
    if params["format"] not in (*FORMATS, *UNSUPPORTED) or type(params["size"]) is not int or params["size"] <= 0:
        raise ValueError("bad archive format or size")
    return params


class _RemoteFile(io.RawIOBase):
    """Seekable read-only view of the archive bytes served by the parent."""

    def __init__(self, img: RemoteImage, size: int) -> None:
        self._img, self._size, self._pos = img, size, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def readinto(self, buf: Any) -> int:
        view = memoryview(buf).cast("B")
        data = self._img.read_at(self._pos, min(len(view), MAX_READ, max(0, self._size - self._pos)))
        view[: len(data)] = data
        self._pos += len(data)
        return len(data)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self._size}[whence]
        if base + offset < 0:
            raise OSError("negative seek position")
        self._pos = base + offset
        return self._pos

    def tell(self) -> int:
        return self._pos


def _msg(kind: str, seq: int, name: str | None, **data: Any) -> Artifact:
    return Artifact(META_MODULE, kind, name or "", None, {"seq": seq, **data})


def _send(ch: Channel, seq: int, m: Member, stream: IO[bytes]) -> None:
    off, error = 0, None
    try:
        while data := stream.read(CHUNK):
            ch.artifact(_msg("unpack_data", seq, m.name, offset=off, last=False,
                             b64=base64.b64encode(data).decode("ascii")))
            off += len(data)
    except PasswordError:
        raise
    except (OSError, EOFError, ValueError, zlib.error, RuntimeError) as exc:
        if "password" in str(exc).lower():
            raise PasswordError("wrong-password", "the password does not open the archive") from exc
        error = f"read failed at {off}: {type(exc).__name__}: {exc}"[:300]
    if error is None and m.size is not None and off != m.size:
        error = f"short member: {off} of {m.size} bytes"
    ch.artifact(_msg("unpack_data", seq, m.name, offset=off, b64="", last=True, size=off,
                     mtime=m.mtime, error=error))


def run(ch: Channel, p: dict[str, Any], password: str | None) -> None:
    fh = io.BufferedReader(_RemoteFile(RemoteImage(ch, p["size"]), p["size"]), 1 << 20)
    seq = 0
    for m in iter_members(fh, p["format"], password):  # type: ignore[arg-type]
        seq += 1
        if seq > MAX_MEMBERS:
            raise ValueError(f"more than {MAX_MEMBERS} members")
        if m.stream is None:
            ch.artifact(_msg("unpack_skip", seq, m.name, reason=(m.skip or "not unpacked")[:300]))
            continue
        _send(ch, seq, m, m.stream)


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    from analizator.unlock import take_from_env

    password = take_from_env()  # out of os.environ before any archive byte is parsed
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.unpack", __version__)
    try:
        run(ch, p, password)
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        text = str(exc) if isinstance(exc, PasswordError) else f"unpack failed: {type(exc).__name__}: {exc}"
        ch.error(text)
        ch.done()
        return 1
    ch.done()
    return 0
