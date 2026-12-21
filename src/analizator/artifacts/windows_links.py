"""Read Shell Links and Jump List entries in memory, without resolving targets."""
import io
import re
import struct
from collections.abc import Iterator
from typing import Any

from analizator.artifacts.regf import timestamp

CLSID = bytes.fromhex("0114020000000000c000000000000046")
MAX_LINKS = 4096
MAX_LINK = 1 << 20


class Cursor:
    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos
        self.end = len(data)

    def take(self, n: int) -> bytes:
        start = self.pos
        if n < 0 or start + n > self.end:
            raise ValueError("truncated Windows activity data")
        self.pos += n
        return self.data[start:self.pos]

    def number(self, n: int = 4) -> int:
        return int.from_bytes(self.take(n), "little")


def _path(block: bytes, offset: int, wide: bool, header: int) -> str:
    if not header <= offset < len(block):
        raise ValueError("invalid LinkInfo string offset")
    step = 2 if wide else 1
    for end in range(offset, min(len(block), offset + 32768 * step), step):
        if block[end:end + step] == bytes(step):
            return block[offset:end].decode("utf-16-le" if wide else "cp1252", "replace")[:4096]
    raise ValueError("unterminated LinkInfo string")


def _info(block: bytes, result: dict[str, Any]) -> None:
    if len(block) < 28:
        raise ValueError("short LinkInfo")
    header, flags, _, local, network, suffix = struct.unpack_from("<6I", block, 4)
    if header > len(block) or (header != 28 and header < 36):
        raise ValueError("invalid LinkInfo header")
    uloc, usuffix = struct.unpack_from("<II", block, 28) if header >= 36 else (0, 0)
    if flags & 1:
        result["local_base_path"] = _path(block, uloc or local, bool(uloc), header)
    if flags & 2:
        if network < header or network + 20 > len(block):
            raise ValueError("invalid network link offset")
        size, _, name = struct.unpack_from("<III", block, network)
        minimum = 28 if name > 20 else 20
        if size < minimum or network + size > len(block):
            raise ValueError("invalid network link size")
        net = block[network:network + size]
        uname = struct.unpack_from("<I", net, 20)[0] if name > 20 else 0
        result["network_share"] = _path(net, uname or name, bool(uname), minimum)
    result["common_suffix"] = _path(block, usuffix or suffix, bool(usuffix), header)


def shell_link(cur: Cursor) -> dict[str, Any]:
    """MS-SHLLINK sections 2.1–2.5. Times and size describe the target."""
    start = cur.pos
    limit = cur.end
    cur.end = min(limit, start + MAX_LINK)
    if cur.number() != 76 or cur.take(16) != CLSID:
        raise ValueError("invalid Shell Link header")
    flags = cur.number()
    result: dict[str, Any] = {"flags": flags, "target_attributes": cur.number()}
    for field in ("created", "accessed", "modified"):
        result[f"target_{field}_ns"] = timestamp(cur.number(8))
    result["target_size_low32"] = cur.number()
    cur.take(20)
    if flags & 1:
        cur.take(cur.number(2))
    if flags & 2:
        size = cur.number()
        if size < 28:
            raise ValueError("invalid LinkInfo size")
        cur.pos -= 4
        _info(cur.take(size), result)
    wide = bool(flags & 128)
    result["string_encoding"] = "utf-16-le" if wide else "cp1252"
    for bit, field in enumerate(("description", "relative_path", "working_dir", "arguments", "icon"), 2):
        if flags & (1 << bit):
            raw = cur.take(cur.number(2) * (2 if wide else 1))
            text = raw.decode(result["string_encoding"], "replace").rstrip("\0")
            result[field] = text[:4096]
            if len(text) > 4096:
                result["strings_truncated"] = True
    for _ in range(128):
        size = cur.number()
        if size == 0:
            cur.end = limit
            return result
        if size < 8:
            raise ValueError("invalid ExtraData block")
        cur.take(size - 4)
    raise ValueError("Shell Link block limit")


def custom(data: bytes) -> Iterator[dict[str, Any]]:
    cur = Cursor(data)
    if cur.number() != 2:
        raise ValueError("unsupported custom destinations version")
    categories = cur.number()
    cur.take(4)
    if categories > 256:
        raise ValueError("Jump List category limit")
    remaining = MAX_LINKS
    for category in range(categories):
        kind = cur.number()
        label = ""
        if kind == 0:
            label = cur.take(cur.number(2) * 2).decode("utf-16-le", "replace")[:512]
        elif kind == 1:
            cur.take(4)
        elif kind != 2:
            raise ValueError("unknown Jump List category")
        count = 0 if kind == 1 else cur.number()
        if count > remaining:
            raise ValueError("Jump List link limit")
        remaining -= count
        for _ in range(count):
            if cur.take(16) != CLSID:
                raise ValueError("unsupported Jump List object")
            offset = cur.pos
            yield dict(shell_link(cur), offset=offset, category=category, category_type=kind, label=label)
        if cur.number() != 0xBABFFBAB:
            raise ValueError("invalid Jump List footer")


def automatic(data: bytes) -> Iterator[dict[str, Any]]:
    import olefile

    with olefile.OleFileIO(io.BytesIO(data), raise_defects=olefile.DEFECT_INCORRECT) as ole:
        if not ole.exists("DestList"):
            raise ValueError("missing DestList")
        remaining = 16 << 20
        count = 0
        for path in ole.listdir():
            if len(path) != 1 or not re.fullmatch("[0-9a-fA-F]{1,16}", path[0]):
                continue
            count += 1
            size = ole.get_size(path)
            if count > MAX_LINKS or not 0 < size <= min(MAX_LINK, remaining):
                raise ValueError("Jump List stream limit")
            remaining -= size
            with ole.openstream(path) as stream:
                raw = stream.read(size)
            if len(raw) != size:
                raise ValueError("short Jump List stream")
            yield dict(shell_link(Cursor(raw)), stream=path[0])
