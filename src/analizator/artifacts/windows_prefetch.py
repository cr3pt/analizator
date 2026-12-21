"""Bounded Windows Prefetch header, execution history and MAM04 reader."""
from typing import Any

from analizator.artifacts.regf import timestamp
from analizator.artifacts.windows_links import Cursor

MAX_PF = 4 << 20
# SCCA version and file metrics offset -> first FILETIME, slot count, run counter.
_LAYOUTS = {(17, 152): (120, 1, 144), (23, 240): (128, 1, 152),
            (26, 304): (128, 8, 208), (30, 304): (128, 8, 208),
            (30, 296): (128, 8, 200), (31, 296): (128, 8, 200)}


def _table(lengths: bytes) -> dict[tuple[int, int], int]:
    """MS-XCA canonical Huffman codes, low nibble first."""
    symbols: list[list[int]] = [[] for _ in range(16)]
    for i, pair in enumerate(lengths):
        symbols[pair & 15].append(2 * i)
        symbols[pair >> 4].append(2 * i + 1)
    result = {}
    code = 0
    for width in range(1, 16):
        code *= 2
        for symbol in symbols[width]:
            result[width, code] = symbol
            code += 1
    if code != 1 << 15:
        raise ValueError("invalid XPRESS Huffman code lengths")
    return result


def _unpack(cur: Cursor, size: int) -> bytes:
    if not 84 <= size <= MAX_PF:
        raise ValueError("invalid Prefetch output size")
    out = bytearray()
    while len(out) < size:
        table = _table(cur.take(256))
        bits = cur.number(2) << 16 | cur.number(2)
        count = 32

        def read(n: int) -> int:
            nonlocal bits, count
            count -= n
            value = bits >> count
            bits &= (1 << count) - 1
            if count < 16:
                bits = (bits << 16) | cur.number(2)
                count += 16
            return value

        end = min(size, len(out) + 65536)
        while len(out) < end:
            code = 0
            for width in range(1, 16):
                code = (code << 1) | read(1)
                symbol = table.get((width, code))
                if symbol is not None:
                    break
            else:
                raise ValueError("invalid XPRESS symbol")
            if symbol < 256:
                out.append(symbol)
                continue
            shift, length = divmod(symbol - 256, 16)
            if length == 15:
                length += cur.number(1)
                if length == 270:
                    length = cur.number(2)
                    if length < 270:
                        raise ValueError("invalid XPRESS length")
            distance = (1 << shift) | read(shift)
            length += 3
            if distance > len(out) or length > size - len(out):
                raise ValueError("invalid XPRESS match")
            begin = len(out) - distance
            seed = out[begin:begin + min(length, distance)]
            out.extend((seed * ((length + distance - 1) // distance))[:length])
    return bytes(out)


def prefetch(data: bytes) -> dict[str, Any]:
    compressed = data.startswith(b"MAM\x04")
    if compressed:
        cur = Cursor(data, 4)
        data = _unpack(cur, cur.number())
    if len(data) < 88 or len(data) > MAX_PF or data[4:8] != b"SCCA":
        raise ValueError("invalid or unsupported Prefetch signature")

    def number(pos: int, n: int = 4) -> int:
        return int.from_bytes(data[pos:pos+n], "little")

    version, metrics = number(0), number(84)
    layout = _LAYOUTS.get((version, metrics))
    if not layout or not metrics <= len(data) or number(12) != len(data):
        raise ValueError("unsupported Prefetch layout or inconsistent file size")
    first, slots, counter = layout
    name = data[16:76].decode("utf-16-le", "replace").split("\0", 1)[0]
    if not name:
        raise ValueError("missing Prefetch executable name")
    times = [timestamp(number(first + i * 8, 8)) for i in range(slots)]
    return {"version": version, "compressed": compressed, "executable": name,
            "prefetch_hash": f"{number(76):08X}", "run_count": number(counter),
            "last_run_ns": times[0], "previous_runs_ns": [t for t in times[1:] if t is not None],
            "time_basis": "prefetch_last_run"}
