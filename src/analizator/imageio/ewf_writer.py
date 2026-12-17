# FILE: src/analizator/imageio/ewf_writer.py
"""Pure-Python EWF-E01 writer (T-013b), layout per the libyal EWF specification (FTK/EnCase 6 style).

libewf-python wheels are built without zlib and cannot write, so segments are produced here and
validated by reading them back with libewf. Per segment: file header, [header x2, volume] (first
only), data (later ones), then groups of sectors/table/table2, and "next" or, in the last one,
[error2], hash, digest, done. All offsets are < 2 GiB per segment (31-bit table entries).
"""
import os
import struct
import time
import uuid
import zlib
from dataclasses import dataclass, field
from typing import BinaryIO

from analizator.private_output import private_opener

SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
DESCRIPTOR = 76
SECTORS_PER_CHUNK = 64
MAX_TABLE = 16375
MAX_SEGMENT = (1 << 31) - (64 << 20)
DEFAULT_SEGMENT = 1500 << 20


def adler(data: bytes) -> bytes:
    return struct.pack("<I", zlib.adler32(data))


def descriptor(kind: str, offset: int, size: int, next_off: int | None = None) -> bytes:
    """next_off defaults to the end of this section; 'next'/'done' point to themselves."""
    head = kind.encode().ljust(16, b"\0") + struct.pack("<QQ", offset + size if next_off is None else next_off, size)
    head += bytes(40)
    return head + adler(head)


def segment_name(base: str, n: int) -> str:
    """base ends with .E01; n=1 -> .E01 ... .E99, then .EAA ... .ZZZ (as libewf)."""
    stem = base[:-4]
    if n < 100:
        return f"{stem}.E{n:02d}"
    v = 4 * 676 + n - 100  # "EAA" is letter index (4, 0, 0)
    if v >= 26**3:
        raise ValueError("too many segment files")
    return stem + "." + "".join(chr(ord("A") + d) for d in (v // 676, v // 26 % 26, v % 26))


@dataclass(slots=True)
class EwfMeta:
    case_number: str = ""
    evidence_number: str = ""
    description: str = ""
    examiner: str = ""
    notes: str = ""
    version: str = ""
    platform: str = ""
    acquired_s: int = field(default_factory=lambda: int(time.time()))


def header_text(m: EwfMeta) -> bytes:
    def clean(s: str) -> str:
        return "".join(" " if c in "\t\r\n" else c for c in s)[:2999]

    stamp = time.strftime("%Y %m %d %H %M %S", time.gmtime(m.acquired_s))
    stamp = " ".join(str(int(x)) for x in stamp.split())
    vals = [m.case_number, m.evidence_number, m.description, m.examiner, m.notes, m.version[:11],
            m.platform[:23], stamp, stamp, "0", "f"]
    text = "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\tr\n" + "\t".join(clean(v) for v in vals) + "\n\n"
    return text.encode("ascii", "replace")


class EwfWriter:
    """Streaming writer: write() takes media data in any sizes; finish() writes the trailer."""

    def __init__(self, path: str, media_size: int, sector: int = 512, meta: EwfMeta | None = None,
                 segment_size: int = DEFAULT_SEGMENT, physical: bool = False, level: int = 1) -> None:
        if not path.upper().endswith(".E01"):
            raise ValueError("EWF output must end with .E01")
        if not 1 << 20 <= segment_size <= MAX_SEGMENT:
            raise ValueError("segment size must be 1 MiB .. 2 GiB - 64 MiB")
        self.path, self.size, self.sector, self.level = path, media_size, sector, level
        self.chunk = sector * SECTORS_PER_CHUNK
        self.meta, self.segment_size = meta or EwfMeta(), segment_size
        self.guid = uuid.uuid4().bytes
        self.physical = physical
        self.segments: list[str] = []
        self.buf = bytearray()
        self.fh: BinaryIO | None = None
        self.group: list[int] = []  # table entries of the open sectors section
        self.sectors_off = 0
        self._open_segment()

    def _volume(self) -> bytes:
        chunks = (self.size + self.chunk - 1) // self.chunk
        data = bytearray(1052)
        struct.pack_into("<BxxxIIIQ", data, 0, 1, chunks, SECTORS_PER_CHUNK,
                         self.sector, (self.size + self.sector - 1) // self.sector)
        data[36] = 0x03 if self.physical else 0x01  # image file (+ physical device)
        data[52] = self.level and 1
        struct.pack_into("<I", data, 56, SECTORS_PER_CHUNK)
        data[64:80] = self.guid
        data[1048:1052] = adler(bytes(data[:1048]))
        return bytes(data)

    def _section(self, kind: str, data: bytes) -> None:
        assert self.fh is not None
        off = self.fh.tell()
        self.fh.write(descriptor(kind, off, DESCRIPTOR + len(data)) + data)

    def _open_segment(self) -> None:
        name = segment_name(self.path, len(self.segments) + 1)
        self.fh = open(name, "xb", opener=private_opener)
        self.segments.append(name)
        self.fh.write(SIGNATURE + struct.pack("<BHH", 1, len(self.segments), 0))
        if len(self.segments) == 1:
            hdr = zlib.compress(header_text(self.meta), 9)
            self._section("header", hdr)
            self._section("header", hdr)
            self._section("volume", self._volume())
        else:
            self._section("data", self._volume())

    def _start_group(self) -> None:
        assert self.fh is not None
        self.sectors_off = self.fh.tell()
        self.fh.write(bytes(DESCRIPTOR))  # patched in _end_group
        self.group = []

    def _end_group(self) -> None:
        assert self.fh is not None
        end = self.fh.tell()
        self.fh.seek(self.sectors_off)
        self.fh.write(descriptor("sectors", self.sectors_off, end - self.sectors_off))
        self.fh.seek(end)
        head = struct.pack("<I4xQ4x", len(self.group), 0)
        entries = b"".join(struct.pack("<I", e) for e in self.group)
        table = head + adler(head) + entries + adler(entries)
        self._section("table", table)
        self._section("table2", table)
        self.group = []

    def _put_chunk(self, data: bytes) -> None:
        assert self.fh is not None
        packed = zlib.compress(data, self.level) if self.level else b""
        compressed = bool(packed) and len(packed) < len(data)
        blob = packed if compressed else data + adler(data)
        reserve = 2 * (DESCRIPTOR + 24 + 4 * (len(self.group) + 2)) + 4 * DESCRIPTOR + 2048 + 520 + 8 * 4096
        if self.group and (len(self.group) >= MAX_TABLE or self.fh.tell() + len(blob) + reserve > self.segment_size):
            self._end_group()
            if self.fh.tell() + len(blob) + reserve > self.segment_size:
                nxt = self.fh.tell()
                self.fh.write(descriptor("next", nxt, 0, nxt))
                self.fh.close()
                self._open_segment()
        if not self.group:
            self._start_group()
        self.group.append(self.fh.tell() | (0x80000000 if compressed else 0))
        self.fh.write(blob)

    def write(self, data: bytes) -> None:
        self.buf += data
        while len(self.buf) >= self.chunk:
            self._put_chunk(bytes(self.buf[: self.chunk]))
            del self.buf[: self.chunk]

    def finish(self, md5: str, sha1: str, bad_sectors: list[int] | None = None) -> list[str]:
        assert self.fh is not None
        if self.buf:
            self._put_chunk(bytes(self.buf))
            self.buf.clear()
        if self.group:
            self._end_group()
        runs = _runs(bad_sectors or [])
        if runs:
            head = struct.pack("<I", len(runs)) + bytes(512)
            entries = b"".join(struct.pack("<II", s, n) for s, n in runs)
            self._section("error2", head + adler(head) + entries + adler(entries))
        h = bytes.fromhex(md5) + bytes(16)
        self._section("hash", h + adler(h))
        d = bytes.fromhex(md5) + bytes.fromhex(sha1) + bytes(40)
        self._section("digest", d + adler(d))
        done = self.fh.tell()
        self.fh.write(descriptor("done", done, 0, done))
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()
        self.fh = None
        return self.segments


def _runs(sectors: list[int]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for s in sorted(set(sectors)):
        if out and out[-1][0] + out[-1][1] == s:
            out[-1][1] += 1
        else:
            out.append([s, 1])
    return [(s, n) for s, n in out]
