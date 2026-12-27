"""Bounded in-memory reader for stored ARJ entries. ClamAV handles compressed ARJ separately."""
import io
import struct
import zlib

from analizator.unpack.members import Member

MAX_HEADER = 2600
MAX_EXTENSIONS = 16


def arj_members(blob: bytes):
    def header(off):
        if off + 4 > len(blob):
            raise ValueError("truncated ARJ header")
        marker, size = struct.unpack_from("<HH", blob, off)
        if marker != 0xEA60 or size > MAX_HEADER:
            raise ValueError("invalid ARJ header")
        if not size:
            return b"", off + 4
        start = off + 4
        end = start + size
        if size < 30 or end + 4 > len(blob):
            raise ValueError("truncated ARJ header")
        data = blob[start:end]
        if zlib.crc32(data) != struct.unpack_from("<I", blob, end)[0]:
            raise ValueError("ARJ header checksum mismatch")
        end += 4
        for _ in range(MAX_EXTENSIONS):
            if end + 2 > len(blob):
                break
            extra = struct.unpack_from("<H", blob, end)[0]
            end += 2
            if not extra:
                return data, end
            if extra > MAX_HEADER or end + extra + 4 > len(blob):
                break
            if zlib.crc32(blob[end:end + extra]) != struct.unpack_from("<I", blob, end + extra)[0]:
                raise ValueError("ARJ extension checksum mismatch")
            end += extra + 4
        raise ValueError("invalid ARJ extensions")

    main, off = header(0)
    if not main or main[4] & 0x0D or main[6] != 2:
        raise ValueError("unsupported encrypted or multi-volume ARJ")
    while True:
        entry, off = header(off)
        if not entry:
            return
        start_name = entry[0]
        if not 30 <= start_name < len(entry) or b"\0" not in entry[start_name:]:
            raise ValueError("invalid ARJ entry name")
        name = entry[start_name:].split(b"\0", 1)[0].decode("cp437")
        compressed, size, crc = struct.unpack_from("<III", entry, 12)
        end = off + compressed
        if end > len(blob):
            raise ValueError("truncated ARJ member")
        if entry[6] != 3:  # directory
            if entry[4] & 0x0D or entry[5] != 0 or entry[6] not in (0, 1):
                yield Member(name, size, skip="compressed, encrypted or unsupported ARJ member")
            elif compressed != size or size > 32 << 20 or zlib.crc32(memoryview(blob)[off:end]) != crc:
                yield Member(name, size, skip="invalid ARJ member")
            else:
                yield Member(name, size, stream=io.BytesIO(memoryview(blob)[off:end]))
        off = end
