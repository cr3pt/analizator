# FILE: scripts/macos_image/binfmt.py
"""Byte builders for the synthetic macOS image: .DS_Store, Mach-O stub, FSEvents, carvable files.

Everything is synthetic. The Mach-O stub has a header and load commands but no code: it cannot run.
"""
import gzip
import io
import plistlib
import struct
import zipfile
import zlib

COCOA = 978307200  # Mac Absolute Time epoch (2001-01-01) in Unix seconds


# --- .DS_Store (Buddy allocator + DSDB B-tree with one leaf) ---
def ds_rec(name: str, code: bytes, kind: bytes, value: bytes) -> bytes:
    if kind == b"ustr":
        body = struct.pack(">I", len(value) // 2) + value
    elif kind == b"blob":
        body = struct.pack(">I", len(value)) + value
    else:
        body = value
    return struct.pack(">I", len(name)) + name.encode("utf-16-be") + code + kind + body


def iloc(name: str, x: int, y: int) -> bytes:
    return ds_rec(name, b"Iloc", b"blob", struct.pack(">IIII", x, y, 0xFFFFFFFF, 0xFFFF0000))


def put_back(name: str, folder: str, orig: str) -> list[bytes]:
    return [ds_rec(name, b"ptbL", b"ustr", folder.encode("utf-16-be")),
            ds_rec(name, b"ptbN", b"ustr", orig.encode("utf-16-be"))]


def ds_store(records: list[bytes]) -> bytes:
    # records must be sorted by (filename, code) as Finder writes them
    leaf = struct.pack(">II", 0, len(records)) + b"".join(records)
    blocks = {0: struct.pack(">5I", 1, 1, len(records), 1, 4096), 1: leaf}
    data = bytearray(0x20)
    addrs = []
    for i in range(len(blocks)):
        off, payload, size = len(data), blocks[i], 32
        while size < len(payload):
            size *= 2
        data += payload + bytes(size - len(payload))
        addrs.append(off | (size.bit_length() - 1))
    rootoff = len(data)
    data += struct.pack(">II", len(addrs), 0) + b"".join(struct.pack(">I", a) for a in addrs)
    data += bytes(4 * (256 - len(addrs)))
    data += struct.pack(">I", 1) + b"\x04DSDB" + struct.pack(">I", 0)
    data[0:16] = b"Bud1" + struct.pack(">III", rootoff, 0x800, rootoff)
    return b"\x00\x00\x00\x01" + bytes(data)


# --- Mach-O: thin arm64 executable, no code, unsigned (inert) ---
def macho_stub(dylibs: tuple[str, ...] = ("/usr/lib/libSystem.B.dylib",)) -> bytes:
    cmds = []
    for d in dylibs:
        raw = d.encode() + b"\x00"
        raw += bytes(-(24 + len(raw)) % 8)
        cmds.append(struct.pack("<IIIIII", 0x0C, 24 + len(raw), 24, 2, 0x10000, 0x10000) + raw)
    head = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(cmds), sum(map(len, cmds)), 0x200085, 0)
    return head + b"".join(cmds) + bytes(256)


# --- FSEvents: gzip of DLS2 pages ---
def fsevents_page(records: list[tuple[str, int, int]]) -> bytes:
    body = b"".join(p.encode() + b"\x00" + struct.pack("<QIQ", eid, flags, 0x1000 + i)
                    for i, (p, eid, flags) in enumerate(records))
    page = b"2SLD" + bytes(4) + struct.pack("<I", 12 + len(body)) + body
    return gzip.compress(page, mtime=0)


# --- carvable and mismatched files ---
def jpeg(label: str) -> bytes:
    """Baseline-JPEG-shaped bytes (SOI, JFIF, COM, DQT, EOI): magic and footer real, pixels absent."""
    com = label.encode()
    return (b"\xff\xd8\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + b"\xff\xfe" + struct.pack(">H", 2 + len(com)) + com
            + b"\xff\xdb" + struct.pack(">H", 67) + b"\x00" + bytes(range(1, 65))
            + bytes(2048) + b"\xff\xd9")


def png(w: int = 32, h: int = 32, seed: int = 1) -> bytes:
    def chunk(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    rows = b"".join(b"\x00" + bytes(((x * seed + y) & 0xFF) for x in range(w * 3)) for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def pdf(text: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(zipfile.ZipInfo(name, (2026, 11, 21, 12, 0, 0)), data)
    return buf.getvalue()


# --- xattr values ---
def quarantine(epoch: int, agent: str, event_id: str) -> bytes:
    return f"0083;{epoch:08x};{agent};{event_id}".encode()


def where_froms(*urls: str) -> bytes:
    return plistlib.dumps(list(urls), fmt=plistlib.FMT_BINARY)


# --- Notes: gzip(protobuf) body ---
def _pb(field: int, payload: bytes) -> bytes:
    n, out = len(payload), b""
    while True:
        out += bytes([(n & 0x7F) | (0x80 if n > 0x7F else 0)])
        n >>= 7
        if not n:
            break
    return bytes([(field << 3) | 2]) + out + payload


def note_blob(text: str) -> bytes:
    note = b"\x08\x01" + _pb(2, text.encode())
    return gzip.compress(_pb(1, b"x") + _pb(2, b"\x08\x00" + _pb(3, note)), mtime=0)


# --- benign content ---
def macho_signed(ident: str, team: str) -> bytes:
    """Mach-O stub (no code) with a code signature: CodeDirectory (hardened runtime), CMS blob placeholder."""
    size, iob = 96, 96
    cd = bytearray(size)
    struct.pack_into(">IIIIIIIII", cd, 0, 0xFADE0C02, 0, 0x20500, 0x10000, 0, iob, 0, 0, 0)
    cd[36:40] = bytes([32, 2, 0, 12])
    struct.pack_into(">I", cd, 48, iob + len(ident) + 1)
    cd += ident.encode() + b"\x00" + team.encode() + b"\x00"
    struct.pack_into(">I", cd, 4, len(cd))
    cms = struct.pack(">II", 0xFADE0B01, 8 + 32) + b"SYNTHETIC-CMS-NOT-A-REAL-SIGNATUR"[:32]
    blobs = [(0, bytes(cd)), (0x10000, cms)]
    off = 12 + 8 * len(blobs)
    index, data = b"", b""
    for slot, blob in blobs:
        index += struct.pack(">II", slot, off + len(data))
        data += blob
    sig = struct.pack(">III", 0xFADE0CC0, off + len(data), len(blobs)) + index + data
    lc = b"/usr/lib/libSystem.B.dylib\x00"
    lc += bytes(-(24 + len(lc)) % 8)
    dylib = struct.pack("<IIIIII", 0x0C, 24 + len(lc), 24, 2, 0x10000, 0x10000) + lc
    sizeofcmds = len(dylib) + 16
    dataoff = 32 + sizeofcmds + 256
    head = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2, sizeofcmds, 0x200085, 0)
    return head + dylib + struct.pack("<IIII", 0x1D, 16, dataoff, len(sig)) + bytes(256) + sig


def noise(rng, n: int) -> bytes:
    """Incompressible bytes without 0xFF (no false JPEG markers inside media payloads)."""
    return rng.randbytes(n).replace(b"\xff", b"\xfe")


def photo(rng, n: int, label: str) -> bytes:
    head = jpeg(label)[:-2 - 2048]
    return head + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + noise(rng, n) + b"\xff\xd9"


def mov(rng, n: int) -> bytes:
    ftyp = struct.pack(">I", 20) + b"ftypqt  " + struct.pack(">I", 0x200) + b"qt  "
    return ftyp + struct.pack(">I", 8 + n) + b"mdat" + noise(rng, n)


def m4a(rng, n: int) -> bytes:
    ftyp = struct.pack(">I", 24) + b"ftypM4A " + struct.pack(">I", 0) + b"M4A mp42"
    return ftyp + struct.pack(">I", 8 + n) + b"mdat" + noise(rng, n)


def docx(text: str) -> bytes:
    body = ('<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
            f'wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>')
    return zip_bytes({"[Content_Types].xml": b'<?xml version="1.0"?><Types/>', "word/document.xml": body.encode()})


def emlx(sender: str, to: str, subject: str, date: str, body: str) -> bytes:
    msg = (f"From: {sender}\nTo: {to}\nSubject: {subject}\nDate: {date}\nMIME-Version: 1.0\n"
           f"Content-Type: text/plain; charset=utf-8\n\n{body}\n").encode()
    return f"{len(msg)}\n".encode() + msg + plistlib.dumps({"flags": 8590195713})
