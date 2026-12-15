# FILE: tests/ntfs_build.py
"""Builders of synthetic NTFS structures for tests (FILE records, USN, $LogFile pages, $I, $SDS, $Boot)."""
import struct

EPOCH_DIFF = 116444736000000000  # FILETIME ticks between 1601 and 1970


def filetime(ns: int) -> int:
    return ns // 100 + EPOCH_DIFF


def with_fixup(body: bytearray, usa_ofs: int, sectors: int, usn: int = 0x0101) -> bytes:
    """Write the update sequence array: original sector tails into the USA, USN at the tails."""
    struct.pack_into("<HH", body, 4, usa_ofs, sectors + 1)
    struct.pack_into("<H", body, usa_ofs, usn)
    for i in range(sectors):
        end = (i + 1) * 512
        body[usa_ofs + 2 + 2 * i:usa_ofs + 4 + 2 * i] = body[end - 2:end]
        struct.pack_into("<H", body, end - 2, usn)
    return bytes(body)


def attr(typ: int, value: bytes, name: str = "") -> bytes:
    """Resident attribute."""
    n = name.encode("utf-16-le")
    vofs = (24 + len(n) + 7) & ~7
    length = (vofs + len(value) + 7) & ~7
    head = struct.pack("<IIBBHHHIH", typ, length, 0, len(name), 24, 0, 0, len(value), vofs) + b"\0\0"
    return (head + n).ljust(vofs, b"\0") + value.ljust(length - vofs, b"\0")


def nonresident(typ: int, size: int, name: str = "") -> bytes:
    n = name.encode("utf-16-le")
    head = struct.pack("<IIBBHHH", typ, 0, 1, len(name), 64, 0, 0) + struct.pack("<qqHHI", 0, 0, 64 + len(n), 0, 0)
    head += struct.pack("<qqq", size, size, size)
    body = (head + n + b"\0" * 8)
    length = (len(body) + 7) & ~7
    body = body.ljust(length, b"\0")
    return body[:4] + struct.pack("<I", length) + body[8:]


def si(times: tuple[int, int, int, int], flags: int = 0x20) -> bytes:
    return struct.pack("<4QI", *(filetime(t) for t in times), flags).ljust(48, b"\0")


def fn(name: str, parent: int, times: tuple[int, int, int, int], size: int = 0, ns: int = 3,
       parent_seq: int = 1) -> bytes:
    n = name.encode("utf-16-le")
    return (struct.pack("<Q", parent | (parent_seq << 48)) + struct.pack("<4Q", *(filetime(t) for t in times))
            + struct.pack("<QQII", size, size, 0, 0) + bytes([len(name), ns]) + n)


def record(number: int, attrs: list[bytes], in_use: bool = True, is_dir: bool = False, seq: int = 1,
           base: int = 0, size: int = 1024) -> bytes:
    body = bytearray(size)
    body[0:4] = b"FILE"
    aofs = 56
    flags = (1 if in_use else 0) | (2 if is_dir else 0)
    payload = b"".join(attrs) + struct.pack("<I", 0xFFFFFFFF) + b"\0" * 4
    struct.pack_into("<QHHHHIIQHHI", body, 8, 0, seq, 1, aofs, flags, aofs + len(payload), size, base, 0, 0, number)
    body[aofs:aofs + len(payload)] = payload
    return with_fixup(body, 48, size // 512)


def file_record(number: int, name: str, parent: int, si_t: tuple[int, int, int, int],
                fn_t: tuple[int, int, int, int] | None = None, data: bytes | None = b"", **kw: object) -> bytes:
    attrs = [attr(0x10, si(si_t)), attr(0x30, fn(name, parent, fn_t or si_t, len(data or b"")))]
    if data is not None:
        attrs.append(attr(0x80, data))
    return record(number, attrs, **kw)  # type: ignore[arg-type]


def usn_v2(usn: int, ts_ns: int, name: str, reason: int, fref: int, pref: int, attrs: int = 0x20) -> bytes:
    n = name.encode("utf-16-le")
    length = (60 + len(n) + 7) & ~7
    return (struct.pack("<IHHQQqqIIIIHH", length, 2, 0, fref, pref, usn, filetime(ts_ns), reason, 0, 0, attrs,
                        len(n), 60) + n).ljust(length, b"\0")


def i_file(path: str, size: int, deleted_ns: int, version: int = 2) -> bytes:
    p = path.encode("utf-16-le") + b"\0\0"
    head = struct.pack("<QqQ", version, size, filetime(deleted_ns))
    if version == 1:
        return head + p.ljust(520, b"\0")
    return head + struct.pack("<I", len(p) // 2) + p


def sid(text: str) -> bytes:
    parts = [int(x) for x in text.split("-")[1:]]
    rev, auth, subs = parts[0], parts[1], parts[2:]
    return bytes([rev, len(subs)]) + auth.to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def security_descriptor(owner: str, group: str, aces: list[tuple[int, int, str]]) -> bytes:
    ace_bytes = b"".join(struct.pack("<BBHI", t, 0, 8 + len(sid(s)), mask) + sid(s) for t, mask, s in aces)
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(ace_bytes), len(aces), 0) + ace_bytes
    o, g = sid(owner), sid(group)
    head_len = 20
    return (struct.pack("<BBHIIII", 1, 0, 0x8004, head_len, head_len + len(o), 0, head_len + len(o) + len(g))
            + o + g + acl)


def sds_entry(sec_id: int, sd: bytes, offset: int) -> bytes:
    e = struct.pack("<IIQI", 0x1234, sec_id, offset, 20 + len(sd)) + sd
    return e.ljust((len(e) + 15) & ~15, b"\0")


def boot_sector(serial: int = 0x1870D4A366D67B00, total: int = 8191, spc: int = 8) -> bytes:
    b = bytearray(512)
    b[0:3] = b"\xeb\x52\x90"
    b[3:11] = b"NTFS    "
    struct.pack_into("<HB", b, 11, 512, spc)
    struct.pack_into("<QQQ", b, 40, total, 4, 2)
    b[64], b[68] = 0xF6, 1  # 2^10 = 1024-byte records, 1 cluster index blocks
    struct.pack_into("<Q", b, 72, serial)
    b[510:512] = b"\x55\xaa"
    return bytes(b)


def index_entry(fref: int, fn_value: bytes) -> bytes:
    length = (16 + len(fn_value) + 7) & ~7
    return struct.pack("<QHHI", fref, length, len(fn_value), 0) + fn_value.ljust(length - 16, b"\0")


def logfile(records: list[tuple[int, int, int, bytes]], page: int = 4096) -> bytes:
    """$LogFile: 2 restart pages, 2 empty tail pages, 1 RCRD page with (lsn, redo, undo, redo_data) records."""
    rst = bytearray(page)
    rst[0:4] = b"RSTR"
    struct.pack_into("<QIIHhh", rst, 8, 0, page, page, 0x30, 1, 1)
    ra = 0x30
    struct.pack_into("<QHHHHIHHQIHH", rst, ra, records[-1][0] if records else 0, 1, 0xFFFF, 0, 2, 0, 0x40, 0x40,
                     page * 8, 0, 0x30, 0x40)
    c = ra + 0x40
    struct.pack_into("<I", rst, c + 28, 8)
    rst[c + 32:c + 40] = "NTFS".encode("utf-16-le")
    rst_page = with_fixup(rst, 0x1E, page // 512)
    rc = bytearray(page)
    rc[0:4] = b"RCRD"
    off = 0x40
    for lsn, redo, undo, data in records:
        cd = struct.pack("<8H", redo, undo, 32, len(data), 32, 0, 0, 0) + struct.pack("<QQ", 0, 0) + data
        rec = struct.pack("<QQQIIIIH", lsn, 0, 0, len(cd), 0, 1, 7, 0).ljust(0x30, b"\0") + cd
        rec = rec.ljust((len(rec) + 7) & ~7, b"\0")
        rc[off:off + len(rec)] = rec
        off += len(rec)
    struct.pack_into("<QIHHH", rc, 8, records[-1][0] if records else 0, 0, 1, 0, off)
    rcrd_page = with_fixup(rc, 0x28, page // 512)
    return rst_page * 2 + bytes(page) * 2 + rcrd_page + bytes(page) * 3


def view_entry(key: bytes, data: bytes = b"", last: bool = False) -> bytes:
    """Generic (non-$I30) index entry; `last` = end marker with no key."""
    if last:
        return struct.pack("<HHIHHH", 0, 0, 0, 16, 0, 2) + b"\0\0"
    dofs = (16 + len(key) + 7) & ~7 if data else 0
    elen = ((dofs or 16 + len(key)) + len(data) + 7) & ~7
    head = struct.pack("<HHIHHH", dofs, len(data), 0, elen, len(key), 0) + b"\0\0"
    body = (head + key).ljust(dofs or elen, b"\0") + data
    return body.ljust(elen, b"\0")


def index_root(entries: list[bytes], block_size: int = 4096, large: bool = False, attr_type: int = 0) -> bytes:
    body = b"".join(entries) + view_entry(b"", last=True)
    hdr = struct.pack("<IIIB", 16, 16 + len(body), 16 + len(body), int(large)) + b"\0\0\0"
    return struct.pack("<IIIB", attr_type, 16, block_size, 1) + b"\0\0\0" + hdr + body


def indx_block(entries: list[bytes], slack: list[bytes] = (), size: int = 4096, vcn: int = 0) -> bytes:  # type: ignore[assignment]
    """INDX block with fixups; `slack` entries are written after the end marker (outside `used`)."""
    live = b"".join(entries) + view_entry(b"", last=True)
    body = bytearray(size)
    body[0:4] = b"INDX"
    struct.pack_into("<Q", body, 16, vcn)
    first = 64  # header 24 + INDEX_HEADER 16 + USA at 40 (9 words for 4 KiB) fit below 64
    struct.pack_into("<IIIB", body, 24, first - 24, first - 24 + len(live), size - 24, 0)
    body[first:first + len(live)] = live
    tail = b"".join(slack)
    body[first + len(live):first + len(live) + len(tail)] = tail
    return with_fixup(body, 40, size // 512)
