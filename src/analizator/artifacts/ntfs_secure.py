# FILE: src/analizator/artifacts/ntfs_secure.py
"""$Secure:$SDS security descriptors (T-050e): owner, group, DACL ACEs with well-known SID names.

$SDS is written in 256 KiB blocks, each followed by a mirror copy; only the primary blocks are read.
Source: Microsoft SECURITY_DESCRIPTOR_RELATIVE, ACL/ACE and SID layouts; libyal/libfsntfs $Secure.
"""
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from analizator.artifacts.ntfs_record import NtfsError

BLOCK = 256 * 1024
MAX_SD = 64 * 1024
ACE_TYPES = {0: "allow", 1: "deny", 2: "audit", 3: "alarm", 5: "allow_object", 6: "deny_object",
             7: "audit_object", 9: "allow_callback", 0x11: "mandatory_label"}
WELL_KNOWN = {"S-1-1-0": "Everyone", "S-1-3-0": "CREATOR OWNER", "S-1-3-1": "CREATOR GROUP",
              "S-1-5-7": "ANONYMOUS LOGON", "S-1-5-11": "Authenticated Users", "S-1-5-18": "SYSTEM",
              "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE", "S-1-5-32-544": "Administrators",
              "S-1-5-32-545": "Users", "S-1-5-32-546": "Guests", "S-1-5-32-547": "Power Users",
              "S-1-15-2-1": "ALL APPLICATION PACKAGES", "S-1-15-2-2": "ALL RESTRICTED APPLICATION PACKAGES",
              "S-1-16-4096": "Low Mandatory Level", "S-1-16-8192": "Medium Mandatory Level",
              "S-1-16-12288": "High Mandatory Level", "S-1-16-16384": "System Mandatory Level",
              "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": "TrustedInstaller"}
Reader = Callable[[int, int], bytes]


def sid_str(b: bytes, off: int = 0) -> tuple[str, int]:
    """(S-1-..., length) of a binary SID at b[off]."""
    if off + 8 > len(b):
        raise NtfsError("short SID")
    rev, n = b[off], b[off + 1]
    if n > 15 or off + 8 + 4 * n > len(b):
        raise NtfsError("bad SID")
    auth = int.from_bytes(b[off + 2:off + 8], "big")
    subs = struct.unpack_from(f"<{n}I", b, off + 8)
    return "-".join(["S", str(rev), str(auth), *map(str, subs)]), 8 + 4 * n


def sid_name(sid: str) -> str:
    if sid in WELL_KNOWN:
        return WELL_KNOWN[sid]
    if sid.startswith("S-1-5-21-") and sid.count("-") == 7:
        rid = sid.rsplit("-", 1)[1]
        return {"500": "local Administrator", "501": "Guest", "512": "Domain Admins", "513": "Domain Users"}.get(
            rid, "user/group (domain or local)")
    return ""


@dataclass(slots=True)
class Descriptor:
    security_id: int
    hash: int
    offset: int
    control: int
    owner: str | None = None
    group: str | None = None
    dacl: list[tuple[str, int, str, int]] = field(default_factory=list)  # (type, flags, sid, mask)


def _acl(b: bytes, off: int) -> list[tuple[str, int, str, int]]:
    if off + 8 > len(b):
        raise NtfsError("ACL outside descriptor")
    count = struct.unpack_from("<H", b, off + 4)[0]
    out, pos = [], off + 8
    for _ in range(min(count, 1024)):
        if pos + 8 > len(b):
            break
        typ, flags, size = struct.unpack_from("<BBH", b, pos)
        if size < 8 or pos + size > len(b):
            break
        mask = struct.unpack_from("<I", b, pos + 4)[0]
        sid = sid_str(b[:pos + size], pos + 8)[0] if typ in (0, 1, 2, 3, 9, 0x11) and size >= 16 else ""
        out.append((ACE_TYPES.get(typ, str(typ)), flags, sid, mask))
        pos += size
    return out


def parse_sd(b: bytes, sec_id: int = 0, h: int = 0, offset: int = 0) -> Descriptor:
    """Self-relative SECURITY_DESCRIPTOR."""
    if len(b) < 20 or b[0] != 1:
        raise NtfsError("not a self-relative security descriptor")
    control, o_own, o_grp, _o_sacl, o_dacl = struct.unpack_from("<HIIII", b, 2)
    d = Descriptor(sec_id, h, offset, control)
    if o_own:
        d.owner = sid_str(b, o_own)[0]
    if o_grp:
        d.group = sid_str(b, o_grp)[0]
    if o_dacl and control & 0x4:
        d.dacl = _acl(b, o_dacl)
    return d


def iter_sds(read: Reader, size: int, errors: list[str], limit: int = 100_000) -> Iterator[Descriptor]:
    n = 0
    for base in range(0, size, 2 * BLOCK):
        block = read(base, min(BLOCK, size - base))
        off = 0
        while off + 20 <= len(block) and n < limit:
            h, sid, eoff, length = struct.unpack_from("<IIQI", block, off)
            if length < 20 or length > MAX_SD or off + length > len(block):
                break
            try:
                yield parse_sd(block[off + 20:off + length], sid, h, eoff)
                n += 1
            except NtfsError as exc:
                errors.append(f"$SDS entry at {base + off}: {exc}")
            off += (length + 15) & ~15
