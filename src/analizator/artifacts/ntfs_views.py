# FILE: src/analizator/artifacts/ntfs_views.py
"""Decoders of NTFS view index entries (T-052g): $ObjId:$O, $Reparse:$R, $Quota:$O/$Q, $Secure:$SII/$SDH.

Object IDs created by Windows (distributed link tracking) are version-1 UUIDs: their time and node
(MAC address of the creating machine) are decoded. Reparse targets come from the file's own
$REPARSE_POINT attribute (symlink, junction, AppExecLink).
"""
import struct
import uuid
from typing import Any

from analizator.artifacts.ntfs_record import NtfsError, ft, ref_split
from analizator.artifacts.ntfs_secure import sid_name, sid_str

UUID_EPOCH = 0x01B21DD213814000  # 100 ns ticks from 1582-10-15 to 1970-01-01
TAGS = {0xA0000003: "mount_point", 0xA000000C: "symlink", 0x80000017: "wof", 0x8000001B: "appexeclink",
        0x80000013: "dedup", 0x80000014: "nfs", 0x80000015: "file_placeholder", 0x80000018: "wci",
        0xA0000019: "global_reparse", 0x9000001C: "projfs", 0xA000001D: "lx_symlink",
        0x80000023: "af_unix", 0x80000024: "lx_fifo", 0x80000025: "lx_chr", 0x80000026: "lx_blk",
        0x8000000A: "dfs", 0x80000012: "dfsr", 0x80000009: "csv", 0x8000001E: "storage_sync",
        0xC0000014: "appxstrm", 0x80000020: "unhandled", 0x80000021: "onedrive"}


def tag_name(tag: int) -> str:
    if tag & 0xFFFF0FFF == 0x9000001A:
        return "cloud"  # CLOUD, CLOUD_1..CLOUD_F (OneDrive files on demand)
    return TAGS.get(tag, f"{tag:#010x}")


def guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=b[:16]))


def uuid_v1(b: bytes) -> dict[str, Any] | None:
    """Time (ns since 1970) and MAC of a version-1 GUID, None for other versions or a zero GUID."""
    if len(b) < 16 or not b[:16].strip(b"\0"):
        return None
    u = uuid.UUID(bytes_le=b[:16])
    if u.version != 1:
        return None
    mac = f"{u.node:012x}"
    return {"time_ns": (u.time - UUID_EPOCH) * 100, "mac": ":".join(mac[i:i + 2] for i in range(0, 12, 2)),
            "multicast": bool(u.node >> 40 & 1)}  # set = random node, not a real MAC


def objid(key: bytes, data: bytes) -> dict[str, Any]:
    if len(key) < 16 or len(data) < 8:
        raise NtfsError("short $ObjId entry")
    rec, seq = ref_split(struct.unpack_from("<Q", data, 0)[0])
    out: dict[str, Any] = {"object_id": guid(key), "mft_record": rec, "mft_sequence": seq}
    for name, off in (("birth_volume_id", 8), ("birth_object_id", 24), ("domain_id", 40)):
        if len(data) >= off + 16 and data[off:off + 16].strip(b"\0"):
            out[name] = guid(data[off:off + 16])
    out["object_id_v1"] = uuid_v1(key)
    if len(data) >= 40:
        out["birth_object_id_v1"] = uuid_v1(data[24:40])
    return out


def reparse(key: bytes) -> dict[str, Any]:
    if len(key) < 12:
        raise NtfsError("short $Reparse entry")
    tag, ref = struct.unpack_from("<IQ", key, 0)
    rec, seq = ref_split(ref)
    return {"tag": tag, "tag_name": tag_name(tag), "mft_record": rec, "mft_sequence": seq}


def _utf16(b: bytes, off: int, n: int) -> str:
    if off < 0 or n < 0 or off + n > len(b):
        raise NtfsError("reparse path past its buffer")
    return b[off:off + n].decode("utf-16-le", "replace")


def reparse_target(raw: bytes) -> dict[str, Any]:
    """Target of a $REPARSE_POINT value: symlink/junction names, AppExecLink strings."""
    if len(raw) < 8:
        raise NtfsError("short $REPARSE_POINT")
    tag, length = struct.unpack_from("<IH", raw, 0)
    body = raw[8:8 + length]
    if tag in (0xA0000003, 0xA000000C) and len(body) >= 8:
        so, sn, po, pn = struct.unpack_from("<HHHH", body, 0)
        base = 8 if tag == 0xA0000003 else 12
        out: dict[str, Any] = {"substitute": _utf16(body, base + so, sn), "print_name": _utf16(body, base + po, pn)}
        if tag == 0xA000000C and len(body) >= 12:
            out["relative"] = bool(struct.unpack_from("<I", body, 8)[0] & 1)
        return out
    if tag == 0x8000001B and len(body) >= 4:
        parts = body[4:].decode("utf-16-le", "replace").split("\0")
        names = ("package_id", "app_user_model_id", "target", "app_type")
        return {k: v for k, v in zip(names, parts, strict=False) if v}
    if tag == 0xA000001D and len(body) >= 4:
        return {"target": body[4:].decode("utf-8", "replace")}
    return {}


def quota_owner(key: bytes, data: bytes) -> tuple[int, str]:
    """$Quota:$O entry: (owner id, SID)."""
    if len(data) < 4:
        raise NtfsError("short $Quota:$O entry")
    return struct.unpack_from("<I", data, 0)[0], sid_str(key)[0]


def quota(key: bytes, data: bytes) -> dict[str, Any]:
    """$Quota:$Q entry (QUOTA_CONTROL_ENTRY); limits of -1 = none."""
    if len(key) < 4 or len(data) < 48:
        raise NtfsError("short $Quota:$Q entry")
    owner, = struct.unpack_from("<I", key, 0)
    ver, flags, used, changed, warn, limit, exceeded = struct.unpack_from("<IIQQqqQ", data, 0)
    out: dict[str, Any] = {"owner_id": owner, "version": ver, "flags": flags, "bytes_used": used,
                           "changed_ns": ft(changed), "warning_limit": warn, "hard_limit": limit,
                           "exceeded_ns": ft(exceeded)}
    if len(data) > 48:
        try:
            sid = sid_str(data, 48)[0]
            out.update(sid=sid, sid_name=sid_name(sid))
        except NtfsError:
            pass
    return out


def sii(key: bytes, data: bytes) -> dict[str, int]:
    """$Secure:$SII entry: security id -> hash, offset and length of the descriptor in $SDS."""
    if len(key) < 4 or len(data) < 20:
        raise NtfsError("short $SII entry")
    h, sec, off, length = struct.unpack_from("<IIQI", data, 0)
    return {"security_id": struct.unpack_from("<I", key, 0)[0], "hash": h, "sds_offset": off,
            "length": length, "data_security_id": sec}


def sdh(key: bytes, data: bytes) -> dict[str, int]:
    if len(key) < 8 or len(data) < 20:
        raise NtfsError("short $SDH entry")
    kh, ks = struct.unpack_from("<II", key, 0)
    h, sec, off, length = struct.unpack_from("<IIQI", data, 0)
    return {"hash": kh, "security_id": ks, "sds_offset": off, "length": length,
            "data_matches_key": h == kh and sec == ks}
