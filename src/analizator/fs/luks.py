# FILE: src/analizator/fs/luks.py
"""LUKS1 / LUKS2 unlock and decrypted view (T-071), own parser; runs only in the worker.

Supported: PBKDF2 (any hashlib hash) and Argon2id / Argon2i (argon2-cffi, single-threaded) keyslots, anti-forensic split (AF, "luks1"), digest check of the master key, data
ciphers aes with xts-plain64, cbc-plain, cbc-plain64, cbc-essiv:<hash>, ecb; 512-4096 byte
sectors. Detached headers, integrity (dm-integrity/AEAD) and tokens are refused. Every field of
the (untrusted) header is checked before use.
"""
import base64
import json
import struct
from dataclasses import dataclass
from typing import Any

from analizator.fs.luks_crypto import (
    Cipher,
    LuksError,
    af_merge,
    argon2,
    decrypt,
    hash_name,
    pbkdf2,
)

MAGIC = b"LUKS\xba\xbe"
LUKS1_ACTIVE = 0x00AC71F3
MAX_KEY = 128
MAX_JSON = 4 << 20

__all__ = ["Cipher", "LuksError", "LuksVolume", "Unlocked", "af_merge", "argon2", "decrypt", "detect", "pbkdf2",
           "unlock"]


def detect(head: bytes) -> int | None:
    if head[:6] != MAGIC or len(head) < 8:
        return None
    version = struct.unpack_from(">H", head, 6)[0]
    return version if version in (1, 2) else None


@dataclass(slots=True)
class Unlocked:
    version: int
    cipher: Cipher
    key: bytes
    offset: int  # data segment start, bytes
    size: int  # data segment length, bytes
    sector_size: int
    iv_tweak: int
    keyslot: str
    iv_unit: int = 512


def _luks1(read: Any, head: bytes, size: int, password: bytes) -> Unlocked:
    cname = head[8:40].split(b"\0")[0].decode("ascii", "replace")
    mode = head[40:72].split(b"\0")[0].decode("ascii", "replace")
    hname = head[72:104].split(b"\0")[0].decode("ascii", "replace")
    payload, key_bytes = struct.unpack_from(">II", head, 104)
    digest, dsalt = head[112:132], head[132:164]
    diter = struct.unpack_from(">I", head, 164)[0]
    if not 0 < key_bytes <= MAX_KEY:
        raise LuksError("bad key size")
    cipher = Cipher.parse(f"{cname}-{mode}")
    for slot in range(8):
        off = 208 + slot * 48
        active, iters = struct.unpack_from(">II", head, off)
        salt = head[off + 8:off + 40]
        mat_off, stripes = struct.unpack_from(">II", head, off + 40)
        if active != LUKS1_ACTIVE:
            continue
        derived = pbkdf2(hname, password, salt, iters, key_bytes)
        mlen = -(-key_bytes * stripes // 512) * 512
        material = decrypt(cipher, derived, read(mat_off * 512, mlen), 0, 512)
        mk = af_merge(material, key_bytes, stripes, hash_name(hname))
        if pbkdf2(hname, mk, dsalt, diter, 20) == digest:
            return Unlocked(1, cipher, mk, payload * 512, size - payload * 512, 512, 0, str(slot))
    raise LuksError("LUKS volume is locked: wrong password (no keyslot opened)")


def _num(v: Any) -> int:
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, str) and v.isdigit():
        return int(v)
    raise LuksError(f"bad number {v!r} in LUKS2 metadata")


def _b64(v: Any) -> bytes:
    try:
        return base64.b64decode(str(v), validate=True)
    except ValueError as exc:
        raise LuksError("bad base64 in LUKS2 metadata") from exc


def _luks2_json(read: Any, head: bytes) -> dict[str, Any]:
    hdr_size = struct.unpack_from(">Q", head, 8)[0]
    if not 4096 < hdr_size <= MAX_JSON:
        raise LuksError("bad LUKS2 header size")
    raw = read(4096, hdr_size - 4096).split(b"\0", 1)[0]
    try:
        meta = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise LuksError("bad LUKS2 JSON metadata") from exc
    if not isinstance(meta, dict):
        raise LuksError("bad LUKS2 JSON metadata")
    return meta


def _kdf(kdf: dict[str, Any], password: bytes, n: int) -> bytes:
    salt = _b64(kdf.get("salt"))
    if kdf.get("type") == "pbkdf2":
        return pbkdf2(str(kdf.get("hash")), password, salt, _num(kdf.get("iterations")), n)
    if kdf.get("type") in ("argon2id", "argon2i"):
        return argon2(str(kdf["type"]), password, salt, _num(kdf.get("time")), _num(kdf.get("memory")),
                      _num(kdf.get("cpus")), n)
    raise LuksError(f"unsupported KDF {kdf.get('type')!r}")


def _luks2(read: Any, head: bytes, size: int, password: bytes) -> Unlocked:
    meta = _luks2_json(read, head)
    segs, slots, digests = (meta.get(k) or {} for k in ("segments", "keyslots", "digests"))
    if not isinstance(segs, dict) or "0" not in segs or not isinstance(slots, dict):
        raise LuksError("LUKS2 metadata without segment 0 or keyslots")
    seg = segs["0"]
    if seg.get("type") != "crypt" or seg.get("integrity"):
        raise LuksError("LUKS2 segment type not supported (integrity/reencryption)")
    offset = _num(seg.get("offset"))
    seg_size = size - offset if seg.get("size") == "dynamic" else _num(seg.get("size"))
    sector = _num(seg.get("sector_size", 512))
    if sector not in (512, 1024, 2048, 4096) or offset + seg_size > size:
        raise LuksError("bad LUKS2 data segment")
    cipher = Cipher.parse(str(seg.get("encryption")))
    for sid, ks in slots.items():
        if not isinstance(ks, dict) or ks.get("type") != "luks2":
            continue
        area, af = ks.get("area") or {}, ks.get("af") or {}
        klen = _num(ks.get("key_size"))
        if not 0 < klen <= MAX_KEY or af.get("type") != "luks1":
            continue
        derived = _kdf(ks.get("kdf") or {}, password, _num(area.get("key_size")))
        stripes = _num(af.get("stripes"))
        mlen = -(-klen * stripes // 512) * 512
        material = decrypt(Cipher.parse(str(area.get("encryption"))), derived,
                           read(_num(area.get("offset")), mlen), 0, 512)
        mk = af_merge(material, klen, stripes, hash_name(str(af.get("hash"))))
        for dg in digests.values():
            if not isinstance(dg, dict) or sid not in (dg.get("keyslots") or []) or dg.get("type") != "pbkdf2":
                continue
            want = _b64(dg.get("digest"))
            if pbkdf2(str(dg.get("hash")), mk, _b64(dg.get("salt")), _num(dg.get("iterations")), len(want)) == want:
                tweak = _num(seg.get("iv_tweak", "0"))
                # IVs count 512-byte sectors whatever the sector size (dm-crypt without iv_large_sectors)
                return Unlocked(2, cipher, mk, offset, seg_size, sector, tweak, str(sid), 512)
    raise LuksError("LUKS volume is locked: wrong password (no keyslot opened)")


def unlock(image: Any, password: str) -> Unlocked:
    size = image.info().size
    head = bytes(image.read_at(0, 4096))
    version = detect(head)
    if version is None:
        raise LuksError("not a LUKS volume")

    def read(off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > size:
            raise LuksError("LUKS area outside the volume")
        return bytes(image.read_at(off, n))

    pw = password.encode("utf-8")
    return _luks1(read, head, size, pw) if version == 1 else _luks2(read, head, size, pw)


class LuksVolume:
    """Decrypted data segment as an image (read_at / info), like BitLockerVolume."""

    def __init__(self, image: Any, u: Unlocked) -> None:
        self._img, self.u = image, u
        if u.size <= 0 or u.size % u.sector_size:
            raise LuksError("LUKS data segment is empty or not whole sectors")

    def info(self) -> Any:
        from analizator.contracts.types import ImageInfo

        return ImageInfo(f"{self._img.info().path}#luks", self.u.size, "luks", self.u.sector_size)

    def read_at(self, offset: int, size: int) -> bytes:
        size = max(0, min(size, self.u.size - offset))
        if size == 0:
            return b""
        ss = self.u.sector_size
        first, end = offset // ss, -(-(offset + size) // ss)
        raw = bytes(self._img.read_at(self.u.offset + first * ss, (end - first) * ss))
        if len(raw) != (end - first) * ss:
            raise LuksError("short read of encrypted data")
        start_iv = first * ss // self.u.iv_unit + self.u.iv_tweak
        plain = decrypt(self.u.cipher, self.u.key, raw, start_iv, ss, self.u.iv_unit)
        return plain[offset - first * ss:offset - first * ss + size]

    def close(self) -> None:
        pass
