# FILE: src/analizator/fs/veracrypt.py
"""VeraCrypt / TrueCrypt volume unlock and decrypted view (T-071), own parser; worker only.

A volume has no signature: the examiner says it is one (--veracrypt). Headers tried in order:
normal (offset 0), hidden (64 KiB; TrueCrypt 5: end - 1.5 KiB), backup normal (end - 128 KiB),
backup hidden (end - 64 KiB).
Each header: salt (64 B) + 448 B encrypted with a key derived from the password by one of the
VeraCrypt/TrueCrypt KDFs; it is valid when the magic (VERA/TRUE) and both CRC32 match.
Supported: AES-XTS (the default of both programs), PRF sha512, sha256, blake2s, ripemd160 (when
hashlib has it), argon2id, and PIM. Cascades, Serpent/Twofish/Camellia/Kuznyechik, LRW/CBC
(TrueCrypt < 5), keyfiles and system encryption are refused with a clear message.
"""
import hashlib
import struct
import zlib
from dataclasses import dataclass
from typing import Any

from analizator.fs.luks_crypto import Cipher, argon2, decrypt

UNIT = 512  # XTS data unit: absolute byte offset in the host / 512
MAX_PIM = 2_000_000
MAX_PASSWORD = 128
HEADERS = (("normal", 0), ("hidden", 65536), ("hidden", -1536), ("backup", -131072), ("hidden backup", -65536))
HIDDEN_OLD = -1536  # TrueCrypt 5 hidden header (and data end) position
XTS = Cipher("aes", "xts-plain64")


class VeraCryptError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Kdf:
    name: str  # display name
    hash: str | None  # PBKDF2 PRF, None for argon2id
    iterations: int
    veracrypt: bool


KDFS = (
    Kdf("pbkdf2-sha512", "sha512", 500_000, True),
    Kdf("pbkdf2-sha256", "sha256", 500_000, True),
    Kdf("argon2id", None, 0, True),
    Kdf("pbkdf2-blake2s", "blake2s256", 500_000, True),
    Kdf("pbkdf2-ripemd160", "ripemd160", 655_331, True),
    Kdf("pbkdf2-sha512", "sha512", 1000, False),  # TrueCrypt
    Kdf("pbkdf2-ripemd160", "ripemd160", 2000, False),
    Kdf("pbkdf2-ripemd160", "ripemd160", 1000, False),
)


def parse_secret(secret: str) -> tuple[int, str]:
    """Worker secret "PIM:password" (PIM may be empty) -> (pim, password)."""
    pim_s, sep, password = secret.partition(":")
    if not sep or (pim_s and not pim_s.isdigit()):
        raise VeraCryptError("bad VeraCrypt secret")
    pim = int(pim_s or 0)
    if pim > MAX_PIM or not password or len(password.encode("utf-8")) > MAX_PASSWORD:
        raise VeraCryptError("bad VeraCrypt PIM or password (1..128 bytes)")
    return pim, password


def _available(h: str | None) -> bool:
    if h is None:
        return True
    try:
        hashlib.new(h)
        return True
    except ValueError:
        return False


def derive(kdf: Kdf, password: bytes, salt: bytes, pim: int) -> bytes:
    if kdf.hash is None:
        if not pim:
            t, mem = 6, 425_984
        elif pim <= 31:
            t, mem = (pim - 1) // 3 + 3, 1024 * (64 + (pim - 1) * 32)
        else:
            t, mem = pim - 18, 1 << 20
        return argon2("argon2id", password, salt, t, mem, 1, 192)[:64]  # 192: Argon2 output depends on its length
    n = 15_000 + 1000 * pim if pim and kdf.veracrypt else kdf.iterations
    return hashlib.pbkdf2_hmac(kdf.hash, password, salt, n, 64)


@dataclass(frozen=True, slots=True)
class Header:
    magic: str
    version: int
    hidden_size: int
    volume_size: int
    mk_offset: int
    mk_size: int
    flags: int
    sector_size: int
    keys: bytes


def parse_header(d: bytes) -> Header | None:
    """Decrypted 448 bytes -> Header, or None when magic or a CRC does not match."""
    if d[:4] not in (b"VERA", b"TRUE"):
        return None
    version = struct.unpack_from(">H", d, 4)[0]
    if version >= 4 and zlib.crc32(d[:188]) != struct.unpack_from(">I", d, 188)[0]:
        return None  # header CRC exists since TrueCrypt 6
    if zlib.crc32(d[192:448]) != struct.unpack_from(">I", d, 8)[0]:
        return None
    hidden, vol, mko, mks = struct.unpack_from(">QQQQ", d, 28)
    flags, sector = struct.unpack_from(">II", d, 60)
    return Header(d[:4].decode(), version, hidden, vol, mko, mks, flags, sector or 512, d[192:448])


@dataclass(frozen=True, slots=True)
class Unlocked:
    header: Header
    which: str  # "normal", "hidden", "backup", "hidden backup"
    kdf: str
    key: bytes  # AES-XTS key (64 bytes)
    offset: int  # first encrypted byte of the data area in the host
    size: int


def _try(raw: bytes, password: bytes, pim: int) -> tuple[Header, str] | None:
    salt = raw[:64]
    for kdf in KDFS:
        if (pim and not kdf.veracrypt) or not _available(kdf.hash):
            continue
        key = derive(kdf, password, salt, pim)
        h = parse_header(decrypt(XTS, key, raw[64:512], 0, 448))
        if h is not None:
            return h, kdf.name
    return None


def _area(h: Header, which: str, host_size: int) -> tuple[int, int]:
    if h.flags & 1:
        raise VeraCryptError("system encryption (boot drive) headers are not supported")
    if h.version < 3:
        raise VeraCryptError("TrueCrypt < 5.0 volume (LRW/CBC): not supported")
    if h.version == 3 and which.startswith("hidden"):
        off, size = host_size - h.hidden_size + HIDDEN_OLD, h.hidden_size
    else:
        hidden = which.startswith("hidden") and h.hidden_size
        off, size = h.mk_offset or UNIT, h.hidden_size if hidden else h.volume_size
    if off < UNIT or size <= 0 or off % UNIT or size % UNIT or off + size > host_size:
        raise VeraCryptError("VeraCrypt header: data area outside the volume")
    return off, size


def unlock(image: Any, secret: str) -> Unlocked:
    pim, password = parse_secret(secret)
    host = image.info().size
    pw = password.encode("utf-8")
    for which, pos in HEADERS:
        off = pos if pos >= 0 else host + pos
        if off + 512 > host or (pos < 0 and off < 512):
            continue
        found = _try(bytes(image.read_at(off, 512)), pw, pim)
        if found is None:
            continue
        h, kdf = found
        keys = h.keys[:64]
        area = _area(h, which, host)
        return Unlocked(h, which, kdf, keys, *area)
    raise VeraCryptError("VeraCrypt volume is locked: wrong password or PIM, keyfiles, or a cipher "
                         "other than AES (no header opened)")


def info(u: Unlocked) -> dict[str, Any]:
    h = u.header
    return {"program": "VeraCrypt" if h.magic == "VERA" else "TrueCrypt", "header_version": h.version,
            "header": u.which, "kdf": u.kdf, "cipher": "aes-xts-plain64", "data_offset": u.offset,
            "data_size": u.size, "hidden_volume_size": h.hidden_size, "sector_size": h.sector_size}


class VeraCryptVolume:
    """Decrypted data area as an image (read_at / info)."""

    def __init__(self, image: Any, u: Unlocked) -> None:
        self._img, self.u = image, u

    def info(self) -> Any:
        from analizator.contracts.types import ImageInfo

        return ImageInfo("<veracrypt>", self.u.size, "veracrypt", UNIT)

    def read_at(self, offset: int, size: int) -> bytes:
        size = max(0, min(size, self.u.size - offset))
        if size == 0 or offset < 0:
            return b""
        first, end = offset // UNIT, -(-(offset + size) // UNIT)
        raw = bytes(self._img.read_at(self.u.offset + first * UNIT, (end - first) * UNIT))
        if len(raw) != (end - first) * UNIT:
            raise VeraCryptError("short read of encrypted data")
        plain = decrypt(XTS, self.u.key, raw, self.u.offset // UNIT + first, UNIT)
        return plain[offset - first * UNIT:offset - first * UNIT + size]

    def close(self) -> None:
        pass
