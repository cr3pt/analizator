# FILE: tests/veracrypt_build.py
"""Builds VeraCrypt volumes in memory for tests (T-071): AES-XTS, PBKDF2-SHA512 with a PIM (fast),
normal header at 0 and backup at end - 128 KiB, optional hidden volume (header at 64 KiB and
end - 64 KiB). Layout as VeraCrypt 1.x: data area at 128 KiB, data unit = absolute offset / 512."""
import hashlib
import os
import struct
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

RESERVED = 131072


def _xts(key: bytes, data: bytes, unit: int) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 512):
        enc = Cipher(algorithms.AES(key), modes.XTS(struct.pack("<Q", unit + i // 512) + bytes(8))).encryptor()
        out += enc.update(data[i:i + 512]) + enc.finalize()
    return bytes(out)


def header(password: str, pim: int, keys: bytes, offset: int, size: int, hidden_size: int = 0) -> bytes:
    salt = os.urandom(64)
    hk = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 15000 + 1000 * pim, 64)
    keyarea = keys + os.urandom(256 - len(keys))
    d = bytearray(448)
    d[0:4] = b"VERA"
    struct.pack_into(">HH", d, 4, 5, 0x010B)
    struct.pack_into(">I", d, 8, zlib.crc32(keyarea))
    struct.pack_into(">QQQQII", d, 28, hidden_size, size, offset, size, 0, 512)
    struct.pack_into(">I", d, 188, zlib.crc32(bytes(d[:188])))
    d[192:448] = keyarea
    enc = Cipher(algorithms.AES(hk), modes.XTS(bytes(16))).encryptor()
    return salt + enc.update(bytes(d)) + enc.finalize()


def build(plain: bytes, password: str, pim: int, hidden: bytes = b"", hidden_password: str = "") -> bytes:
    """Outer volume holding `plain`; with `hidden`, a hidden volume at the end of the data area."""
    size = len(plain) + len(hidden) + (65536 if hidden else 0)
    img = bytearray(RESERVED + size + RESERVED)
    keys = os.urandom(64)
    img[0:512] = header(password, pim, keys, RESERVED, size)
    img[RESERVED:RESERVED + len(plain)] = _xts(keys, plain, RESERVED // 512)
    img[RESERVED + size:RESERVED + size + 512] = header(password, pim, keys, RESERVED, size)
    if hidden:
        hkeys = os.urandom(64)
        off = RESERVED + size - len(hidden)
        img[off:off + len(hidden)] = _xts(hkeys, hidden, off // 512)
        hh = header(hidden_password, pim, hkeys, off, len(hidden), len(hidden))
        img[65536:65536 + 512] = hh
        img[len(img) - 65536:len(img) - 65536 + 512] = hh
    return bytes(img)
