# FILE: src/analizator/fs/luks_crypto.py
"""Primitives shared by LUKS and VeraCrypt (T-071): sector ciphers with dm-crypt IVs, anti-forensic
merge, PBKDF2 and single-threaded Argon2. Parameters come from untrusted headers: all are bounded."""
import hashlib
import struct
from dataclasses import dataclass

MAX_STRIPES = 4000 * 16
MAX_ITER = 100_000_000
MAX_ARGON_MEMORY = 4 << 20  # KiB (4 GiB)


class LuksError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Cipher:
    name: str  # "aes"
    mode: str  # "xts-plain64", "cbc-essiv:sha256", ...

    @classmethod
    def parse(cls, spec: str) -> Cipher:
        name, _, mode = spec.partition("-")
        if name != "aes" or not mode:
            raise LuksError(f"unsupported cipher {spec!r} (aes only)")
        base = mode.split("-", 1)[0]
        if base not in ("xts", "cbc", "ecb"):
            raise LuksError(f"unsupported cipher mode {mode!r}")
        return cls(name, mode)


def _iv(kind: str, sector: int, key: bytes) -> bytes:
    if kind == "plain":
        return struct.pack("<I", sector & 0xFFFFFFFF) + bytes(12)
    if kind == "plain64":
        return struct.pack("<Q", sector) + bytes(8)
    if kind.startswith("essiv:"):
        from cryptography.hazmat.primitives.ciphers import Cipher as C
        from cryptography.hazmat.primitives.ciphers import algorithms, modes

        salt = hashlib.new(kind[6:], key).digest()
        enc = C(algorithms.AES(salt), modes.ECB()).encryptor()
        return enc.update(struct.pack("<Q", sector) + bytes(8)) + enc.finalize()
    raise LuksError(f"unsupported IV generator {kind!r}")


def decrypt(cipher: Cipher, key: bytes, data: bytes, first_sector: int, sector_size: int,
            iv_unit: int = 512) -> bytes:
    """Decrypt whole sectors; sector numbers for IVs are counted in iv_unit-byte units."""
    from cryptography.hazmat.primitives.ciphers import Cipher as C
    from cryptography.hazmat.primitives.ciphers import algorithms, modes

    if len(data) % sector_size:
        raise LuksError("data is not a whole number of sectors")
    base, _, ivgen = cipher.mode.partition("-")
    out = bytearray()
    step = sector_size // iv_unit
    for i in range(0, len(data), sector_size):
        n = first_sector + (i // sector_size) * step
        block = data[i:i + sector_size]
        if base == "ecb":
            dec = C(algorithms.AES(key), modes.ECB()).decryptor()
        elif base == "xts":
            if ivgen not in ("plain64", "plain"):
                raise LuksError(f"unsupported XTS IV {ivgen!r}")
            dec = C(algorithms.AES(key), modes.XTS(_iv(ivgen, n, key))).decryptor()
        else:
            dec = C(algorithms.AES(key), modes.CBC(_iv(ivgen, n, key))).decryptor()
        out += dec.update(block) + dec.finalize()
    return bytes(out)


def _diffuse(buf: bytes, hname: str) -> bytes:
    hlen = hashlib.new(hname).digest_size
    out = bytearray()
    for i in range(0, len(buf), hlen):
        piece = buf[i:i + hlen]
        out += hashlib.new(hname, struct.pack(">I", i // hlen) + piece).digest()[:len(piece)]
    return bytes(out)


def af_merge(material: bytes, key_len: int, stripes: int, hname: str) -> bytes:
    if not 0 < stripes <= MAX_STRIPES or len(material) < key_len * stripes:
        raise LuksError("bad anti-forensic split")
    d = bytes(key_len)
    for i in range(stripes - 1):
        block = material[i * key_len:(i + 1) * key_len]
        d = _diffuse(bytes(a ^ b for a, b in zip(d, block, strict=True)), hname)
    last = material[(stripes - 1) * key_len:stripes * key_len]
    return bytes(a ^ b for a, b in zip(d, last, strict=True))


def hash_name(name: str) -> str:
    n = name.lower().replace("-", "")
    if n not in hashlib.algorithms_available and n.replace("sha", "sha_") not in hashlib.algorithms_available:
        raise LuksError(f"unsupported hash {name!r}")
    return n


def pbkdf2(hname: str, secret: bytes, salt: bytes, iterations: int, n: int) -> bytes:
    if not 0 < iterations <= MAX_ITER:
        raise LuksError("bad PBKDF2 iteration count")
    return hashlib.pbkdf2_hmac(hash_name(hname), secret, salt, iterations, n)


def argon2(kind: str, secret: bytes, salt: bytes, time_cost: int, memory: int, lanes: int, n: int) -> bytes:
    """Argon2i/Argon2id computed in ONE thread (lanes do not need threads; the worker cannot clone)."""
    if not (0 < time_cost <= 1000 and 8 * lanes <= memory <= MAX_ARGON_MEMORY and 0 < lanes <= 64 and 0 < n <= 1024):
        raise LuksError("bad Argon2 parameters")
    try:
        from argon2.low_level import Type, core, ffi, lib  # type: ignore[import-not-found]
    except ImportError as exc:
        raise LuksError("Argon2 key slots need the argon2-cffi package (pip install 'analizator[crypto]')") from exc
    out, pwd, slt = ffi.new("uint8_t[]", n), ffi.new("uint8_t[]", secret or b"\0"), ffi.new("uint8_t[]", salt)
    ctx = ffi.new("argon2_context *", {
        "version": 0x13, "out": out, "outlen": n, "pwd": pwd, "pwdlen": len(secret), "salt": slt,
        "saltlen": len(salt), "secret": ffi.NULL, "secretlen": 0, "ad": ffi.NULL, "adlen": 0,
        "t_cost": time_cost, "m_cost": memory, "lanes": lanes, "threads": 1, "allocate_cbk": ffi.NULL,
        "free_cbk": ffi.NULL, "flags": lib.ARGON2_DEFAULT_FLAGS})
    rc = core(ctx, (Type.ID if kind == "argon2id" else Type.I).value)
    if rc != 0:
        raise LuksError(f"Argon2 failed (code {rc})")
    return bytes(ffi.buffer(out, n))
