# FILE: src/analizator/imageio/encrypted_dmg.py
"""Read-only encrypted Apple disk images ("encrcdsa" v2, T-008b3), decrypted without hdiutil.

Layout (big-endian; apfs-fuse DiskImageFile.cpp, vfdecrypt; checked on images made by hdiutil on
macOS 27): header with data cipher (0x14, AES), key bits (0x18: 128 or 256), block size (0x34),
encrypted data size and offset (0x38, 0x40) and a table of key pointers (count at 0x48, entries
of type/offset/length from 0x4C). A password key holds PBKDF2-HMAC-SHA1 parameters and a key
blob wrapped with 3DES-EDE-CBC (algorithm 17, older macOS) or AES-192-CBC (0x80000001, macOS 27);
unwrapped and unpadded it is the AES key, the HMAC-SHA1 key and "CKIE". Data block n is AES-CBC
with IV = HMAC-SHA1(hmac key, n as u32 BE)[:16]. The decrypted data is a UDIF image (koly trailer,
e.g. compressed) or a raw disk. The password is used only here, in the parser worker; it is never
stored. Hostile input: counts, sizes, offsets and the PBKDF2 iteration count are bounded.
Not supported: "cdsaencr" (v1) and Apple Encrypted Archives (AEA1).
"""
import hashlib
import hmac
import struct
from collections import OrderedDict
from typing import Any

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob

SIGNATURE = b"encrcdsa"
HEADER = 0x1000
AES_ALG, TDES_ALG = 0x80000001, 17
PBKDF2 = 103
MAX_KEYS = 16
MAX_ITERATIONS = 10_000_000
MAX_BLOB = 0x200
KEY_PASSWORD = 1


class EncryptedDmgError(ValueError):
    pass


def _crypto() -> Any:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise EncryptedDmgError("encrypted DMG needs the 'cryptography' package (extra 'dmg')") from exc
    return Cipher, algorithms, modes


def _cbc_decrypt(alg: int, key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher, algorithms, modes = _crypto()
    if alg == TDES_ALG:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES

        algo, block = TripleDES(key), 8
    else:
        algo, block = algorithms.AES(key), 16
    if len(data) % block:
        raise EncryptedDmgError("wrapped key is not a whole number of cipher blocks")
    dec = cipher(algo, modes.CBC(iv[:block].ljust(block, b"\0"))).decryptor()
    return dec.update(data) + dec.finalize()


def unwrap_key(kd: bytes, password: bytes, key_bytes: int) -> tuple[bytes, bytes] | None:
    """(AES key, HMAC key) from one password key record, or None when the password does not fit."""
    if len(kd) < 104:
        raise EncryptedDmgError("short key record")
    kdf, _, iters, salt_len = struct.unpack_from(">4I", kd, 0)
    iv_len = struct.unpack_from(">I", kd, 48)[0]
    wrap_bits, wrap_alg, _, _, blob_len = struct.unpack_from(">5I", kd, 84)
    if kdf != PBKDF2 or not 0 < iters <= MAX_ITERATIONS or salt_len > 32 or iv_len > 32:
        raise EncryptedDmgError("unsupported key derivation parameters")
    if wrap_alg not in (AES_ALG, TDES_ALG) or wrap_bits != 192 or not 0 < blob_len <= min(MAX_BLOB, len(kd) - 104):
        raise EncryptedDmgError("unsupported key wrapping")
    derived = hashlib.pbkdf2_hmac("sha1", password, kd[16:16 + salt_len], iters, wrap_bits // 8)
    plain = _cbc_decrypt(wrap_alg, derived, kd[52:52 + iv_len], kd[104:104 + blob_len])
    pad = plain[-1]
    if not 1 <= pad <= 16 or plain[-pad:] != bytes([pad]) * pad:
        return None
    plain = plain[:-pad]
    if len(plain) < key_bytes + 20 or plain[-5:-1] != b"CKIE":
        return None
    return plain[:key_bytes], plain[key_bytes:key_bytes + 20]


class EncryptedDmgBlob:
    """imageio.blob.Blob of the decrypted data, decrypted block by block on demand."""

    def __init__(self, src: Blob, password: str, cache_blocks: int = 64) -> None:
        self._src, self.closed, self._cap = src, False, cache_blocks
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self.name = src.name
        h = src.pread(HEADER, 0)
        if h[:4] == b"AEA1":
            raise EncryptedDmgError("Apple Encrypted Archive (AEA1): not supported")
        if h[:8] == b"cdsaencr":
            raise EncryptedDmgError("encrypted disk image v1 (cdsaencr): not supported")
        if len(h) < 0x4C or h[:8] != SIGNATURE or struct.unpack_from(">I", h, 8)[0] != 2:
            raise EncryptedDmgError("not an encrcdsa v2 disk image")
        alg, bits = struct.unpack_from(">II", h, 0x14)
        self._bs = struct.unpack_from(">I", h, 0x34)[0]
        self.size, self._off = struct.unpack_from(">QQ", h, 0x38)
        nkeys = struct.unpack_from(">I", h, 0x48)[0]
        if alg != AES_ALG or bits not in (128, 256):
            raise EncryptedDmgError(f"unsupported data cipher {alg:#x}/{bits}")
        if self._bs not in (512, 1024, 2048, 4096, 8192) or self._off < 0x4C or nkeys > MAX_KEYS:
            raise EncryptedDmgError("bad encrcdsa header")
        if self._off + self.size > src.size + self._bs:
            raise EncryptedDmgError("encrypted data runs past the end of the file")
        keys = self._find_keys(h, nkeys, password.encode("utf-8"), bits // 8)
        if keys is None:
            raise EncryptedDmgError("wrong password for the encrypted disk image")
        self._aes, self._hmac = keys

    def _find_keys(self, h: bytes, nkeys: int, password: bytes, key_bytes: int) -> tuple[bytes, bytes] | None:
        for i in range(nkeys):
            if 0x4C + 20 * (i + 1) > len(h):
                raise EncryptedDmgError("key table outside the header")
            ktype, koff, klen = struct.unpack_from(">IQQ", h, 0x4C + 20 * i)
            if ktype != KEY_PASSWORD:
                continue  # certificate / public-key recipients are not supported
            if klen > 0x1000 or koff + klen > self._src.size:
                raise EncryptedDmgError("key record outside the file")
            keys = unwrap_key(self._src.pread(klen, koff), password, key_bytes)
            if keys is not None:
                return keys
        return None

    def _block(self, n: int) -> bytes:
        data = self._cache.get(n)
        if data is not None:
            self._cache.move_to_end(n)
            return data
        enc = self._src.pread(self._bs, self._off + n * self._bs)
        enc = enc[:len(enc) - len(enc) % 16]
        iv = hmac.new(self._hmac, struct.pack(">I", n), hashlib.sha1).digest()[:16]
        data = _cbc_decrypt(AES_ALG, self._aes, iv, enc) if enc else b""
        self._cache[n] = data
        if len(self._cache) > self._cap:
            self._cache.popitem(last=False)
        return data

    def pread(self, n: int, offset: int) -> bytes:
        if self.closed:
            raise ValueError("image is closed")
        if n < 0 or offset < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + n, self.size)
        parts: list[bytes] = []
        while offset < end:
            b, rel = divmod(offset, self._bs)
            chunk = self._block(b)[rel:rel + end - offset]
            if not chunk:
                break
            parts.append(chunk)
            offset += len(chunk)
        return b"".join(parts)

    def close(self) -> None:
        self.closed = True
        self._cache.clear()
        self._src.close()


class BlobImage:
    """ImageSource over a Blob holding a raw disk (encrypted UDRW images)."""

    def __init__(self, blob: Blob, fmt: str) -> None:
        self._blob, self._fmt = blob, fmt

    def info(self) -> ImageInfo:
        return ImageInfo(self._blob.name, self._blob.size, self._fmt, 512)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        return self._blob.pread(size, offset)

    def close(self) -> None:
        self._blob.close()

    def __enter__(self) -> BlobImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def open_encrypted_dmg(src: Blob, password: str | None) -> Any:
    """Decrypted ImageSource: a DmgImage when the plaintext is UDIF, else the raw disk."""
    from analizator.imageio.dmg import KOLY, DmgImage

    if not password:
        raise EncryptedDmgError("encrypted disk image: a password is needed (--password-env/--password-prompt)")
    blob = EncryptedDmgBlob(src, password)
    tail = blob.pread(4, blob.size - 512) if blob.size >= 512 else b""
    return DmgImage(blob) if tail == KOLY else BlobImage(blob, "encrypted-dmg")
