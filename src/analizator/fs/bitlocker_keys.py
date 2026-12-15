# FILE: src/analizator/fs/bitlocker_keys.py
"""BitLocker key recovery (T-058b): password, recovery password, startup key (.BEK), clear key.

secret -> stretched key (SHA-256 x 0x100000 with the protector's salt) -> AES-CCM unwraps the VMK
-> the VMK checks the metadata hash (validation entry) and unwraps the FVEK. Runs only in the
worker after unlock.py checked --legal-basis; keys never leave the worker's memory.
"""
import hashlib
import re
import struct
from dataclasses import dataclass
from typing import Any

from analizator.fs.bitlocker_meta import (
    ENTRY_HEADER,
    BitLockerError,
    Ccm,
    Metadata,
    Protector,
    entries,
    guid,
)

KDF_ROUNDS = 0x100000
E_STARTUP_KEY, V_EXTERNAL_KEY, V_KEY = 0x0006, 0x0009, 0x0001
BEK_HEADER = 48
MAX_BEK = 4096
KINDS = {"password": "password", "recovery": "recovery password", "bek": "startup key"}


@dataclass(frozen=True, slots=True)
class VolumeKeys:
    cipher: str
    key: bytes
    tweak_key: bytes
    protector: str
    protector_kind: str
    validation: str  # ok | mismatch | absent (metadata hash checked with the VMK)


def _aesccm() -> Any:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    except ImportError as exc:  # extra `dmg` brings cryptography
        raise BitLockerError("BitLocker needs the cryptography package (pip install analizator[dmg])") from exc
    return AESCCM


def recovery_key(text: str) -> bytes:
    """48-digit recovery password (dashes and spaces optional) -> its 16-byte binary form."""
    digits = re.sub(r"[\s-]", "", text)
    if not re.fullmatch(r"[0-9]{48}", digits):
        raise BitLockerError("a recovery key has 48 digits in 8 groups of 6")
    parts = [int(digits[i:i + 6]) for i in range(0, 48, 6)]
    if any(p % 11 or p // 11 > 0xFFFF for p in parts):
        raise BitLockerError("not a valid BitLocker recovery key (a group is not a multiple of 11)")
    return struct.pack("<8H", *(p // 11 for p in parts))


def stretch(initial: bytes, salt: bytes) -> bytes:
    if len(salt) != 16:
        raise BitLockerError("protector without a 16-byte salt")
    buf = bytearray(32) + initial + salt + bytes(8)
    for i in range(KDF_ROUNDS):
        struct.pack_into("<Q", buf, 80, i)
        buf[:32] = hashlib.sha256(buf).digest()
    return bytes(buf[:32])


def unwrap(key: bytes, c: Ccm) -> bytes:
    """Decrypted payload, or BitLockerError when the key is wrong (MAC mismatch)."""
    from cryptography.exceptions import InvalidTag

    try:
        return bytes(_aesccm()(key, tag_length=16).decrypt(c.nonce, c.data + c.tag, None))
    except (InvalidTag, ValueError) as exc:
        raise BitLockerError("wrong key") from exc


def key_payload(payload: bytes) -> bytes:
    """Key bytes from a decrypted key entry (size, type, value, version, method, key)."""
    if len(payload) < ENTRY_HEADER + 4 + 16:
        raise BitLockerError("decrypted key entry too short")
    size = struct.unpack_from("<H", payload)[0]
    return payload[ENTRY_HEADER + 4:min(size, len(payload))]


def parse_bek(data: bytes) -> tuple[str, bytes]:
    """(protector Identifier, 32-byte external key) from a startup key file (.BEK)."""
    if not BEK_HEADER + ENTRY_HEADER <= len(data) <= MAX_BEK:
        raise BitLockerError("not a BitLocker startup key file (.BEK)")
    size, version = struct.unpack_from("<2I", data)
    if version != 1 or size != len(data):
        raise BitLockerError("not a BitLocker startup key file (.BEK)")
    for etype, vtype, off, d in entries(data, BEK_HEADER, len(data)):
        if etype == E_STARTUP_KEY and vtype == V_EXTERNAL_KEY and len(d) >= 24:
            for _t, vt, _o, inner in entries(data, off + 24, off + len(d)):
                if vt == V_KEY and len(inner) >= 4 + 32:
                    return guid(data[16:32]), inner[4:36]
    raise BitLockerError(".BEK file without an external key")


def _intermediate(p: Protector, kind: str, secret: str) -> bytes:
    if kind == "password":
        return stretch(hashlib.sha256(hashlib.sha256(secret.encode("utf-16-le")).digest()).digest(), p.salt)
    if kind == "recovery":
        return stretch(hashlib.sha256(recovery_key(secret)).digest(), p.salt)
    return parse_bek(bytes.fromhex(secret))[1]


def _vmk(p: Protector, kind: str | None, secret: str | None) -> bytes:
    if p.wrapped is None:
        raise BitLockerError(f"protector {p.guid} has no wrapped VMK")
    key = p.clear_key if kind is None else _intermediate(p, kind, secret or "")
    return key_payload(unwrap(key, p.wrapped))


def _validation(m: Metadata, vmk: bytes) -> str:
    """ok, absent, or mismatch: metadata changed after Windows wrote it (tampering, damage, or a
    Windows 7 volume, which libbde does not check either). Reported, not fatal: the keys were
    already authenticated by AES-CCM."""
    if m.validation is None:
        return "absent"
    try:
        d = unwrap(vmk, m.validation)
    except BitLockerError:
        return "mismatch"
    if len(d) < 12 + 32 or struct.unpack_from("<H", d, 8)[0] != 0x2005:
        return "absent"
    return "ok" if d[12:44] == m.fve_sha256 else "mismatch"


def _volume_keys(m: Metadata, vmk: bytes, p: Protector) -> VolumeKeys:
    if m.fvek is None:
        raise BitLockerError("no FVEK entry in the metadata")
    validation = _validation(m, vmk)
    k = key_payload(unwrap(vmk, m.fvek))
    n = m.key_bits // 8
    if m.cipher == "aes-cbc-elephant":
        if len(k) < 64:
            raise BitLockerError("FVEK too short for AES-CBC with Elephant diffuser")
        return VolumeKeys(m.cipher, k[:n], k[32:32 + n], p.guid, p.kind, validation)
    want = 2 * n if m.cipher == "aes-xts" else n
    if m.cipher not in ("aes-cbc", "aes-xts") or len(k) < want:
        raise BitLockerError(f"unsupported cipher {m.cipher} or short FVEK")
    return VolumeKeys(m.cipher, k[:want], b"", p.guid, p.kind, validation)


def unlock(m: Metadata, kind: str | None, secret: str | None, key_id: str | None = None) -> VolumeKeys:
    """kind: password | recovery | bek, or None for a clear key (suspended protection) only."""
    want = KINDS.get(kind or "", "clear key")
    cands = [p for p in m.protectors if p.kind == want]
    if kind == "bek":
        bek_id = parse_bek(bytes.fromhex(secret or ""))[0]
        cands = [p for p in cands if p.guid == bek_id]
    if key_id:
        cands = [p for p in cands if p.guid == key_id.strip("{} ").lower()]
    if not cands:
        ids = ", ".join(f"{p.kind} {{{p.guid}}}" for p in m.protectors) or "none"
        raise BitLockerError(f"no matching {want} protector; protectors on this volume: {ids}")
    for p in cands:
        try:
            vmk = _vmk(p, kind, secret)
        except BitLockerError as exc:
            if str(exc) != "wrong key":
                raise
            continue
        return _volume_keys(m, vmk, p)
    raise BitLockerError(f"wrong {want}" + (f" for {{{key_id}}}" if key_id else ""))
