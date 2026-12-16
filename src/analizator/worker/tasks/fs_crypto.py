# FILE: src/analizator/worker/tasks/fs_crypto.py
"""Volume encryption layer of the filesystem task: BitLocker (T-058), LUKS and VeraCrypt/TrueCrypt
(T-071), all decrypted in the worker before any filesystem parser sees the bytes.

LUKS is found by its signature; a VeraCrypt volume has none, so it is tried only when the
examiner asked for it (secret kind "veracrypt"). Without a secret an encrypted volume fails with
a "locked" message, except for raw carving of the whole (encrypted) window.
"""
from typing import Any

from analizator.contracts.types import Artifact
from analizator.worker.client import Channel
from analizator.worker.tasks import fs_bitlocker

META_MODULE = "worker.fs"
SECRET_KINDS = (*fs_bitlocker.SECRET_KINDS, "veracrypt")


def _raw_carve(p: dict[str, Any]) -> bool:
    return p["op"] == "carve" and p.get("scope") == "all"


def _report(ch: Channel, p: dict[str, Any], module: str, kind: str, data: dict[str, Any]) -> None:
    ch.artifact(Artifact(META_MODULE, f"{kind}_unlocked", "/", None, data))
    if p["op"] == "scan":
        ch.artifact(Artifact(module, kind, "/", None, data))


def luks_uuid(head: bytes) -> str:
    return head[168:208].split(b"\0")[0].decode("ascii", "replace")


def _luks(ch: Channel, image: Any, p: dict[str, Any], secret: str | None, version: int, head: bytes) -> Any:
    from analizator.fs.luks import LuksError, LuksVolume, unlock

    uuid = luks_uuid(head)
    if not secret or p["secret_kind"] != "password":
        if _raw_carve(p):
            return image
        raise LuksError(f"LUKS volume is locked (LUKS{version}, UUID {uuid}): unlock with --password-env or "
                        "--password-prompt and --legal-basis")
    u = unlock(image, secret)
    data = {"version": u.version, "uuid": uuid, "cipher": f"{u.cipher.name}-{u.cipher.mode}",
            "key_bits": len(u.key) * 8, "keyslot": u.keyslot, "data_offset": u.offset, "data_size": u.size,
            "sector_size": u.sector_size}
    _report(ch, p, "fs.luks", "luks_volume", data)
    return LuksVolume(image, u)


def _veracrypt(ch: Channel, image: Any, p: dict[str, Any], secret: str) -> Any:
    from analizator.fs.veracrypt import VeraCryptVolume, info, unlock

    u = unlock(image, secret)
    data = info(u)
    _report(ch, p, "fs.veracrypt", "veracrypt_volume", data)
    if u.which != "normal":
        ch.error(f"VeraCrypt: opened with the {u.which} header")
    return VeraCryptVolume(image, u)


def layer(ch: Channel, image: Any, p: dict[str, Any], secret: str | None) -> Any:
    """The decrypted volume when `image` is BitLocker, LUKS or (on request) VeraCrypt, else `image`."""
    from analizator.fs.luks import detect

    if p["secret_kind"] == "veracrypt" and secret:
        return _veracrypt(ch, image, p, secret)
    image = fs_bitlocker.layer(ch, image, p, secret)
    try:
        head = bytes(image.read_at(0, 4096)) if image.info().size >= 4096 else b""
    except (OSError, ValueError):
        return image
    version = detect(head)
    return image if version is None else _luks(ch, image, p, secret, version, head)
