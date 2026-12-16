# FILE: src/analizator/worker/tasks/fs_bitlocker.py
"""BitLocker layer of the filesystem task (T-058d): detect, report protectors, unlock in the worker.

A BitLocker partition is replaced by its decrypted view before pytsk3 sees it. Without a secret
only a clear-key protector (suspended BitLocker) unlocks; otherwise the task fails with the list
of protectors and their Identifiers, so the examiner knows which recovery key to ask for.
"""
import re
from typing import Any

from analizator.contracts.types import Artifact
from analizator.worker.client import Channel

META_MODULE = "worker.fs"
MODULE = "fs.bitlocker"
GUID_RE = re.compile(r"\{?[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}?")
SECRET_KINDS = (None, "password", "recovery", "bek")


def valid_key_id(v: Any) -> bool:
    return v is None or (type(v) is str and GUID_RE.fullmatch(v) is not None)


def detect(image: Any) -> str | None:
    from analizator.fs.bitlocker_meta import kind

    try:
        if image.info().size < 4096:  # smaller than any BitLocker volume: no read at all
            return None
        return kind(image.read_at(0, 512))
    except (OSError, ValueError):
        return None


def info(ch: Channel, image: Any) -> None:
    """op=bitlocker: one bitlocker_info metadata artifact (no secret needed)."""
    from analizator.fs.bitlocker_meta import read

    ch.artifact(Artifact(META_MODULE, "bitlocker_info", "/", None, read(image).info()))


def _locked_message(meta: Any) -> str:
    prot = "; ".join(f"{p.kind} Identifier {{{p.guid}}}" for p in meta.protectors) or "none"
    return ("BitLocker volume is locked: unlock with --recovery-key-env, --password-env/--password-prompt "
            f"or --bek-file and --legal-basis. Protectors: {prot}")


def layer(ch: Channel, image: Any, p: dict[str, Any], secret: str | None) -> Any:
    """The decrypted volume when `image` is BitLocker, else `image` unchanged."""
    from analizator.fs.bitlocker_keys import unlock
    from analizator.fs.bitlocker_meta import BitLockerError, read
    from analizator.fs.bitlocker_volume import BitLockerVolume

    if detect(image) is None:
        return image
    tracking = p.get("progress") and p["op"] in ("probe", "browse", "shadows", "snapshots")
    if tracking:
        ch.artifact(Artifact(META_MODULE, "open_stage", "/", None, {"stage": "metadata"}))
    meta = read(image)
    kind = p["secret_kind"] if secret else None
    if kind is None and not any(x.kind == "clear key" for x in meta.protectors):
        if p["op"] == "carve" and p["scope"] == "all":
            return image  # raw carving of the encrypted bytes, as asked
        raise BitLockerError(_locked_message(meta))
    if tracking:
        ch.artifact(Artifact(META_MODULE, "open_stage", "/", None, {"stage": "unlock"}))
    keys = unlock(meta, kind, secret, p["key_id"])
    data = {**meta.info(), "unlocked_with": {"identifier": keys.protector, "type": keys.protector_kind},
            "metadata_validation": keys.validation}
    ch.artifact(Artifact(META_MODULE, "bitlocker_unlocked", "/", None, data))
    if p["op"] == "scan":
        ch.artifact(Artifact(MODULE, "bitlocker_volume", "/", meta.created_ns, data))
    if keys.validation == "mismatch":
        ch.error("BitLocker: FVE metadata does not match its validation hash (changed after encryption, "
                 "damaged, or Windows 7 metadata)")
    return BitLockerVolume(image, meta, keys)
