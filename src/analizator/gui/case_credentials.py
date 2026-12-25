"""Case- and volume-scoped BitLocker recovery keys in the macOS login Keychain.

No secret, or copy of a Keychain secret, is written to a case file.
"""
import json
import os
import sqlite3
import sys
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import UUID

from analizator.case_index import digest, stamp
from analizator.gui.casedata import CaseView
from analizator.gui.jobs import Unlock

SERVICE = "analizator · BitLocker"
RECOVERY = "recovery password"


class Store(Protocol):
    def get_password(self, service: str, username: str) -> str | None: ...
    def set_password(self, service: str, username: str, password: str) -> None: ...
    def delete_password(self, service: str, username: str) -> None: ...


def macos_keychain() -> Store | None:
    if sys.platform != "darwin":
        return None
    try:
        # Never instantiate a user-configured backend: it may be a plaintext file.
        from keyring.backends.macOS import Keyring

        _ = Keyring.priority
        backend = Keyring()
        backend.keychain = None
        return backend
    except Exception:  # noqa: BLE001 - optional OS service; no fallback store
        return None


def _guid(value: object) -> str | None:
    if not isinstance(value, str) or len(value) not in (36, 38):
        return None
    try:
        result = UUID(value)
    except ValueError:
        return None
    return str(result) if result.int else None


@dataclass(frozen=True, slots=True)
class Scope:
    account: str
    recovery_ids: frozenset[str]


def scope(case: CaseView | None, path: str, img: Any, index: int, info: dict[str, Any]) -> Scope | None:
    vol = _guid(info.get("volume_guid"))
    protectors = info.get("protectors")
    if (case is None or not vol or info.get("metadata_crc_ok") is not True or not isinstance(protectors, list)
            or not 1 <= len(protectors) <= 256):
        return None
    ids = frozenset(ident for p in protectors if isinstance(p, dict) and p.get("type") == RECOVERY
                    if (ident := _guid(p.get("identifier"))) is not None)
    if not ids:
        return None
    try:
        image_path = os.path.abspath(path)
        # Match the most recently registered version, as the GUI index does.
        ev = next((e for e in reversed(case.evidence()) if os.path.abspath(e.path) == image_path), None)
        if ev is None or not ev.sha256:
            return None
        db = case.db_path.resolve(strict=True)
        st = db.stat()
        key = digest([str(db), st.st_ino, getattr(st, "st_birthtime_ns", 0), ev.id, ev.sha256,
                      image_path, stamp(img, image_path), index, vol])
    except (OSError, sqlite3.Error, ValueError):
        return None
    return Scope(key, ids)


def load(store: Store, target: Scope) -> Unlock | None:
    try:
        value = store.get_password(SERVICE, target.account)
        if not value or len(value) > 16384:
            return None
        data = json.loads(value)
        if not isinstance(data, dict) or set(data) != {"version", "secret", "basis", "key_id"}:
            return None
        if data.get("version") != 1 or any(type(data[k]) is not str for k in ("secret", "basis", "key_id")):
            return None
        if data["key_id"] not in target.recovery_ids:
            return None
        return Unlock("recovery", data["secret"], data["basis"], data["key_id"], from_keychain=True)
    except Exception:  # noqa: BLE001 - never include Keychain or decoding errors in diagnostics
        return None


def confirmed(target: Scope, unlock: Unlock, opened: dict[str, Any]) -> Unlock | None:
    protector = opened.get("unlocked_with")
    if (unlock.kind != "recovery" or opened.get("metadata_validation") == "mismatch"
            or not isinstance(protector, dict) or protector.get("type") != RECOVERY):
        return None
    ident = _guid(protector.get("identifier"))
    if ident not in target.recovery_ids or (unlock.key_id is not None and unlock.key_id != ident):
        return None
    return Unlock("recovery", unlock.secret, unlock.legal_basis, ident)


def save(store: Store, target: Scope, unlock: Unlock) -> bool:
    if unlock.kind != "recovery" or unlock.key_id not in target.recovery_ids:
        return False
    value = json.dumps({"version": 1, "secret": unlock.secret, "basis": unlock.legal_basis,
                        "key_id": unlock.key_id})
    if len(value) > 16384:
        return False
    try:
        store.set_password(SERVICE, target.account, value)
    except Exception:  # noqa: BLE001 - caller may report a generic error, never its cause
        return False
    return True


def forget(store: Store, target: Scope) -> bool:
    try:
        store.delete_password(SERVICE, target.account)
    except Exception:  # noqa: BLE001 - caller may report a generic error, never its cause
        return False
    return True
