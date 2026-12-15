# FILE: src/analizator/unlock.py
"""Unlocking encrypted APFS volumes (T-010c), DMGs (T-008b3) and BitLocker (T-058): only with a legal
basis, never via argv.

The secret comes from an environment variable named by the examiner or from a terminal prompt.
It reaches the parser worker only through its environment (never argv, never a file); the worker
removes it from os.environ before parsing. The audit log records the method and the legal basis,
never the secret.
"""
import argparse
import getpass
import os
from typing import Any

SECRET_ENV = "ANALIZATOR_WORKER_SECRET"
KINDS = ("password", "recovery", "bek")
MAX_BEK = 4096


def add_arguments(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--password-env", metavar="VAR", help="password of an encrypted APFS volume or DMG, read from $VAR")
    g.add_argument("--password-prompt", action="store_true", help="ask for the APFS volume or DMG password (no echo)")
    g.add_argument("--recovery-key-env", metavar="VAR",
                   help="unlock with the FileVault or BitLocker recovery key (48 digits) in $VAR")
    g.add_argument("--bek-file", metavar="PATH", help="BitLocker: unlock with a startup key file (.BEK)")
    p.add_argument("--key-id", metavar="GUID",
                   help="BitLocker: use only the protector with this Identifier (see 'bitlocker')")
    p.add_argument("--legal-basis", metavar="TEXT",
                   help="required with an unlock option: authorisation (warrant, consent, ...) for the audit log")


def _method(a: argparse.Namespace) -> str | None:
    if getattr(a, "password_env", None):
        return "password-env"
    if getattr(a, "password_prompt", False):
        return "password-prompt"
    if getattr(a, "bek_file", None):
        return "bek-file"
    return "recovery-key-env" if getattr(a, "recovery_key_env", None) else None


def secret(a: argparse.Namespace) -> tuple[str, str] | None:
    """(kind, secret) or None. Raises ValueError without a legal basis or an empty secret."""
    method = _method(a)
    if method is None:
        return None
    if not (getattr(a, "legal_basis", None) or "").strip():
        raise ValueError("unlocking an encrypted volume requires --legal-basis")
    if method == "password-prompt":
        value = getpass.getpass("Password (APFS volume / DMG / BitLocker): ")
    elif method == "bek-file":
        return "bek", _bek_hex(a.bek_file)
    else:
        var = a.password_env if method == "password-env" else a.recovery_key_env
        value = os.environ.get(var, "")
    if not value:
        raise ValueError("empty secret")
    return ("recovery" if method == "recovery-key-env" else "password"), value


def _bek_hex(path: str) -> str:
    """The key file goes to the worker as hex; it is parsed there, like any other secret."""
    with open(path, "rb") as f:
        data = f.read(MAX_BEK + 1)
    if not 0 < len(data) <= MAX_BEK:
        raise ValueError(f"{path}: not a BitLocker startup key file (.BEK)")
    return data.hex()


def key_id(a: argparse.Namespace) -> str | None:
    """Normalised protector Identifier (GUID) or None; ValueError when malformed."""
    import uuid

    v = getattr(a, "key_id", None)
    if v is None:
        return None
    try:
        return str(uuid.UUID(v.strip().strip("{}")))
    except ValueError as exc:
        raise ValueError(f"--key-id: not a GUID: {v!r}") from exc


def dmg_password(a: argparse.Namespace) -> str | None:
    """Password for an encrypted DMG (T-008b3): the unlock password, never a recovery key."""
    s = secret(a)
    return s[1] if s and s[0] == "password" else None


def audit_details(a: argparse.Namespace) -> dict[str, Any]:
    method = _method(a)
    if not method:
        return {}
    out = {"method": method, "legal_basis": a.legal_basis.strip()[:500]}
    kid = key_id(a)
    return {"unlock": {**out, "key_id": kid} if kid else out}


def take_from_env() -> str | None:
    """Worker side: read and remove the secret from the environment."""
    return os.environ.pop(SECRET_ENV, None)
