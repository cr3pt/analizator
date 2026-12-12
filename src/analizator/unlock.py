# FILE: src/analizator/unlock.py
"""Unlocking encrypted APFS volumes (T-010c) and DMGs (T-008b3): only with a legal basis, never via argv.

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
KINDS = ("password", "recovery")


def add_arguments(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--password-env", metavar="VAR", help="password of an encrypted APFS volume or DMG, read from $VAR")
    g.add_argument("--password-prompt", action="store_true", help="ask for the APFS volume or DMG password (no echo)")
    g.add_argument("--recovery-key-env", metavar="VAR", help="unlock with the FileVault recovery key in $VAR")
    p.add_argument("--legal-basis", metavar="TEXT",
                   help="required with an unlock option: authorisation (warrant, consent, ...) for the audit log")


def _method(a: argparse.Namespace) -> str | None:
    if getattr(a, "password_env", None):
        return "password-env"
    if getattr(a, "password_prompt", False):
        return "password-prompt"
    return "recovery-key-env" if getattr(a, "recovery_key_env", None) else None


def secret(a: argparse.Namespace) -> tuple[str, str] | None:
    """(kind, secret) or None. Raises ValueError without a legal basis or an empty secret."""
    method = _method(a)
    if method is None:
        return None
    if not (getattr(a, "legal_basis", None) or "").strip():
        raise ValueError("unlocking an encrypted volume requires --legal-basis")
    if method == "password-prompt":
        value = getpass.getpass("Password (APFS volume / DMG): ")
    else:
        var = a.password_env if method == "password-env" else a.recovery_key_env
        value = os.environ.get(var, "")
    if not value:
        raise ValueError("empty secret")
    return ("recovery" if method == "recovery-key-env" else "password"), value


def dmg_password(a: argparse.Namespace) -> str | None:
    """Password for an encrypted DMG (T-008b3): the unlock password, never a recovery key."""
    s = secret(a)
    return s[1] if s and s[0] == "password" else None


def audit_details(a: argparse.Namespace) -> dict[str, Any]:
    method = _method(a)
    return {"unlock": {"method": method, "legal_basis": a.legal_basis.strip()[:500]}} if method else {}


def take_from_env() -> str | None:
    """Worker side: read and remove the secret from the environment."""
    return os.environ.pop(SECRET_ENV, None)
