"""Static Windows Internet Shortcut metadata; never resolve or open a target."""

import ipaddress
import re
from urllib.parse import urlsplit

MAX_URL_FILE = 64 << 10
MAX_TARGET = 4096
_SCHEME = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{0,31}:")
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NETWORK = frozenset({"http", "https", "ftp"})


def _target(raw: bytes) -> str:
    if len(raw) > MAX_URL_FILE:
        raise ValueError("Internet Shortcut byte limit")
    try:
        if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            raise ValueError("unsupported UTF-32 Internet Shortcut")
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = raw.decode("utf-16")
        else:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = raw.decode("cp1252")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid Internet Shortcut text") from exc
    if "\x00" in text:
        raise ValueError("invalid Internet Shortcut text")
    shortcut = False
    target = None
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            shortcut = line[1:-1].casefold() == "internetshortcut"
        elif shortcut and not line.startswith((";", "#")):
            key, eq, value = line.partition("=")
            if eq and key.strip().casefold() == "url":
                if target is not None:
                    raise ValueError("ambiguous Internet Shortcut URL")
                target = value.strip()
    if not target:
        raise ValueError("missing Internet Shortcut URL")
    if len(target) > MAX_TARGET or any(ord(char) < 32 or ord(char) == 127 for char in target):
        raise ValueError("invalid Internet Shortcut URL")
    return target


def _safe_host(host: str | None) -> str | None:
    if not host or "%" in host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        ascii_host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(ascii_host) <= 253 and all(_HOST_LABEL.fullmatch(label) for label in ascii_host.split(".")):
        return ascii_host
    return None


def internet_shortcut(data: bytes) -> dict[str, object]:
    value = _target(data)
    scheme = _SCHEME.match(value)
    if scheme is None:
        raise ValueError("invalid Internet Shortcut scheme")
    name = scheme[0][:-1].lower()
    detail: dict[str, object] = {
        "target_scheme": name,
        "target_class": "network" if name in _NETWORK else "file" if name == "file" else "other",
        "target_host": None,
        "target_port": None,
        "target_payload_redacted": True,
    }
    # Do not publish any part of an opaque payload, including mailboxes or
    # shell-like data. For network shortcuts keep only the validated origin
    # fields: paths can carry tokens just like userinfo, query and fragment.
    if name not in _NETWORK:
        return detail
    if "\\" in value:
        raise ValueError("invalid Internet Shortcut network target")
    try:
        parts = urlsplit(value)
        host = _safe_host(parts.hostname)
        port = parts.port
    except ValueError:
        raise ValueError("invalid Internet Shortcut network target") from None
    if host is None:
        raise ValueError("invalid Internet Shortcut network host")
    detail.update(target_host=host, target_port=port)
    return detail
