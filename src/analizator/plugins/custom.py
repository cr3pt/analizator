"""Third-party Custom manifests are bounded data, never Python/plugin entrypoints."""

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MAX_MANIFEST: Final = 8192
MAX_NEEDLES: Final = 16
MAX_NEEDLE_BYTES: Final = 64
_ID = re.compile(r"custom\.[a-z][a-z0-9_-]{0,46}", re.ASCII)
_HEX = re.compile(r"(?:[a-f0-9]{2}){1,64}", re.ASCII)
_REQUIRED = frozenset({"schema", "id", "needles_hex"})
_FORMAT_ERROR = "Custom requires a valid declarative JSON manifest (schema 1); executable plugins are not supported"


@dataclass(frozen=True, slots=True)
class CustomSpec:
    id: str
    needles: tuple[bytes, ...]


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(_FORMAT_ERROR)
        result[key] = value
    return result


def loads(raw: bytes) -> CustomSpec:
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MANIFEST:
        raise ValueError(_FORMAT_ERROR)
    try:
        doc = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError(_FORMAT_ERROR) from None
    if type(doc) is not dict or doc.keys() != _REQUIRED:
        raise ValueError(_FORMAT_ERROR)
    version, ident, fields = doc["schema"], doc["id"], doc["needles_hex"]
    if (type(version) is not int or version != 1
            or type(ident) is not str or _ID.fullmatch(ident) is None
            or type(fields) is not list or not 1 <= len(fields) <= MAX_NEEDLES
            or any(type(value) is not str or _HEX.fullmatch(value) is None for value in fields)
            or len(set(fields)) != len(fields)):
        raise ValueError(_FORMAT_ERROR)
    return CustomSpec(ident, tuple(bytes.fromhex(value) for value in fields))


def encode(spec: CustomSpec) -> bytes:
    if (type(spec) is not CustomSpec or type(spec.id) is not str or _ID.fullmatch(spec.id) is None
            or type(spec.needles) is not tuple or not 1 <= len(spec.needles) <= MAX_NEEDLES
            or any(type(needle) is not bytes or not 1 <= len(needle) <= MAX_NEEDLE_BYTES for needle in spec.needles)
            or len(set(spec.needles)) != len(spec.needles)):
        raise ValueError(_FORMAT_ERROR)
    return json.dumps({"schema": 1, "id": spec.id,
                       "needles_hex": [needle.hex() for needle in spec.needles]},
                      ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _regular(st: os.stat_result) -> bool:
    return (stat.S_ISREG(st.st_mode)
            and not (getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
            and 1 <= st.st_size <= MAX_MANIFEST)


def _identity(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def load_file(path: Path) -> CustomSpec:
    """Only an explicitly selected small regular file; do not follow a final symlink."""
    if path.suffix.casefold() != ".json":
        raise ValueError(_FORMAT_ERROR)
    before = path.lstat()
    if not _regular(before):
        raise ValueError(_FORMAT_ERROR)
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        current = os.fstat(stream.fileno())
        if not _regular(current) or _identity(before) != _identity(current):
            raise ValueError(_FORMAT_ERROR)
        contents = stream.read(MAX_MANIFEST + 1)
        if (len(contents) != current.st_size or _identity(current) != _identity(os.fstat(stream.fileno()))
                or not _regular(after := path.lstat()) or _identity(current) != _identity(after)):
            raise ValueError(_FORMAT_ERROR)
    return loads(contents)
