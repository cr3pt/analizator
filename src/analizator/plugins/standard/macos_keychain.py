# FILE: src/analizator/plugins/standard/macos_keychain.py
"""macOS file keychains (T-029a): login.keychain(-db), System.keychain ("kych" CSSM database).

Metadata only: item class, label, account, service/server, protocol, port, path, creator,
creation and modification time. Secrets are encrypted in the file and are never read or
decrypted here. The attribute layout of each table comes from the file's own
CSSM_DL_DB_SCHEMA_ATTRIBUTES table (format: libyal/dtformats, "MacOS keychain database").
The data-protection keychain (keychain-2.db, SQLite) is out of scope.
"""
import re
import struct
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.keychain"
MAX_FILE = 64 << 20
MAX_TABLES, MAX_RECORDS, MAX_ATTRS, MAX_VALUE = 256, 200_000, 128, 4096
SCHEMA_ATTRIBUTES = 2
CLASSES = {0x80000000: "generic_password", 0x80000001: "internet_password", 0x80000002: "appleshare_password",
           0x80001000: "certificate", 0x0F: "public_key", 0x10: "private_key", 0x11: "symmetric_key"}
KEYCHAIN = re.compile(r"^(?:/Users/[^/]+|/private/var/root|)/Library/Keychains/[^/]+\.keychain(?:-db)?$")
_FMT_STRING, _FMT_SINT32, _FMT_UINT32, _FMT_TIME = 0, 1, 2, 5
_EXPORT = {"PrintName": "label", "labl": "label", "acct": "account", "svce": "service", "srvr": "server",
           "ptcl": "protocol", "port": "port", "path": "path", "sdmn": "security_domain", "desc": "description",
           "icmt": "comment", "crtr": "creator", "type": "item_type", "invi": "invisible", "atyp": "auth_type",
           "Label": "key_label", "KeyType": "key_type", "KeySizeInBits": "key_bits", "Alias": "alias"}


class KeychainError(ValueError):
    pass


class _Db:
    def __init__(self, data: bytes) -> None:
        if len(data) < 20 or data[:4] != b"kych":
            raise KeychainError("not a keychain (kych) file")
        self.d = data

    def u32(self, off: int) -> int:
        if off < 0 or off + 4 > len(self.d):
            raise KeychainError(f"read past end at {off}")
        return int(struct.unpack_from(">I", self.d, off)[0])

    def tables(self) -> dict[int, int]:
        ta = self.u32(12)
        n = self.u32(ta + 4)
        if n > MAX_TABLES:
            raise KeychainError("too many tables")
        out = {}
        for i in range(n):
            t = ta + self.u32(ta + 8 + 4 * i)
            out[self.u32(t + 4)] = t
        return out

    def records(self, t: int) -> Iterator[int]:
        n = self.u32(t + 24)
        if n > MAX_RECORDS:
            raise KeychainError("too many records")
        for j in range(n):
            o = self.u32(t + 28 + 4 * j)
            if o and not o & 1:
                yield t + o

    def value(self, rec: int, idx: int, fmt: int) -> Any:
        o = self.u32(rec + 24 + 4 * idx)
        if o == 0:
            return None
        p = rec + o - 1
        if p >= rec + self.u32(rec):
            raise KeychainError(f"attribute {idx} outside its record")
        if fmt in (_FMT_UINT32, _FMT_SINT32):
            v = self.u32(p)
            return v - (1 << 32) if fmt == _FMT_SINT32 and v >= 1 << 31 else v
        if fmt == _FMT_TIME:
            return self.d[p:p + 16].split(b"\0", 1)[0].decode("ascii", "replace")
        n = self.u32(p)
        if n > MAX_VALUE or p + 4 + n > len(self.d):
            raise KeychainError(f"attribute {idx} too long")
        return self.d[p + 4:p + 4 + n]


def _attr_name(aid: int, name: Any) -> str:
    if isinstance(name, bytes) and name:
        return name.rstrip(b"\0").decode("ascii", "replace")
    code = aid.to_bytes(4, "big")
    return code.decode("ascii") if all(32 < c < 127 for c in code) else str(aid)


def schema(db: _Db, tables: dict[int, int]) -> dict[int, list[tuple[str, int]]]:
    out: dict[int, list[tuple[str, int]]] = {}
    if SCHEMA_ATTRIBUTES not in tables:
        raise KeychainError("no schema attributes table")
    for r in db.records(tables[SCHEMA_ATTRIBUTES]):
        rel, aid = db.value(r, 0, _FMT_UINT32), db.value(r, 1, _FMT_UINT32)
        fmt = db.value(r, 5, _FMT_UINT32)
        if rel is None or aid is None or fmt is None:
            continue
        cols = out.setdefault(rel, [])
        if len(cols) < MAX_ATTRS:
            cols.append((_attr_name(aid, db.value(r, 3, _FMT_STRING)), fmt))
    return out


def parse(data: bytes) -> Iterator[tuple[str, dict[str, Any]]]:
    """(item class, {attribute name: value}) for every password, certificate and key record."""
    db = _Db(data)
    tables = db.tables()
    cols = schema(db, tables)
    for rel, cls in CLASSES.items():
        if rel not in tables or rel not in cols:
            continue
        for r in db.records(tables[rel]):
            yield cls, {name: db.value(r, i, fmt) for i, (name, fmt) in enumerate(cols[rel])}


def _ns(s: Any) -> int | None:
    try:
        return int(datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC).timestamp()) * 10**9
    except (TypeError, ValueError):
        return None


def _clean(v: Any) -> Any:
    if isinstance(v, bytes):
        if len(v) == 4 and all(32 <= c < 127 for c in v):
            return v.decode("ascii")
        try:
            text = v.rstrip(b"\0").decode("utf-8")
        except UnicodeDecodeError:
            return "hex:" + v[:256].hex()
        return text[:1000] if text.isprintable() else "hex:" + v[:256].hex()
    return v


def to_artifact(path: str, cls: str, attrs: dict[str, Any]) -> Artifact:
    data: dict[str, Any] = {"severity": "info", "class": cls}
    for k, name in _EXPORT.items():
        if attrs.get(k) is not None:
            data.setdefault(name, _clean(attrs[k]))
    for k in ("crtr", "type", "ptcl", "atyp"):  # four-char codes stored as integers
        v = attrs.get(k)
        if isinstance(v, int) and all(32 <= c < 127 for c in v.to_bytes(4, "big")):
            data[_EXPORT[k]] = v.to_bytes(4, "big").decode("ascii")
    created, modified = _ns(attrs.get("cdat")), _ns(attrs.get("mdat"))
    data.update(created_ns=created, modified_ns=modified)
    return Artifact(MODULE, "keychain_item", path, modified or created, data)


def scan_keychain(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or not KEYCHAIN.match(e.path):
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"{e.size} bytes exceeds {MAX_FILE}")
            items = list(parse(fs.read(e.path, 0, e.size)))
        except (OSError, KeychainError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        for cls, attrs in items:
            yield to_artifact(e.path, cls, attrs)
