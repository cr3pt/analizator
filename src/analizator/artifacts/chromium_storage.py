# FILE: src/analizator/artifacts/chromium_storage.py
"""Chromium/Electron web storage in LevelDB (T-054b): Local Storage, Session Storage, IndexedDB.

Decodes keys and values of records from artifacts.leveldb and folds versions per key: the newest
decides the state (live / deleted), older puts of a deleted key give its value back (`recovered`).
Sources: chromium components/services/storage/dom_storage (local_storage_impl.cc, session_storage
metadata), content/browser/indexed_db/indexed_db_leveldb_coding.cc; ccl_chromium_reader notes.
"""
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from analizator.artifacts.leveldb import LevelDBError, Record, varint

MAX_TEXT = 2000


@dataclass(slots=True)
class Item:
    kind: str  # localstorage | sessionstorage | indexeddb
    origin: str
    key: str
    value: Any
    state: str  # live | deleted
    seq: int
    versions: int
    recovered: bool = False  # value of a deleted key taken from an older put
    extra: dict[str, Any] | None = None


def _text(v: Any) -> Any:
    return v[:MAX_TEXT] + "…" if isinstance(v, str) and len(v) > MAX_TEXT else v


def storage_string(b: bytes) -> str:
    """DOM storage string: 0x00 + UTF-16LE or 0x01 + Latin-1."""
    if not b:
        return ""
    if b[0] == 0:
        return b[1:].decode("utf-16-le", "replace")
    return b[1:].decode("latin-1")


@dataclass(slots=True)
class _Versions:
    newest: Record
    put: Record | None
    count: int = 1


def fold(records: Iterable[Record]) -> dict[bytes, _Versions]:
    """Keep the newest record, last stored value and count per key (not every version)."""
    out: dict[bytes, _Versions] = {}
    for r in records:
        v = out.get(r.key)
        if v is None:
            out[r.key] = _Versions(r, None if r.deleted else r)
            continue
        v.count += 1
        if r.seq > v.newest.seq:
            v.newest = r
        if not r.deleted and (v.put is None or r.seq > v.put.seq):
            v.put = r
    return out


def _state(vs: _Versions) -> tuple[str, Record | None, bool]:
    """(state, record holding the value to show, recovered?)."""
    if not vs.newest.deleted:
        return "live", vs.newest, False
    return "deleted", vs.put, vs.put is not None


def local_storage(records: Iterable[Record]) -> Iterator[Item]:
    for k, vs in fold(records).items():
        if not k.startswith(b"_") or b"\x00" not in k:
            continue  # VERSION, META:, METAACCESS:
        origin, _, skey = k[1:].partition(b"\x00")
        state, rec, rec_flag = _state(vs)
        value = storage_string(rec.value) if rec is not None and rec.value is not None else None
        yield Item("localstorage", origin.decode("utf-8", "replace"), storage_string(skey), _text(value),
                   state, vs.newest.seq, vs.count, rec_flag)


def session_storage(records: Iterable[Record]) -> Iterator[Item]:
    by_key = fold(records)
    maps: dict[str, str] = {}  # map id -> origin (from namespace-<guid>-<origin> = map id)
    for k, vs in by_key.items():
        if k.startswith(b"namespace-"):
            put = vs.put
            if put is not None and put.value:
                origin = k.decode("utf-8", "replace").split("-", 2)[-1]
                maps.setdefault(put.value.decode("ascii", "replace"), origin)
    for k, vs in by_key.items():
        if not k.startswith(b"map-"):
            continue
        _, mid, skey = k.decode("utf-8", "replace").split("-", 2)
        state, rec, rec_flag = _state(vs)
        value = rec.value.decode("utf-16-le", "replace") if rec is not None and rec.value is not None else None
        yield Item("sessionstorage", maps.get(mid, f"map-{mid}"), skey, _text(value), state, vs.newest.seq,
                   vs.count, rec_flag)


# --- IndexedDB --------------------------------------------------------------------------------
def prefix(k: bytes) -> tuple[int, int, int, int]:
    """(database id, object store id, index id, offset of the rest)."""
    if not k:
        raise LevelDBError("empty IndexedDB key")
    b0 = k[0]
    lens = ((b0 >> 5) + 1, (b0 >> 2 & 7) + 1, (b0 & 3) + 1)
    off, ids = 1, []
    for n in lens:
        if off + n > len(k):
            raise LevelDBError("IndexedDB key prefix past the key")
        ids.append(int.from_bytes(k[off:off + n], "little"))
        off += n
    return ids[0], ids[1], ids[2], off


def _swl(b: bytes, off: int) -> tuple[str, int]:
    """StringWithLength: varint character count + UTF-16BE."""
    n, off = varint(b, off)
    if off + 2 * n > len(b):
        raise LevelDBError("string past the key")
    return b[off:off + 2 * n].decode("utf-16-be", "replace"), off + 2 * n


def idb_key(b: bytes, off: int = 0, depth: int = 0) -> tuple[Any, int]:
    if off >= len(b) or depth > 32:
        raise LevelDBError("truncated IndexedDB key")
    t = b[off]
    off += 1
    if t == 0:
        return None, off
    if t == 1:
        return _swl(b, off)
    if t in (2, 3):
        if off + 8 > len(b):
            raise LevelDBError("truncated number key")
        v = struct.unpack_from("<d", b, off)[0]
        return (int(v) if v.is_integer() and abs(v) < 2**53 else v), off + 8
    if t == 4:
        n, off = varint(b, off)
        out = []
        for _ in range(min(n, 10_000)):
            item, off = idb_key(b, off, depth + 1)
            out.append(item)
        return out, off
    if t == 6:
        n, off = varint(b, off)
        return b[off:off + n].hex(), off + n
    raise LevelDBError(f"IndexedDB key type {t}")


def _names(by_key: dict[bytes, _Versions]) -> tuple[dict[int, tuple[str, str]], dict[tuple[int, int], str]]:
    dbs: dict[int, tuple[str, str]] = {}
    stores: dict[tuple[int, int], str] = {}
    for k, vs in by_key.items():
        put = vs.put
        if put is None or put.value is None:
            continue
        try:
            db, os_, idx, off = prefix(k)
            if db == 0 and os_ == 0 and idx == 0 and k[off:off + 1] == b"\xc9":
                origin, o2 = _swl(k, off + 1)
                name, _ = _swl(k, o2)
                dbs[varint(put.value, 0)[0]] = (origin, name)
            elif db and os_ == 0 and idx == 0 and k[off:off + 1] == b"\x32":
                sid, o2 = varint(k, off + 1)
                if k[o2:o2 + 1] == b"\x00":
                    stores[(db, sid)] = put.value.decode("utf-16-be", "replace")
        except LevelDBError:
            continue
    return dbs, stores


def _idb_value(raw: bytes) -> tuple[Any, list[str], int]:
    from analizator.artifacts.v8value import decode

    version, off = varint(raw, 0)
    value, strings = decode(raw[off:])
    return value, strings, version


def indexeddb(records: Iterable[Record], origin_hint: str = "") -> Iterator[Item]:
    by_key = fold(records)
    dbs, stores = _names(by_key)
    for k, vs in by_key.items():
        try:
            db, os_, idx, off = prefix(k)
            if not db or not os_ or idx != 1:
                continue
            key, _ = idb_key(k, off)
        except LevelDBError:
            continue
        state, rec, rec_flag = _state(vs)
        value: Any = None
        strings: list[str] = []
        version: int | None = None
        if rec is not None and rec.value is not None:
            try:
                value, strings, version = _idb_value(rec.value)
            except LevelDBError:
                strings = []
        origin, dbname = dbs.get(db, (origin_hint, f"db-{db}"))
        extra = {"database": dbname, "object_store": stores.get((db, os_), f"store-{os_}"),
                 "record_version": version, "strings": strings[:50] if value is None else None}
        yield Item("indexeddb", origin, repr(key) if not isinstance(key, str) else key, _clip(value),
                   state, vs.newest.seq, vs.count, rec_flag, extra)


def _clip(v: Any, depth: int = 0) -> Any:
    if isinstance(v, str):
        return _text(v)
    if depth > 8:
        return "…"
    if isinstance(v, dict):
        return {str(k)[:200]: _clip(x, depth + 1) for k, x in list(v.items())[:200]}
    if isinstance(v, list):
        return [_clip(x, depth + 1) for x in v[:200]]
    return v
