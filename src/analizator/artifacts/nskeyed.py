# FILE: src/analizator/artifacts/nskeyed.py
"""Minimal, bounded NSKeyedArchiver decoder (plist -> plain Python values). No class is instantiated.

Foundation containers become dict/list/str/bytes/float; any other archived class becomes a dict of
its decoded fields plus "$class". Cycles and archive bombs are stopped by depth and node budgets.
"""
import plistlib
from typing import Any

MAX_DEPTH = 40
MAX_NODES = 100_000
_DICTS = {"NSDictionary", "NSMutableDictionary"}
_LISTS = {"NSArray", "NSMutableArray", "NSSet", "NSMutableSet", "NSOrderedSet", "NSMutableOrderedSet"}
_STRINGS = {"NSString", "NSMutableString"}
_DATA = {"NSData", "NSMutableData"}


class ArchiveError(ValueError):
    pass


def is_archive(root: Any) -> bool:
    return isinstance(root, dict) and isinstance(root.get("$objects"), list) and isinstance(root.get("$top"), dict)


class _Decoder:
    def __init__(self, objects: list[Any]) -> None:
        self.objects = objects
        self.nodes = 0

    def value(self, v: Any, depth: int) -> Any:
        self.nodes += 1
        if depth > MAX_DEPTH or self.nodes > MAX_NODES:
            raise ArchiveError("archive too large or too deeply nested")
        if isinstance(v, plistlib.UID):
            if not 0 <= v.data < len(self.objects):
                raise ArchiveError(f"UID {v.data} out of range")
            return self.value(self.objects[v.data], depth + 1)
        if isinstance(v, str):
            return None if v == "$null" else v
        if isinstance(v, list):
            return [self.value(x, depth + 1) for x in v]
        if isinstance(v, dict):
            return self.obj(v, depth)
        return v

    def _class(self, v: dict[str, Any]) -> str:
        c = self.objects[v["$class"].data] if isinstance(v.get("$class"), plistlib.UID) and \
            0 <= v["$class"].data < len(self.objects) else None
        names = c.get("$classes") if isinstance(c, dict) else None
        if isinstance(c, dict) and isinstance(c.get("$classname"), str):
            return c["$classname"]
        return str(names[0]) if isinstance(names, list) and names else ""

    def obj(self, v: dict[str, Any], depth: int) -> Any:
        if "$class" not in v:
            return {str(k): self.value(x, depth + 1) for k, x in v.items()}
        cls = self._class(v)
        if cls in _DICTS:
            keys, vals = v.get("NS.keys", []), v.get("NS.objects", [])
            if not isinstance(keys, list) or not isinstance(vals, list) or len(keys) != len(vals):
                raise ArchiveError("malformed NSDictionary")
            return {str(self.value(k, depth + 1)): self.value(x, depth + 1) for k, x in zip(keys, vals, strict=True)}
        if cls in _LISTS:
            items = v.get("NS.objects", [])
            return [self.value(x, depth + 1) for x in items] if isinstance(items, list) else []
        if cls in _STRINGS:
            return self.value(v.get("NS.string"), depth + 1)
        if cls in _DATA:
            data = self.value(v.get("NS.data"), depth + 1)
            return data if isinstance(data, bytes) else b""
        if cls == "NSURL":
            base, rel = self.value(v.get("NS.base"), depth + 1), self.value(v.get("NS.relative"), depth + 1)
            return f"{base or ''}{rel or ''}" if base else rel
        if cls == "NSDate":
            return {"$date": v.get("NS.time")}
        if cls == "NSUUID":
            raw = v.get("NS.uuidbytes")
            return raw.hex() if isinstance(raw, bytes) else None
        out = {str(k): self.value(x, depth + 1) for k, x in v.items() if k != "$class"}
        out["$class"] = cls
        return out


def decode(root: Any) -> Any:
    """Decode the archive's root object ($top.root, or the whole $top when there is no root key)."""
    if not is_archive(root):
        raise ArchiveError("not an NSKeyedArchiver plist")
    d = _Decoder(root["$objects"])
    top = root["$top"]
    return d.value(top["root"], 0) if "root" in top else {str(k): d.value(v, 0) for k, v in top.items()}
