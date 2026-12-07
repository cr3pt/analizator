# FILE: tests/keyed_build.py
"""Test builders: NSKeyedArchiver plists and macOS bookmark blobs (synthetic, per public format docs)."""
import plistlib
import struct


class Obj:
    """An archived object of a custom class."""

    def __init__(self, cls: str, **fields):
        self.cls, self.fields = cls, fields


def archive(root, fmt=plistlib.FMT_BINARY) -> bytes:
    objects: list = ["$null"]
    classes: dict[str, plistlib.UID] = {}

    def cls(name, chain):
        if name not in classes:
            objects.append({"$classname": name, "$classes": [name, *chain, "NSObject"]})
            classes[name] = plistlib.UID(len(objects) - 1)
        return classes[name]

    def enc(v):
        if v is None:
            return plistlib.UID(0)
        idx = len(objects)
        objects.append(None)
        if isinstance(v, dict):
            out = {"NS.keys": [enc(k) for k in v], "NS.objects": [enc(x) for x in v.values()],
                   "$class": cls("NSDictionary", [])}
        elif isinstance(v, list):
            out = {"NS.objects": [enc(x) for x in v], "$class": cls("NSArray", [])}
        elif isinstance(v, Obj):
            out = {k: (x if isinstance(x, int | float | bool) else enc(x)) for k, x in v.fields.items()}
            out["$class"] = cls(v.cls, [])
        else:
            out = v
        objects[idx] = out
        return plistlib.UID(idx)

    top = enc(root)
    return plistlib.dumps({"$version": 100000, "$archiver": "NSKeyedArchiver", "$top": {"root": top},
                           "$objects": objects}, fmt=fmt)


def bookmark(components, volume="/", volume_name="Macintosh HD", created=700_000_000.0, name=None) -> bytes:
    data = bytearray(4)  # TOC offset patched below
    recs: dict[int, int] = {}

    def rec(rtype: int, payload: bytes) -> int:
        off = len(data)
        data.extend(struct.pack("<II", len(payload), rtype) + payload + bytes(-len(payload) % 4))
        return off

    comp_offs = [rec(0x0101, c.encode()) for c in components]
    recs[0x1004] = rec(0x0601, b"".join(struct.pack("<I", o) for o in comp_offs))
    recs[0x1040] = rec(0x0400, struct.pack(">d", created))
    recs[0x2002] = rec(0x0101, volume.encode())
    recs[0x2010] = rec(0x0101, volume_name.encode())
    if name is not None:
        recs[0xF017] = rec(0x0101, name.encode())
    toc = len(data)
    data.extend(struct.pack("<IIIII", 20 + 12 * len(recs), 0xFFFFFFFE, 1, 0, len(recs)))
    for k, o in recs.items():
        data.extend(struct.pack("<III", k, o, 0))
    struct.pack_into("<I", data, 0, toc)
    header = b"book" + struct.pack("<III", 48 + len(data), 0x10040000, 48) + bytes(32)
    return header + bytes(data)
