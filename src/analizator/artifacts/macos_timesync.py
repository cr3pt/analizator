# FILE: src/analizator/artifacts/macos_timesync.py
"""timesync database (/private/var/db/diagnostics/timesync/*.timesync, T-016d1).

Boot records ("\\xb0\\xbb", 48 bytes) are followed by sync records ("Ts", 32 bytes) that pair a
Mach continuous time with a wall clock time; this maps tracev3 times to Unix ns per boot.
Layout: libyal dtformats, "timesync database file format".
"""
import bisect
import struct
import uuid
from dataclasses import dataclass, field

MAX_FILE = 16 << 20


@dataclass(slots=True)
class Boot:
    boot_uuid: str
    numer: int
    denom: int
    boot_ns: int
    syncs: list[tuple[int, int]] = field(default_factory=list)  # (continuous time, unix ns)

    def to_unix_ns(self, ct: int) -> int:
        if not self.syncs:
            return self.boot_ns + ct * self.numer // max(self.denom, 1)
        i = max(bisect.bisect_right(self.syncs, (ct, 1 << 63)) - 1, 0)
        kt, wall = self.syncs[i]
        return wall + (ct - kt) * self.numer // max(self.denom, 1)


def parse(data: bytes, errors: list[str] | None = None) -> dict[str, Boot]:
    boots: dict[str, Boot] = {}
    cur: Boot | None = None
    pos = 0
    while pos + 4 <= len(data):
        sig, size = data[pos:pos + 2], struct.unpack_from("<H", data, pos + 2)[0]
        if sig == b"\xb0\xbb" and size == 48 and pos + 48 <= len(data):
            u = str(uuid.UUID(bytes=data[pos + 8:pos + 24])).upper()
            numer, denom, boot_ns = struct.unpack_from("<IIq", data, pos + 24)
            cur = boots.setdefault(u, Boot(u, numer, denom, boot_ns))
        elif sig == b"Ts" and size == 32 and pos + 32 <= len(data):
            kt, wall = struct.unpack_from("<Qq", data, pos + 8)
            if cur is not None:
                cur.syncs.append((kt, wall))
        else:
            if errors is not None:
                errors.append(f"timesync: unknown record at {pos}")
            break
        pos += size
    for b in boots.values():
        b.syncs.sort()
    return boots


def merge(parts: list[dict[str, Boot]]) -> dict[str, Boot]:
    out: dict[str, Boot] = {}
    for part in parts:
        for u, b in part.items():
            if u in out:
                out[u].syncs = sorted(out[u].syncs + b.syncs)
            else:
                out[u] = b
    return out
