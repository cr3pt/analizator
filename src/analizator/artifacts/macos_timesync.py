# FILE: src/analizator/artifacts/macos_timesync.py
"""timesync database (/private/var/db/diagnostics/timesync/*.timesync, T-016d1).

Boot records ("\\xb0\\xbb", 48 bytes) are followed by sync records ("Ts", 32 bytes) that pair a
Mach continuous time with a wall clock time; this maps tracev3 times to Unix ns per boot.
Layout: libyal dtformats, "timesync database file format".
"""
import bisect
import struct
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field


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
    return parse_chunks((data,), errors)


def parse_chunks(chunks: Iterable[bytes], errors: list[str] | None = None) -> dict[str, Boot]:
    """Parse complete records across read boundaries, without buffering the source file."""
    boots: dict[str, Boot] = {}
    cur: Boot | None = None
    tail = b""
    offset = 0

    def sorted_boots() -> dict[str, Boot]:
        for boot in boots.values():
            boot.syncs.sort()
        return boots

    for block in chunks:
        data = tail + block
        pos = 0
        while pos + 4 <= len(data):
            sig, size = data[pos:pos + 2], struct.unpack_from("<H", data, pos + 2)[0]
            is_boot = sig == b"\xb0\xbb" and size == 48
            is_sync = sig == b"Ts" and size == 32
            if not (is_boot or is_sync):
                if errors is not None:
                    errors.append(f"timesync: unknown record at {offset + pos}")
                return sorted_boots()
            if pos + size > len(data):
                break
            if is_boot:
                u = str(uuid.UUID(bytes=data[pos + 8:pos + 24])).upper()
                numer, denom, boot_ns = struct.unpack_from("<IIq", data, pos + 24)
                cur = boots.setdefault(u, Boot(u, numer, denom, boot_ns))
            elif cur is not None:
                cur.syncs.append(struct.unpack_from("<Qq", data, pos + 8))
            elif errors is not None:
                errors.append(f"timesync: clock record has no preceding boot at {offset + pos}")
                return sorted_boots()
            pos += size
        offset += pos
        tail = data[pos:]
    if tail and errors is not None:
        errors.append(f"timesync: truncated record at {offset}")
    return sorted_boots()


def merge(parts: list[dict[str, Boot]]) -> dict[str, Boot]:
    out: dict[str, Boot] = {}
    for part in parts:
        for u, b in part.items():
            dest = out.get(u)
            if dest is None:
                out[u] = Boot(u, b.numer, b.denom, b.boot_ns, b.syncs.copy())
            else:
                dest.syncs.extend(b.syncs)
    for boot in out.values():
        boot.syncs.sort()
    return out
