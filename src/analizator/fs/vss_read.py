# FILE: src/analizator/fs/vss_read.py
"""A shadow copy as a read-only image (T-066): reads walk the stores from the chosen one to the
newest, then fall through to the live volume, as the libvshadow format documentation describes."""
from typing import Any

from analizator.fs.vss import BLOCK, FORWARDER, OVERLAY, Desc, Store, Volume, VssError, _bit

SECTOR = 512


def _overlay(d: Desc, ov: Desc, rel: int) -> tuple[Desc | None, int, int]:
    """(descriptor to use or None, its data offset, bytes covered) for the active store's overlay."""
    sector = rel // SECTOR
    bits = ov.bitmap >> sector
    want = bits & 1
    run = 0
    while sector + run < BLOCK // SECTOR and (bits >> run) & 1 == want:
        run += 1
    size = run * SECTOR - rel % SECTOR
    if want:
        return ov, ov.offset, size
    use = None if d is ov else d
    return use, (d.relative if d.flags & FORWARDER else d.offset), size


class ShadowVolume:
    """Shadow copy `index` (1 = oldest) of the volume, as an ImageSource (read_at/info)."""

    def __init__(self, vol: Volume, index: int) -> None:
        if not 1 <= index <= len(vol.stores):
            raise VssError(f"no shadow copy {index} (the volume has {len(vol.stores)})")
        self.vol, self.index = vol, index
        self.store = vol.stores[index - 1]
        self.size = min(self.store.volume_size, vol.size) if self.store.volume_size else vol.size
        for s in vol.stores[index - 1:]:
            vol.load(s)

    def info(self) -> Any:
        from analizator.contracts.types import ImageInfo

        return ImageInfo(f"<vss {self.index}>", self.size, "vss", SECTOR)

    def read_at(self, offset: int, size: int) -> bytes:
        size = max(0, min(size, self.size - offset))
        out = bytearray()
        while len(out) < size:
            out += self._read(self.index - 1, offset + len(out), size - len(out))
        return bytes(out)

    def _read(self, i: int, off: int, n: int) -> bytes:
        stores = self.vol.stores
        s: Store = stores[i]
        assert s.fwd is not None
        key, rel = off - off % BLOCK, off % BLOCK
        d = s.fwd.get(key)
        span = BLOCK - rel
        if d is not None:
            base = d.relative if d.flags & FORWARDER else d.offset
            ov = d if d.flags & OVERLAY else d.overlay
            if ov is not None and i != self.index - 1:
                d = None if d is ov else d
            elif ov is not None:
                d, base, span = _overlay(d, ov, rel)
        n = min(n, span)
        nxt = i + 1 < len(stores)
        if d is not None:
            src = base + rel
            if d.flags & FORWARDER and nxt:
                return self._read(i + 1, src, n)
            return self.vol._read(src, n)
        if nxt:
            return self._read(i + 1, off, n)
        if i == self.index - 1 and key not in s.rev and _bit(s.current, off) and (
                s.previous is None or _bit(s.previous, off)):
            return bytes(n)  # block not in use when the copy was taken: Windows returns nothing defined
        return self.vol._read(off, n)
