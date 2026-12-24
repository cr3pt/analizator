"""Loss-aware xattr values for evidence export (not attributes to restore on the host)."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

MAX_XATTR_EXPORT = 1 << 20


@dataclass(frozen=True, slots=True)
class ExportXattr:
    name: str
    size: int
    value: bytes | None
    error: str | None = None

    @classmethod
    def read(cls, name: str, size: int, maximum: int, reader: Callable[[int], bytes]) -> ExportXattr:
        """Check the declared size before reading; never treat a prefix as a complete value."""
        if size < 0:
            return cls(name, 0, None, "invalid xattr size")
        if size > maximum:
            return cls(name, size, None, f"xattr larger than {maximum} bytes")
        try:
            value = bytes(reader(size)) if size else b""
        except (OSError, ValueError, RuntimeError) as exc:
            return cls(name, size, None, f"xattr read failed: {exc}"[:300])
        if len(value) != size:
            return cls(name, size, None, f"short xattr read: {len(value)} of {size} bytes")
        return cls(name, size, value)


@dataclass(frozen=True, slots=True)
class XattrRef:
    """One reader shared by preview (prefix allowed) and export (complete value only)."""

    name: str
    size: int
    read: Callable[[int], bytes]

    def preview(self, maximum: int) -> bytes:
        n = min(max(self.size, 0), maximum)
        return bytes(self.read(n)) if n else b""

    def export(self, maximum: int) -> ExportXattr:
        return ExportXattr.read(self.name, self.size, maximum, self.read)
