"""Read each file header once. Store bounded text only for selected text extensions."""
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.signatures import HEADER_LEN, identify

TEXT_LIMIT = 64 << 10
TEXT_EXT = frozenset("txt md markdown log csv tsv json xml html htm ini cfg conf yaml yml rst".split())


def describe(fs: Any, entry: FileEntry) -> tuple[str, str]:
    if not entry.allocated or entry.kind != "file" or not entry.size:
        return "", ""
    text = entry.path.rpartition(".")[2].lower() in TEXT_EXT
    size = min(entry.size, TEXT_LIMIT if text else HEADER_LEN)
    try:
        read = getattr(fs, "read_header", None)
        data = read(entry, size) if read else fs.read(entry.path, 0, size)
    except (OSError, ValueError, RuntimeError, AttributeError):
        return "unavailable", ""
    sig = identify(data[:HEADER_LEN])
    magic = f"{sig.name} ({sig.category})" if sig else "unknown"
    if not text:
        return magic, ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return magic, data.decode("utf-16", "replace")
    return magic, "" if b"\0" in data else data.decode("utf-8-sig", "replace")
