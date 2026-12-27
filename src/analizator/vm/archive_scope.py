"""Small archive admission check; decompression only happens in the guest worker."""
from analizator.imageio.archive import archive_format

SUFFIXES = (".tar", ".gz", ".tgz", ".zip", ".7z", ".rar", ".arj")
FORMATS = ("tar", "gzip", "zip", "7z", "rar", "arj")


def named_archive(path: object) -> bool:
    return isinstance(path, str) and path.casefold().endswith(SUFFIXES)


def identify(head: bytes) -> str | None:
    if head.startswith(b"\x60\xea") and len(head) >= 4 and 30 <= int.from_bytes(head[2:4], "little") <= 2600:
        return "arj"
    kind = archive_format(head)
    return kind if kind in FORMATS else None
