# FILE: src/analizator/unpack/names.py
"""Output names for unpacked members (T-048): member names come from a hostile archive.

A name becomes a relative path of plain components under the output folder, or is refused:
no absolute paths, drive letters, "..", control characters, or names Windows cannot hold.
"""
import re
import unicodedata

MAX_NAME = 1024
MAX_DEPTH = 32
MAX_COMPONENT = 255  # bytes (UTF-8), the limit of APFS, ext4 and NTFS
_WIN_BAD = set('<>:"|?*')
_WIN_RESERVED = re.compile(r"(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?", re.IGNORECASE)
_SUFFIXES = (".gz", ".gzip", ".bz2", ".bzip2", ".xz", ".zst", ".zstd", ".lz4")
_TAR_SHORT = {".tgz": ".tar", ".tbz": ".tar", ".tbz2": ".tar", ".txz": ".tar", ".tzst": ".tar"}


class UnsafeName(ValueError):
    """The member name cannot become a file name under the output folder."""


def _component(part: str, name: str) -> str:
    if part == "..":
        raise UnsafeName(f"{name!r}: '..' leaves the output folder")
    if any(ord(c) < 32 or ord(c) == 127 for c in part):
        raise UnsafeName(f"{name!r}: control characters in the name")
    if any(unicodedata.category(c) in ("Cf", "Cs", "Co") for c in part):
        # Bidi overrides and invisible characters disguise the real name or extension on the host.
        raise UnsafeName(f"{name!r}: invisible or bidi-control characters in the name")
    if _WIN_BAD & set(part):
        raise UnsafeName(f"{name!r}: characters < > : \" | ? * are not allowed")
    if part[-1] in " ." or _WIN_RESERVED.fullmatch(part):
        raise UnsafeName(f"{name!r}: {part!r} is not a valid file name on Windows")
    if len(part.encode("utf-8", "surrogatepass")) > MAX_COMPONENT:
        raise UnsafeName(f"{name[:80]!r}: a name component is longer than {MAX_COMPONENT} bytes")
    return part


def safe_parts(name: str) -> tuple[str, ...]:
    """Path components for member `name` ('/' and '\\' both separate); UnsafeName if refused."""
    if type(name) is not str or not name or len(name) > MAX_NAME:
        raise UnsafeName("empty or overlong member name")
    if name[0] in "/\\" or re.match(r"[A-Za-z]:", name):
        raise UnsafeName(f"{name!r}: absolute path")
    parts = [p for p in re.split(r"[/\\]", name) if p not in ("", ".")]
    if not parts:
        raise UnsafeName(f"{name!r}: no file name")
    if len(parts) > MAX_DEPTH:
        raise UnsafeName(f"{name[:80]!r}: more than {MAX_DEPTH} folders deep")
    return tuple(_component(p, name) for p in parts)


def single_name(archive_name: str) -> str:
    """Output name for a single compressed stream: disk.raw.gz -> disk.raw, x.tgz -> x.tar, x -> x.out."""
    low = archive_name.lower()
    for suf, repl in _TAR_SHORT.items():
        if low.endswith(suf) and len(archive_name) > len(suf):
            return archive_name[: -len(suf)] + repl
    for suf in _SUFFIXES:
        if low.endswith(suf) and len(archive_name) > len(suf):
            return archive_name[: -len(suf)]
    return archive_name + ".out"
