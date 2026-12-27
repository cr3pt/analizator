"""Conservative name-only heuristic. It never interprets or executes the file."""
import re
from bisect import bisect_left

_DOCUMENT = r"pdf|docx?|docm|rtf|xlsx?|xlsm|pptx?|pptm|od[stp]|txt|csv|jpe?g|png"
_PROGRAM = r"cmd|bat|exe|com|scr|pif|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi"
_MASK = re.compile(rf"\.(?P<display>{_DOCUMENT})[^\S\r\n]*\.(?P<actual>{_PROGRAM})\Z", re.I | re.ASCII)


def extensions(path: str) -> tuple[str, str] | None:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].rstrip(" .")
    match = _MASK.search(name)
    return (match["display"].lower(), match["actual"].lower()) if match else None


def shortcut_target(path: str) -> str | None:
    """The sibling folder a Windows .lnk name resembles, NOT its actual target."""
    stem, dot, extension = path.rpartition(".")
    leaf = stem.replace("\\", "/").rsplit("/", 1)[-1]
    return stem if dot and extension.lower() == "lnk" and leaf not in ("", ".", "..") else None


def archive_shortcuts(paths: list[str], folders: list[str]) -> set[str]:
    """Recognize matching explicit and implied folders within the same archive."""
    def parts(path: str) -> tuple[str, ...]:
        items = path.replace("\\", "/").rstrip("/").split("/")
        return tuple(part.casefold() for part in items) if items and all(
            part not in ("", ".", "..") for part in items) else ()

    dirs = {key for folder in folders if (key := parts(folder))}
    for path in paths:
        key = parts(path)
        # Compare only the immediate parent here. Ancestors are populated
        # below as needed for shortcuts with a more deeply nested sibling.
        if len(key) > 1:
            dirs.add(key[:-1])
    # In sorted order, a folder or its first descendant directly follows
    # a lookup for the shortcut's stem. No full paths are created or opened.
    ordered = sorted(dirs)
    matched = set()
    for path in paths:
        stem = shortcut_target(path)
        key = parts(stem) if stem else ()
        if not key:
            continue
        i = bisect_left(ordered, key)
        if i < len(ordered) and ordered[i][:len(key)] == key:
            matched.add(path)
    return matched
