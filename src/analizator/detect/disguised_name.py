"""Conservative name-only heuristic. It never interprets or executes the file."""
import re

_DOCUMENT = r"pdf|docx?|docm|rtf|xlsx?|xlsm|pptx?|pptm|od[stp]|txt|csv|jpe?g|png"
_PROGRAM = r"cmd|bat|exe|com|scr|pif|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi"
_MASK = re.compile(rf"\.(?P<display>{_DOCUMENT})[^\S\r\n]*\.(?P<actual>{_PROGRAM})\Z", re.I | re.ASCII)


def extensions(path: str) -> tuple[str, str] | None:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].rstrip(" .")
    match = _MASK.search(name)
    return (match["display"].lower(), match["actual"].lower()) if match else None
