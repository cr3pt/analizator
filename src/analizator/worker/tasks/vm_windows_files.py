"""Small static checks for Windows batch files and Shell Links. Never resolve a target."""
import ntpath
import re

from analizator.artifacts.windows_links import CLSID, MAX_LINK, Cursor, shell_link
from analizator.preview.text import detect

SCRIPT_LIMIT = 256 << 10
LINE_LIMIT = 8192
FINDING_LIMIT = 8
LNK_HEADER = b"L\0\0\0" + CLSID

TOOLS = {
    "powershell": "PowerShell",
    "pwsh": "PowerShell",
    "mshta": "HTML application host",
    "wscript": "Windows Script Host",
    "cscript": "Windows Script Host",
    "rundll32": "DLL loader",
    "regsvr32": "DLL registration",
    "curl": "network transfer command",
    "bitsadmin": "BITS transfer tool",
    "certutil": "certificate or file utility",
    "schtasks": "task scheduler",
}
COMMAND = re.compile(r'^\s*@?\s*(?:call\s+)?(?:"([^"\r\n]+)"|([^\s&|()<>"]+))', re.I)
COMMENT = re.compile(r"^\s*@?\s*(?:rem(?:\s|$)|:)", re.I)


def _tool(command):
    return ntpath.basename(command).casefold().removesuffix(".exe")


def _segments(line):
    """Split only literal unquoted separators. Do not expand variables or evaluate CMD syntax."""
    start = 0
    quoted = escaped = False
    for i, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "^" and not quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char in "&|()":
            yield line[start:i]
            start = i + 1
    yield line[start:]


def _batch(blob):
    prefix = blob[:SCRIPT_LIMIT]
    codec, _ = detect(prefix)
    partial = len(prefix) < len(blob)
    try:
        body = prefix.decode(codec)
    except UnicodeError:
        body = prefix.decode(codec, "replace")
        partial = True
    if "\0" in body or any(ord(c) < 32 and c not in "\r\n\t" for c in body):
        return "CMD/BAT", ["Unsupported or binary script encoding"], True
    findings = []
    for line, raw in enumerate(body.splitlines(), 1):
        if len(raw) > LINE_LIMIT:
            partial = True
        if COMMENT.match(raw):
            continue
        for part in _segments(raw[:LINE_LIMIT]):
            match = COMMAND.match(part)
            if match is None:
                continue
            tool = _tool(match[1] or match[2])
            if tool not in TOOLS:
                continue
            if len(findings) == FINDING_LIMIT:
                return "CMD/BAT", findings, True
            if tool in ("powershell", "pwsh"):
                from analizator.worker.tasks.vm_powershell import inline_network, launcher_indicator

                arguments = part[match.end():]
                clue = launcher_indicator(arguments)
                network, limited = inline_network(arguments)
                partial |= limited
                if clue or network:
                    details = [f"line {line}: {clue}"] if clue else []
                    details.extend(f"line {line}: {detail.partition(': ')[2]}" for detail in network)
                    left = FINDING_LIMIT - len(findings)
                    findings.extend(details[:left])
                    if len(details) > left:
                        return "CMD/BAT", findings, True
                    continue
            fragment = part.strip()
            findings.append(f"line {line}: {TOOLS[tool]}: {fragment[:70]}")
            if len(fragment) > 70:
                findings[-1] += "…"
    return "CMD/BAT", findings, partial


def _link(blob):
    if len(blob) > MAX_LINK:
        return "LNK", ["Shell Link exceeds parsing limit"], True
    try:
        fields = shell_link(Cursor(blob))
    except (ValueError, OverflowError):
        return "LNK", ["Unreadable Shell Link structure"], True
    targets = [(key, fields[key]) for key in ("local_base_path", "network_share", "relative_path")
               if fields.get(key)]
    findings = []
    partial = bool(fields.get("strings_truncated")) or not targets
    labels = {"local_base_path": "Recorded local path", "network_share": "Recorded network share",
              "relative_path": "Recorded relative path"}
    for key, value in targets:
        findings.append(f"{labels[key]}: {value}")
    if fields.get("common_suffix"):
        findings.append(f"Recorded path suffix: {fields['common_suffix']}")
    if not targets:
        findings.append("Target unavailable in the parsed fields (not resolved)")
    if arguments := fields.get("arguments"):
        findings.append(f"Recorded arguments: {arguments}")
    tools = {_tool(value) for _, value in targets}
    if tools & TOOLS.keys():
        findings.append("Target names a script host or system utility")
    if arguments and tools & {"powershell", "pwsh"}:
        from analizator.worker.tasks.vm_powershell import launcher_indicator

        if clue := launcher_indicator(arguments):
            findings.append(clue)
    return "LNK", findings, partial


def inspect_windows(blob, name):
    """Return bounded clues, not a verdict or a complete script interpreter."""
    lower = name.casefold().rstrip(" .")
    if blob.startswith(LNK_HEADER) or lower.endswith(".lnk"):
        return _link(blob)
    if lower.endswith((".cmd", ".bat")):
        return _batch(blob)
    return None
