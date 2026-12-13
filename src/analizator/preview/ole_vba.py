# FILE: src/analizator/preview/ole_vba.py
"""VBA macro source from an OLE2 VBA project (MS-OVBA), as TEXT only (T-044f). Never run.

decompress() implements MS-OVBA 2.4.1 with output and offset checks; modules() reads the
compressed `dir` stream for module stream names and source offsets.
"""
import re
import struct
from typing import Any

from analizator.preview import blocks

MAX_OUT = 8 << 20
AUTOEXEC = ("AutoOpen", "Auto_Open", "AutoExec", "AutoClose", "Auto_Close", "AutoNew", "Document_Open",
            "DocumentOpen", "Document_Close", "Document_New", "Workbook_Open", "Workbook_Activate",
            "Workbook_BeforeClose", "Presentation_Open", "UserForm_Initialize")
SUSPICIOUS = ("Shell", "WScript.Shell", "CreateObject", "GetObject", "URLDownloadToFile", "XMLHTTP", "WinHttp",
              "ADODB.Stream", "SaveToFile", "Environ", "powershell", "cmd.exe", "mshta", "rundll32", "regsvr32",
              "CallByName", "StrReverse", "VirtualAlloc", "RtlMoveMemory", "CreateThread", "Lib \"kernel32",
              "ExecuteExcel4Macro", "MacScript", "AppleScriptTask", "Base64", "Chr(", "Kill ", "Put #")


class VbaError(ValueError):
    pass


def decompress(data: bytes) -> bytes:
    if not data or data[0] != 1:
        raise VbaError("not a compressed VBA container")
    out = bytearray()
    pos = 1
    while pos + 2 <= len(data):
        header = struct.unpack("<H", data[pos:pos + 2])[0]
        end = min(len(data), pos + (header & 0x0FFF) + 3)
        pos += 2
        if not header & 0x8000:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        start = len(out)
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[pos])
                    pos += 1
                    continue
                token = struct.unpack("<H", data[pos:pos + 2].ljust(2, b"\0"))[0]
                pos += 2
                count = max((len(out) - start - 1).bit_length(), 4)
                offset = (token >> (16 - count)) + 1
                if offset > len(out) - start:
                    raise VbaError("copy token points before the chunk")
                for _ in range((token & (0xFFFF >> count)) + 3):
                    out.append(out[-offset])
        if len(out) > MAX_OUT:
            raise VbaError("VBA source over the size limit")
    return bytes(out)


def modules(dir_stream: bytes) -> tuple[str, list[tuple[str, int]]]:
    """(codec, [(module stream name, source offset)]) from a decompressed dir stream."""
    data = decompress(dir_stream)
    pos, codec = 0, "cp1252"
    mods: list[tuple[str, int]] = []
    name, offset = "", 0
    while pos + 6 <= len(data):
        rid, size = struct.unpack("<HI", data[pos:pos + 6])
        pos += 6
        if rid == 0x0009:  # PROJECTVERSION: the size field lies (always 6 bytes follow)
            pos += 6
            continue
        value = data[pos:pos + size]
        pos += size
        if rid == 0x0003 and size == 2:
            codec = f"cp{struct.unpack('<H', value)[0]}"
        elif rid == 0x001A:
            name = value.decode("latin-1")
        elif rid == 0x0031 and size == 4:
            offset = struct.unpack("<I", value)[0]
        elif rid == 0x002B:
            mods.append((name, offset))
        elif rid == 0x0010:
            break
    return codec, mods[:1000]


def source_text(raw: bytes, codec: str) -> str:
    try:
        return raw.decode(codec, errors="replace")
    except LookupError:
        return raw.decode("cp1252", errors="replace")


def findings(code: str, where: str) -> list[dict[str, str]]:
    auto = [k for k in AUTOEXEC if re.search(r"\b" + re.escape(k) + r"\b", code, re.IGNORECASE)]
    sus = [k for k in SUSPICIOUS if k.lower() in code.lower()]
    out = []
    if auto:
        out.append(blocks.finding("high" if sus else "medium", "vba_autoexec",
                                  f"runs automatically: {', '.join(auto)}", where))
    if sus:
        out.append(blocks.finding("high" if auto else "medium", "vba_suspicious",
                                  f"suspicious calls: {', '.join(sus[:20])}", where))
    return out


def extract(ole: Any) -> tuple[str, list[dict[str, str]]]:
    """All VBA projects in an olefile.OleFileIO: (source text, findings)."""
    texts: list[str] = []
    found: list[dict[str, str]] = []
    for path in ole.listdir():
        if path[-1].lower() != "dir" or len(path) < 2 or path[-2].upper() != "VBA":
            continue
        base = path[:-1]
        try:
            codec, mods = modules(ole.openstream(path).read())
        except (VbaError, OSError, struct.error) as exc:
            found.append(blocks.finding("low", "vba_unreadable", f"VBA dir stream: {exc}", "/".join(path)))
            continue
        for name, offset in mods:
            where = "/".join([*base, name])
            try:
                code = source_text(decompress(ole.openstream([*base, name]).read()[offset:]), codec)
            except (VbaError, OSError, struct.error) as exc:
                found.append(blocks.finding("low", "vba_unreadable", f"module {name}: {exc}", where))
                continue
            texts.append(f"' ===== {where} =====\n{code}")
            found += findings(code, where)
    return "\n\n".join(texts), found
