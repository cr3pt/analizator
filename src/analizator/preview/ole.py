# FILE: src/analizator/preview/ole.py
"""OLE2 / Compound File preview (T-044f): .doc, .xls, .ppt, Outlook .msg and other CFB files.

olefile reads the container from memory. Macros (VBA source, XLM sheets) are shown as text and
reported; embedded objects are listed (Ole10Native: original file name and path); nothing is run.
"""
import struct
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, PreviewError, Source, read_all

NAME = "ole"
MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
META = ("title", "subject", "author", "keywords", "comments", "last_saved_by", "revision_number",
        "create_time", "last_saved_time", "last_printed", "creating_application", "company", "manager",
        "num_pages", "num_words", "total_edit_time", "security")


def probe(head: bytes, name: str) -> int:
    return 90 if head.startswith(MAGIC) else 0


def kind(ole: Any) -> str:
    if ole.exists("WordDocument"):
        return "word"
    if ole.exists("Workbook") or ole.exists("Book"):
        return "excel"
    if ole.exists("PowerPoint Document"):
        return "powerpoint"
    if ole.exists("__substg1.0_0037001F") or ole.exists("__substg1.0_0037001E") or ole.exists("__properties_version1.0"):
        return "outlook"
    if ole.exists("EncryptedPackage"):
        return "encrypted office"
    return "other"


def ole10native(data: bytes) -> str:
    """Label and source path of an embedded OLE Package object."""
    parts = data[6:2000].split(b"\0")
    return " | ".join(p.decode("cp1252", errors="replace") for p in parts[:3] if p)


def structure_findings(ole: Any, paths: list[list[str]]) -> list[dict[str, str]]:
    out = []
    for path in paths:
        name, where = path[-1], "/".join(path)
        if name == "\x01Ole10Native":
            try:
                label = ole10native(ole.openstream(path).read(4096))
            except OSError:
                label = ""
            out.append(blocks.finding("high", "ole_package", f"embedded OLE Package (file): {label}", where))
        elif name == "Equation Native":
            out.append(blocks.finding("high", "equation_editor", "Equation Editor object (CVE-2017-11882 family)",
                                      where))
        elif name in ("EncryptedPackage", "EncryptionInfo"):
            out.append(blocks.finding("info", "encrypted", "encrypted Office package (content not readable)",
                                      where))
        elif path[0] in ("ObjectPool", "MBD") and len(path) == 2:
            out.append(blocks.finding("medium", "embedded_object", "embedded OLE object", where))
    for p in paths:
        if p[-1] in ("_VBA_PROJECT", "PROJECT") and len(p) >= 2:
            out.append(blocks.finding("high", "vba_macros", "VBA macro project (never run)", "/".join(p)))
            break
    return out


def _content(ole: Any, data: bytes, what: str, opts: Options, found: list[dict[str, str]]) -> list[Block]:
    if what == "word":
        from analizator.preview.ole_doc import DocError, doc_text

        try:
            text, fields = doc_text(ole)
        except (DocError, OSError, struct.error) as exc:
            return [{"type": "error", "message": f"Word text: {exc}"[:500]}]
        found += fields
        return [blocks.text("Document text", text, "doc")] if text else []
    if what == "excel":
        from analizator.preview.ole_xls import xls_blocks

        stream = "Workbook" if ole.exists("Workbook") else "Book"
        return xls_blocks(data, ole.openstream(stream).read(), opts.page, found)
    if what == "outlook":
        from analizator.preview.mail_msg import RISKY
        from analizator.preview.ole_msg import msg_blocks

        out = msg_blocks(ole)
        for b in out:
            for row in b.get("rows", []) if b.get("title", "").startswith("Attachments") else []:
                if str(row[0]).lower().endswith(RISKY):
                    found.append(blocks.finding("medium", "risky_attachment", f"attachment: {row[0]}"))
        return out
    return []


def render(src: Source, opts: Options) -> Iterator[Block]:
    import olefile

    data = read_all(src, opts)
    try:
        ole = olefile.OleFileIO(data)
    except (OSError, ValueError, struct.error, IndexError) as exc:
        raise PreviewError(f"not a readable OLE2 file: {exc}") from exc
    try:
        paths = ole.listdir(streams=True, storages=False)[:20000]
        what = kind(ole)
        props: list[tuple[str, Any]] = [("type", what), ("streams", len(paths)), ("root CLSID", ole.root.clsid)]
        try:
            meta = ole.get_metadata()
            codec = f"cp{getattr(meta, 'codepage', None) or 1252}"
            for k in META:
                v: Any = getattr(meta, k, None)
                if isinstance(v, bytes):
                    try:
                        v = v.decode(codec, errors="replace")
                    except LookupError:
                        v = v.decode("cp1252", errors="replace")
                if v not in (None, ""):
                    props.append((k, v))
        except Exception:  # noqa: BLE001 - property sets of hostile files
            props.append(("metadata", "unreadable"))
        found = structure_findings(ole, paths)
        from analizator.preview.ole_vba import extract

        vba, vba_found = extract(ole)
        found += vba_found
        content = _content(ole, data, what, opts, found)
        yield blocks.properties("OLE2 document", props)
        yield blocks.findings("Findings", found)
        yield from content
        if vba:
            yield blocks.text("VBA macros (source shown as text, never run)", vba, "vba")
        yield blocks.table("Streams", ["Path", "Size"], [["/".join(p), ole.get_size(p)] for p in paths])
    finally:
        ole.close()
