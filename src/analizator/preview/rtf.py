# FILE: src/analizator/preview/rtf.py
"""RTF preview plugin (T-055a): plain text, document info, fields, pictures and OLE objects.

Own parser (preview/rtf_parse.py), nothing is rendered: embedded objects and pictures are only
hashed and listed. Findings cover the RTF exploit patterns (Equation Editor, Package, \\objupdate,
linked objects, DDE fields, remote INCLUDEPICTURE/INCLUDETEXT, non-standard header, \\bin payloads).
"""
import hashlib
import re
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, Source, read_all
from analizator.preview.rtf_parse import RtfDoc, parse
from analizator.preview.rtf_words import ole1

NAME = "rtf"
EXPLOIT_CLASSES = ("equation", "msequation", "eqnedt", "package", "htmlfile", "word.document", "excel.sheet",
                   "powerpoint", "otkloadr", "forms.", "script")
FIELD_URL = re.compile(r"(?i)\b(HYPERLINK|INCLUDEPICTURE|INCLUDETEXT|LINK|IMPORT)\b[^\"]*\"([^\"]{1,2048})\"")
DDE = re.compile(r"(?i)^\s*DDE(AUTO)?\b")


def probe(head: bytes, name: str) -> int:
    if head.startswith(b"{\\rtf"):
        return 95
    if head.startswith(b"{\\rt"):  # Word opens any "{\rt" header: used to dodge filters
        return 90
    return 30 if name.lower().endswith(".rtf") and head.lstrip()[:1] == b"{" else 0


def links(doc: RtfDoc) -> list[list[str]]:
    out = []
    for f in doc.fields:
        m = FIELD_URL.search(f)
        if m:
            out.append([m.group(1).upper(), m.group(2)])
    return out


def to_text(data: bytes) -> tuple[str, list[list[str]]]:
    """Plain text of an RTF body (mail: PST/MSG compressed RTF); encapsulated HTML becomes text too."""
    doc = parse(data)
    text = doc.plain()
    found = links(doc)
    if doc.fromhtml:
        from analizator.preview.html_text import html_to_text

        text, html_links, _, _ = html_to_text(text)
        found += [list(x) for x in html_links]
    return text, found


def _object_rows(doc: RtfDoc) -> tuple[list[list[Any]], list[dict[str, str]]]:
    rows, found = [], []
    for i, o in enumerate(doc.objects):
        data = o.get("data", b"")
        data = data if isinstance(data, bytes) else b""
        meta = ole1(data) if data else {}
        cls = str(o.get("class") or meta.get("ole1_class", ""))
        rows.append([i + 1, o.get("kind") or "?", cls, meta.get("package_path", ""), len(data),
                     hashlib.sha256(data).hexdigest() if data else "", "yes" if o.get("update") else ""])
        low = cls.lower()
        sev = "high" if low.startswith(EXPLOIT_CLASSES) else "medium"
        found.append(blocks.finding(sev, "rtf_object", f"embedded OLE object {cls or '(no class)'} "
                                    f"{o.get('kind') or ''} {meta.get('package_path', '')}".strip(), f"object {i + 1}"))
        if o.get("update"):
            found.append(blocks.finding("high", "rtf_objupdate", "\\objupdate: the object is activated when the "
                                        "document opens (CVE-2017-0199/11882 pattern)", f"object {i + 1}"))
        if o.get("kind") in ("objlink", "objautlink"):
            found.append(blocks.finding("medium", "rtf_linked_object", f"linked object {o.get('name', '')}"[:500],
                                        f"object {i + 1}"))
    return rows, found


def findings(doc: RtfDoc, head: bytes) -> list[dict[str, str]]:
    out = []
    if not head.startswith(b"{\\rtf1"):
        out.append(blocks.finding("medium", "rtf_nonstandard_header", f"header {head[:12]!r}: Word still opens it; "
                                  "used to evade filters"))
    if doc.unbalanced:
        out.append(blocks.finding("low", "rtf_unbalanced", f"{doc.unbalanced} unbalanced braces"))
    if doc.too_deep:
        out.append(blocks.finding("medium", "rtf_deep_nesting", "group nesting over 1000: parsing stopped"))
    if "bin" in doc.words:
        out.append(blocks.finding("low", "rtf_bin", "\\bin raw binary data (skipped)"))
    for f in doc.fields:
        if DDE.match(f):
            out.append(blocks.finding("high", "rtf_dde", f"DDE field: {f}"))
        elif re.match(r"(?i)\s*(INCLUDEPICTURE|INCLUDETEXT|IMPORT)\b.*\b(https?|file)://|\\\\", f):
            out.append(blocks.finding("medium", "rtf_remote_include", f"remote include (loaded on open): {f}"))
    return out


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = read_all(src, opts)
    doc = parse(data)
    obj_rows, obj_found = _object_rows(doc)
    text, found_links = to_text(data) if doc.fromhtml else (doc.plain(), links(doc))
    props: list[tuple[str, Any]] = [("format", "RTF" + (" (encapsulated HTML)" if doc.fromhtml else "")),
                                    ("code page", doc.codepage), ("characters", len(text)),
                                    ("pictures", len(doc.pictures)), ("objects", len(doc.objects)),
                                    ("fields", len(doc.fields))]
    props += sorted(doc.info.items())
    yield blocks.properties("RTF document", props)
    yield blocks.findings("Findings", findings(doc, data[:16]) + obj_found)
    if obj_rows:
        yield blocks.table("Embedded objects (not extracted)", ["#", "Kind", "Class", "Package file", "Size",
                                                                "SHA-256", "Auto update"], obj_rows)
    if doc.pictures:
        yield blocks.table("Pictures (not rendered)", ["#", "Format", "Width", "Height", "Size", "SHA-256"],
                           [[i + 1, p["format"], p.get("picw", ""), p.get("pich", ""), p["size"], p["sha256"]]
                            for i, p in enumerate(doc.pictures)])
    if found_links:
        yield blocks.table("Links and remote resources (not opened)", ["Kind", "URL"], found_links)
    if doc.fields:
        yield blocks.table("Fields", ["#", "Instruction"], [[i + 1, f] for i, f in enumerate(doc.fields)])
    yield blocks.text("Text", text, f"cp{doc.codepage}")
