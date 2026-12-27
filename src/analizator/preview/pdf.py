# FILE: src/analizator/preview/pdf.py
"""PDF structure analyzer (T-044c): active content, actions, embedded files and links, never run.

The file is scanned object by object (pdf_struct), not opened by a PDF reader, so broken or
hostile files are still analysed. JavaScript is shown as plain text only.
"""
import hashlib
import re
from collections.abc import Iterator

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.pdf_lex import PdfObject, name_text, text, value_after
from analizator.preview.pdf_struct import PdfDoc, parse
from analizator.preview.plugin import Options, Source, read_all

NAME = "pdf"
MAX_JS = 1 << 20
# keyword -> (severity, what it means)
KEYWORDS: dict[bytes, tuple[str, str]] = {
    b"JS": ("high", "JavaScript code"),
    b"JavaScript": ("high", "JavaScript action or name tree"),
    b"Launch": ("high", "Launch action: starts a program or opens a file"),
    b"OpenAction": ("medium", "action run when the document opens"),
    b"AA": ("medium", "additional actions run on events (open, close, page, field)"),
    b"EmbeddedFile": ("medium", "embedded file"),
    b"XFA": ("medium", "XFA form (scriptable XML forms)"),
    b"RichMedia": ("medium", "RichMedia (Flash/video) content"),
    b"SubmitForm": ("medium", "form data sent to a URL"),
    b"ImportData": ("medium", "imports form data from a file"),
    b"GoToR": ("medium", "opens another (remote) PDF"),
    b"GoToE": ("medium", "opens an embedded PDF"),
    b"JBIG2Decode": ("low", "JBIG2 image filter (history of decoder exploits)"),
    b"AcroForm": ("low", "interactive form"),
    b"URI": ("low", "link to a URL"),
    b"ObjStm": ("info", "object streams (objects hidden inside compressed streams)"),
    b"Encrypt": ("info", "document is encrypted (strings and streams may be unreadable)"),
}


def probe(head: bytes, name: str) -> int:
    pos = head.find(b"%PDF-", 0, 1024)
    if pos == 0:
        return 95
    return 70 if pos > 0 else (10 if name.lower().endswith(".pdf") else 0)


def _has(obj: PdfObject, key: bytes) -> bool:
    return re.search(rb"/" + re.escape(key) + rb"(?![^\s/<>\[\]()%{}])", obj.body) is not None


def _string_or_stream(doc: PdfDoc, obj: PdfObject, key: bytes) -> bytes | None:
    val = value_after(obj.body, key)
    if val is None:
        return None
    if val[0] == "str":
        return val[1]  # type: ignore[return-value]
    if val[0] == "ref":
        target = doc.get(val[1])  # type: ignore[arg-type]
        if target is not None:
            data = doc.stream(target)
            return data if data is not None else target.body
    return None


def _where(obj: PdfObject) -> str:
    return f"obj {obj.num} {obj.gen}" + (" (in object stream)" if obj.in_objstm else "")


def _findings(doc: PdfDoc, counts: dict[bytes, int]) -> list[dict[str, str]]:
    out = [blocks.finding(KEYWORDS[k][0], k.decode(), f"{KEYWORDS[k][1]} ({n}x)") for k, n in counts.items() if n]
    if (counts[b"OpenAction"] or counts[b"AA"]) and (counts[b"JS"] or counts[b"JavaScript"]):
        out.insert(0, blocks.finding("high", "auto_javascript",
                                     "automatic action together with JavaScript: code can run on open"))
    tree = [o for o in doc.objects.values() if re.search(rb"/JavaScript\s*(<<|\d+\s+\d+\s+R)", o.body)]
    if tree:
        out.insert(0, blocks.finding("high", "document_javascript",
                                     "document-level JavaScript (name tree): runs when the document opens",
                                     _where(tree[0])))
    obf = [o for o in doc.objects.values() if o.obfuscated]
    if obf:
        out.append(blocks.finding("medium", "obfuscated_names", f"names written with #xx escapes in {len(obf)} "
                                  "objects (common in malicious PDFs)", _where(obf[0])))
    if doc.header_offset != 0:
        where = "missing" if doc.header_offset < 0 else f"at offset {doc.header_offset}"
        out.append(blocks.finding("low", "header", f"%PDF header {where} (polyglot or damaged file)"))
    if doc.trailing_bytes:
        out.append(blocks.finding("low", "trailing_data", f"{doc.trailing_bytes} bytes after the last %%EOF"))
    if doc.eof_markers > 1:
        out.append(blocks.finding("info", "incremental_updates",
                                  f"{doc.eof_markers - 1} incremental updates (content changed after creation)"))
    errs = [o for o in doc.objects.values() if o.stream_error]
    if errs:
        out.append(blocks.finding("low", "broken_streams", f"{len(errs)} streams could not be decoded",
                                  _where(errs[0])))
    return out


def _info(doc: PdfDoc) -> list[tuple[str, str]]:
    keys = (b"Title", b"Author", b"Subject", b"Creator", b"Producer", b"CreationDate", b"ModDate")
    out = []
    for obj in doc.objects.values():
        if _has(obj, b"Producer") or _has(obj, b"Creator"):
            for k in keys:
                v = value_after(obj.body, k)
                if v is not None and v[0] == "str":
                    out.append((f"{k.decode()} ({_where(obj)})", text(v[1])))  # type: ignore[arg-type]
    return out[:200]


def _embedded(doc: PdfDoc) -> list[list[object]]:
    names: dict[tuple[int, int], str] = {}
    for obj in doc.objects.values():
        m = re.search(rb"/EF\s*<<[^>]*?/(?:UF|F)\s+(\d+)\s+(\d+)\s+R", obj.body)
        if m:
            name = value_after(obj.body, b"UF") or value_after(obj.body, b"F")
            label = text(name[1]) if name and name[0] == "str" else ""  # type: ignore[arg-type]
            names[(int(m.group(1)), int(m.group(2)))] = label
    rows: list[list[object]] = []
    for obj in doc.objects.values():
        if re.search(rb"/Type\s*/EmbeddedFile\b", obj.body):
            data = doc.stream(obj) or b""
            sub = value_after(obj.body, b"Subtype")
            rows.append([names.get((obj.num, obj.gen), ""), len(data), hashlib.sha256(data).hexdigest(),
                         name_text(sub[1]) if sub and isinstance(sub[1], bytes) and sub[0] == "name" else "",
                         _where(obj)])
    return rows


def _extracts(doc: PdfDoc) -> list[Block]:
    out: list[Block] = []
    uris = [[text(u), _where(o)] for o in doc.objects.values() if _has(o, b"URI")
            for u in [_string_or_stream(doc, o, b"URI")] if u is not None]
    if uris:
        out.append(blocks.table("Links (not opened)", ["URI", "Location"], uris))
    launch = [[text(f), _where(o)] for o in doc.objects.values() if _has(o, b"Launch")
              for f in [_string_or_stream(doc, o, b"F")] if f is not None]
    if launch:
        out.append(blocks.table("Launch targets", ["Target", "Location"], launch))
    files = _embedded(doc)
    if files:
        out.append(blocks.table("Embedded files (not extracted)",
                                ["Name", "Size", "SHA-256", "Type", "Location"], files))
    js = []
    for o in doc.objects.values():
        code = _string_or_stream(doc, o, b"JS") if _has(o, b"JS") else None
        if code is not None:
            js.append(f"// {_where(o)}\n{text(code)}")
    if js:
        body = "\n\n".join(js)
        out.append(blocks.text("JavaScript (shown as text, never run)", body[:MAX_JS], "pdf", len(body) > MAX_JS))
    return out


def inspect_structure(data: bytes) -> dict[str, object]:
    """Report indicators only. No page decoder, attachment extraction or active content."""
    doc = parse(data)
    counts = {key: sum(_has(obj, key) for obj in doc.objects.values()) for key in KEYWORDS}
    warnings = list(doc.errors[:12])
    if not doc.eof_markers:
        warnings.append("PDF has no EOF marker")
    if not doc.objects:
        warnings.append("No PDF objects could be read")
    if re.search(rb"/Encrypt\s+\d+\s+\d+\s+R", data):
        warnings.append("PDF is encrypted; coverage is limited")
    return {"version": doc.version or "?", "objects": len(doc.objects),
            "indicators": [f"{item['kind']}: {item['detail']}" for item in _findings(doc, counts)],
            "warnings": warnings}


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = read_all(src, opts)
    doc = parse(data)
    counts = {k: sum(1 for o in doc.objects.values() if _has(o, k)) for k in KEYWORDS}
    pages = sum(1 for o in doc.objects.values() if re.search(rb"/Type\s*/Page(?![a-zA-Z])", o.body))
    props: list[tuple[str, object]] = [
        ("version", doc.version or "?"), ("size", doc.size), ("objects", len(doc.objects)),
        ("pages", pages), ("encrypted", bool(counts[b"Encrypt"])), ("%%EOF markers", doc.eof_markers),
        ("duplicate object numbers", doc.duplicates), *(("warning", e) for e in doc.errors), *_info(doc)]
    extracts = _extracts(doc)  # decodes streams first, so broken ones are counted in the findings
    yield blocks.properties("PDF", props)
    yield blocks.findings("Findings", _findings(doc, counts))
    from analizator.preview.pdf_view import page_blocks

    yield from page_blocks(data, opts.page)
    yield from extracts
