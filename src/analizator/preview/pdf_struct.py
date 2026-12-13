# FILE: src/analizator/preview/pdf_struct.py
"""PDF objects found by scanning (not by trusting the xref), including object streams (T-044c)."""
import re
from dataclasses import dataclass, field

from analizator.preview.pdf_lex import (
    MAX_OBJECTS,
    MAX_TOTAL_OUT,
    OBJ_RE,
    PdfObject,
    decode_stream,
    normalise_names,
)

STREAM_RE = re.compile(rb"stream(\r\n|\n|\r)")


@dataclass
class PdfDoc:
    size: int
    version: str = ""
    header_offset: int = -1
    eof_markers: int = 0
    trailing_bytes: int = 0
    objects: dict[tuple[int, int], PdfObject] = field(default_factory=dict)
    duplicates: int = 0
    errors: list[str] = field(default_factory=list)
    budget: list[int] = field(default_factory=lambda: [MAX_TOTAL_OUT])

    def stream(self, obj: PdfObject) -> bytes | None:
        if obj.raw_stream is None:
            return None
        if obj.stream is None and not obj.stream_error:
            try:
                obj.stream = decode_stream(obj.raw_stream, obj.body, self.budget)
            except (ValueError, OSError) as exc:  # zlib.error is an Exception subclass of its own
                obj.stream_error = str(exc)[:200]
            except Exception as exc:  # noqa: BLE001 - zlib.error, binascii.Error
                obj.stream_error = f"{type(exc).__name__}: {exc}"[:200]
        return obj.stream

    def get(self, ref: tuple[int, int]) -> PdfObject | None:
        return self.objects.get(ref) or self.objects.get((ref[0], 0))


def _split(data: bytes, start: int, end: int) -> tuple[bytes, bytes | None]:
    chunk = data[start:end]
    m = STREAM_RE.search(chunk)
    if m is None:
        return chunk, None
    body = chunk[:m.start()]
    raw = chunk[m.end():]
    stop = raw.rfind(b"endstream")
    raw = raw[:stop] if stop >= 0 else raw
    length = re.search(rb"/Length\s+(\d{1,12})(?!\s+\d+\s+R)", body)
    if length is not None and int(length.group(1)) <= len(raw):
        return body, raw[:int(length.group(1))]
    for eol in (b"\r\n", b"\n", b"\r"):  # the EOL before endstream is not part of the data
        if raw.endswith(eol):
            return body, raw[:-len(eol)]
    return body, raw


def _add(doc: PdfDoc, obj: PdfObject) -> None:
    key = (obj.num, obj.gen)
    if key in doc.objects:
        doc.duplicates += 1  # incremental update or shadowing: the later one wins in readers
    doc.objects[key] = obj


def _objstm(doc: PdfDoc, host: PdfObject) -> None:
    data = doc.stream(host)
    n = re.search(rb"/N\s+(\d{1,6})", host.body)
    first = re.search(rb"/First\s+(\d{1,10})", host.body)
    if data is None or n is None or first is None:
        return
    nums = re.findall(rb"\d+", data[:int(first.group(1))])
    pairs = [(int(nums[i]), int(nums[i + 1])) for i in range(0, min(len(nums), 2 * int(n.group(1))) - 1, 2)]
    base = int(first.group(1))
    for i, (num, off) in enumerate(pairs[:MAX_OBJECTS]):
        end = base + pairs[i + 1][1] if i + 1 < len(pairs) else len(data)
        body, used = normalise_names(data[base + off:end])
        _add(doc, PdfObject(num, 0, host.offset, body, None, used, True))


def parse(data: bytes) -> PdfDoc:
    doc = PdfDoc(len(data))
    head = re.search(rb"%PDF-(\d\.\d)", data[:1024])
    if head:
        doc.version, doc.header_offset = head.group(1).decode(), head.start()
    doc.eof_markers = data.count(b"%%EOF")
    last = data.rfind(b"%%EOF")
    if last >= 0:
        doc.trailing_bytes = len(data[last + 5:].strip())
    starts = [m for _, m in zip(range(MAX_OBJECTS), OBJ_RE.finditer(data), strict=False)]
    for i, m in enumerate(starts):
        nxt = starts[i + 1].start() if i + 1 < len(starts) else len(data)
        stop = data.find(b"endobj", m.end(), nxt)
        body, raw = _split(data, m.end(), stop if stop >= 0 else nxt)
        body, used = normalise_names(body)
        _add(doc, PdfObject(int(m.group(1)), int(m.group(2)), m.start(), body, raw, used))
    for obj in list(doc.objects.values()):
        if re.search(rb"/Type\s*/ObjStm", obj.body):
            _objstm(doc, obj)
    if len(starts) >= MAX_OBJECTS:
        doc.errors.append(f"more than {MAX_OBJECTS} objects; the rest was not analysed")
    return doc
