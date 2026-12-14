# FILE: src/analizator/preview/pdf_view.py
"""PDF page viewer (T-044d): PDFium renders ONE page to raw RGBA inside the worker.

Forms are never initialised (no init_forms), so PDFium runs no JavaScript or XFA; annotations
are drawn without form widgets. Only pixels and the page's plain text leave the worker.
"""
from analizator.preview import blocks
from analizator.preview.blocks import Block

MAX_WIDTH = 1400
MAX_SCALE = 4.0
MAX_PAGE_TEXT = 200_000


def _rgba(bitmap: object) -> tuple[int, int, bytes]:
    w, h, stride = bitmap.width, bitmap.height, bitmap.stride  # type: ignore[attr-defined]
    buf = bytes(bitmap.buffer)  # type: ignore[attr-defined]
    if stride == w * 4:
        return w, h, buf[:w * h * 4]
    return w, h, b"".join(buf[y * stride:y * stride + w * 4] for y in range(h))


def page_blocks(data: bytes, page: int) -> list[Block]:
    try:
        import pypdfium2 as pdfium
        import pypdfium2.raw as raw
    except ImportError:
        return [{"type": "error", "message": "page view needs pypdfium2 (reinstall analizator)"}]
    try:
        doc = pdfium.PdfDocument(data)
    except pdfium.PdfiumError as exc:
        return [{"type": "error", "message": f"PDFium cannot open the document: {exc}"[:500]}]
    try:
        pages = len(doc)
        if pages == 0:
            return [{"type": "error", "message": "document has no pages"}]
        index = min(page, pages - 1)
        pg = doc[index]
        width = max(1.0, pg.get_width())
        scale = min(MAX_SCALE, MAX_WIDTH / width)
        if pg.get_height() * scale * width * scale > blocks.MAX_PIXELS:
            scale = (blocks.MAX_PIXELS / (pg.get_height() * width)) ** 0.5
        bitmap = pg.render(scale=scale, may_draw_forms=False, rev_byteorder=True,
                           force_bitmap_format=raw.FPDFBitmap_BGRA)
        w, h, px = _rgba(bitmap)
        textpage = pg.get_textpage()
        body = textpage.get_text_range()[:MAX_PAGE_TEXT]
        return [blocks.nav(index, pages, "page"), blocks.image(f"Page {index + 1}", w, h, px),
                blocks.text(f"Page {index + 1} text", body, "pdf")]
    except pdfium.PdfiumError as exc:
        return [{"type": "error", "message": f"PDFium cannot render the page: {exc}"[:500]}]
    finally:
        doc.close()
