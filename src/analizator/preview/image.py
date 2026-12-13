# FILE: src/analizator/preview/image.py
"""Raster image preview (T-044b): Pillow decodes in the worker, the parent gets raw RGBA pixels.

Only an allow-list of formats is opened (no EPS/PS: Pillow would start Ghostscript; no PDF/SVG).
Decompression bombs are errors, not warnings. The image is shrunk before conversion, so the
pixels sent to the GUI are bounded (MAX_VIEW per side).
"""
import io
import warnings
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, PreviewError, Source, read_all

NAME = "image"
MAX_VIEW = 1600
MAX_DECODE_PIXELS = 80_000_000
FORMATS = ("PNG", "JPEG", "GIF", "BMP", "TIFF", "WEBP", "ICO", "ICNS", "PPM", "TGA", "HEIF")
MAGIC = ((b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF87a", "GIF"), (b"GIF89a", "GIF"),
         (b"BM", "BMP"), (b"II*\x00", "TIFF"), (b"MM\x00*", "TIFF"), (b"icns", "ICNS"),
         (b"\x00\x00\x01\x00", "ICO"), (b"P6", "PPM"), (b"P5", "PPM"))
HEIF_BRANDS = (b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif")
END_MARKERS = {"PNG": b"IEND\xaeB`\x82", "JPEG": b"\xff\xd9", "GIF": b";"}


def sniff(head: bytes) -> str | None:
    for magic, fmt in MAGIC:
        if head.startswith(magic):
            return fmt
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WEBP"
    if head[4:8] == b"ftyp" and head[8:12] in HEIF_BRANDS:
        return "HEIF"
    return None


def probe(head: bytes, name: str) -> int:
    fmt = sniff(head)
    if fmt is None:
        return 0
    if fmt == "BMP" and not name.lower().endswith((".bmp", ".dib")):
        return 20  # "BM" is a weak signature
    return 90


def _pil() -> Any:
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = MAX_DECODE_PIXELS
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    try:
        import pillow_heif

        pillow_heif.register_heif_opener()
    except ImportError:
        pass
    return Image


def _gps(v: Any) -> str:
    try:
        d, m, s = (float(x) for x in v)
        return f"{d + m / 60 + s / 3600:.6f}"
    except (TypeError, ValueError, ZeroDivisionError):
        return str(v)


def _exif(img: Any) -> list[tuple[str, Any]]:
    from PIL import ExifTags

    out: list[tuple[str, Any]] = []
    try:
        exif = img.getexif()
    except Exception:  # noqa: BLE001 - malformed EXIF must not stop the preview
        return [("EXIF", "unreadable")]
    for tag, value in list(exif.items())[:500]:
        out.append((f"EXIF {ExifTags.TAGS.get(tag, hex(tag))}", value))
    try:
        gps = exif.get_ifd(ExifTags.IFD.GPSInfo)
    except Exception:  # noqa: BLE001
        gps = {}
    for tag, value in list(gps.items())[:64]:
        name = ExifTags.GPSTAGS.get(tag, hex(tag))
        out.append((f"GPS {name}", _gps(value) if name in ("GPSLatitude", "GPSLongitude") else value))
    return out


def _trailing(data: bytes, fmt: str) -> int:
    marker = END_MARKERS.get(fmt)
    if marker is None:
        return 0
    end = data.rfind(marker)
    return 0 if end < 0 else len(data) - end - len(marker)


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = read_all(src, opts)
    Image = _pil()
    try:
        img = Image.open(io.BytesIO(data), formats=FORMATS)
        props: list[tuple[str, Any]] = [
            ("format", img.format), ("size", f"{img.width} x {img.height}"), ("mode", img.mode),
            ("frames", getattr(img, "n_frames", 1)), ("ICC profile", "icc_profile" in img.info)]
        for key, value in list(img.info.items())[:64]:
            if key not in ("icc_profile", "exif", "xmp") and isinstance(value, (str, int, float)):
                props.append((f"info {key}", value))
        props += _exif(img)
        img.draft("RGB", (MAX_VIEW, MAX_VIEW))
        img.thumbnail((MAX_VIEW, MAX_VIEW))
        from PIL import ImageOps

        view = ImageOps.exif_transpose(img).convert("RGBA")
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise PreviewError(f"image too large to decode safely: {exc}") from exc
    except (OSError, ValueError, SyntaxError, EOFError) as exc:
        raise PreviewError(f"cannot decode image: {exc}") from exc
    yield blocks.properties("Image", props)
    extra = _trailing(data, str(props[0][1]))
    if extra > 0:
        yield blocks.findings("Findings", [blocks.finding(
            "medium", "appended_data", f"{extra} bytes after the end of the image (hidden or polyglot data)")])
    yield blocks.image("Image", view.width, view.height, view.tobytes())
