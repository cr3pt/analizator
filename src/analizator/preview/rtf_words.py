# FILE: src/analizator/preview/rtf_words.py
"""Control words of the RTF walker (T-055a): destinations, characters, pictures, objects, fields."""
import hashlib
from typing import TYPE_CHECKING, Any

from analizator.preview.rtf_parse import INFO, MAX_ITEMS, SKIP, TEXT_WORDS, TIME_PARTS, TIMES

if TYPE_CHECKING:
    from analizator.preview.rtf_parse import _Walker

COLLECT = INFO | TIMES | {"fldinst", "objdata", "objclass", "objname", "pictdata"}
PICT_FORMATS = ("pngblip", "jpegblip", "emfblip", "wmetafile", "macpict", "dibitmap", "wbitmap", "pmmetafile")
OBJ_KINDS = ("objemb", "objlink", "objautlink", "objsub", "objpub", "objicemb", "objhtml", "objocx")
MAX_HEX = 64 << 20  # characters of object/picture hex kept for hashing


def control_word(w: _Walker, word: str, num: int | None, pos: int) -> int:
    g = w.top
    w.doc.words.add(word)
    if g.dest == "star":
        g.dest = "skip" if word in SKIP or word not in COLLECT | {"htmltag"} else word
        if word == "htmltag":
            g.dest, g.htmlrtf = "", False
        if g.dest == "skip":
            return pos
    if word == "bin":
        return pos + max(0, num or 0)  # raw bytes: never tokenized
    if g.dest == "skip":
        return pos
    if word in TEXT_WORDS:
        w.chars(TEXT_WORDS[word])
    elif word == "u" and num is not None:
        w.chars(chr(num + 65536 if num < 0 else num) if 0 <= (num + 65536 if num < 0 else num) < 0x110000 else "")
        w.skip_chars = g.uc
    elif word == "uc" and num is not None:
        g.uc = max(0, min(num, 10))
    elif word == "ansicpg" and num is not None:
        w.doc.codepage = num
    elif word == "fromhtml":
        w.doc.fromhtml = True
    elif word == "htmlrtf":
        g.htmlrtf = num != 0
    elif word in SKIP:
        g.dest = "skip"
    elif word in COLLECT and word != "pictdata":
        g.dest = word
    elif word == "info":
        g.dest = "info"
    elif word in TIME_PARTS and g.dest in TIMES and num is not None:
        w.times.setdefault(g.dest, [0] * 6)[TIME_PARTS[word]] = num
    elif word == "pict":
        g.dest = "pictdata"
        w.pict = {"format": "unknown"}
    elif word in PICT_FORMATS and w.pict is not None:
        w.pict["format"] = word
    elif word in ("picw", "pich") and w.pict is not None and num is not None:
        w.pict[word] = num
    elif word == "object":
        g.dest = "object"
        w.obj = {"kind": "", "class": "", "update": False}
    elif word in OBJ_KINDS and w.obj is not None:
        w.obj["kind"] = word
    elif word == "objupdate" and w.obj is not None:
        w.obj["update"] = True
    elif word == "result" and g.dest == "object":
        g.dest = ""  # the object's display fallback is document text
    return pos


def _hex(parts: list[str]) -> bytes:
    raw = "".join(parts)[:MAX_HEX]
    digits = "".join(c for c in raw if c in "0123456789abcdefABCDEF")
    return bytes.fromhex(digits[: len(digits) // 2 * 2])


def end_destination(w: _Walker, dest: str) -> None:
    if dest in ("", "skip", "star"):
        return
    parts = w.buf.pop(dest, [])
    doc = w.doc
    if dest in INFO:
        doc.info.setdefault(dest, "".join(parts).strip()[:4096])
    elif dest in TIMES and dest in w.times:
        y, mo, d, h, mi, s = w.times.pop(dest)
        doc.info.setdefault(dest, f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d} (local time)")
    elif dest == "fldinst" and len(doc.fields) < MAX_ITEMS:
        doc.fields.append(" ".join("".join(parts).split())[:4096])
    elif dest == "pictdata" and w.pict is not None:
        data = _hex(parts)
        if len(doc.pictures) < MAX_ITEMS:
            doc.pictures.append({**w.pict, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        w.pict = None
    elif dest in ("objclass", "objname") and w.obj is not None:
        w.obj[dest[3:]] = "".join(parts).strip()[:512]
    elif dest == "objdata" and w.obj is not None:
        w.obj["data"] = _hex(parts)
    elif dest == "object" and w.obj is not None:
        if len(doc.objects) < MAX_ITEMS:
            doc.objects.append(w.obj)
        w.obj = None


def ole1(data: bytes) -> dict[str, Any]:
    """OLE 1.0 object header from \\objdata: class, and for Package the embedded file name."""
    import struct

    out: dict[str, Any] = {}
    try:
        _ver, fmt, n = struct.unpack_from("<III", data, 0)
        out["ole1_class"] = data[12:12 + n].split(b"\0", 1)[0].decode("latin-1")[:256]
        if out["ole1_class"] == "Package":
            off = 12 + n
            for _ in range(2):  # topic and item names
                (k,) = struct.unpack_from("<I", data, off)
                off += 4 + k
            off += 4 + 2  # native size, package header
            label, _, rest = data[off:off + 4096].partition(b"\0")
            path, _, _ = rest.partition(b"\0")
            out["package_label"] = label.decode("latin-1")[:512]
            out["package_path"] = path.decode("latin-1")[:1024]
        out["ole1_format"] = fmt
    except (struct.error, ValueError):
        pass
    return out
