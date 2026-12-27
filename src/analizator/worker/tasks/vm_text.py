"""Read one previously identified archive member inside the VM worker."""
import hashlib
import io
import re
from contextlib import closing

from analizator.preview import text as text_codec
from analizator.unpack.members import FORMATS, STREAM_FORMATS, PasswordError
from analizator.vm import text_preview as t
from analizator.worker.tasks.vm_sample import (
    ARCHIVE_ERRORS,
    MAX_EXPANDED,
    MAX_MEMBER,
    _members,
    sample_format,
)

# Printable byte sequences are clues, not a document rendering or a full strings dump.
STRINGS = re.compile(rb"[\x20-\x7e]{5,}")


def _entry(blob, ordinals):
    fmt = sample_format(blob)
    if fmt not in FORMATS and fmt != "arj":
        return "unavailable", None
    target, *nested = ordinals
    traversed = 0
    try:
        with io.BytesIO(blob) as source, closing(_members(source, fmt, blob)) as entries:
            for index, (_, size, state, opener) in enumerate(entries, 1):
                if index != target:
                    # Streaming TAR may have to decompress previous members to reach this one.
                    if fmt in (*STREAM_FORMATS, "tar") and size is not None:
                        traversed += size
                        if traversed > MAX_EXPANDED:
                            return "unavailable", None
                    continue
                if state == "encrypted":
                    return "encrypted", None
                if (state != "ready" or opener is None
                        or (size is not None and not 0 <= size <= MAX_MEMBER)):
                    return "unavailable", None
                item = opener()
                if item.stream is None:
                    return "unavailable", None
                with closing(item.stream) as stream:
                    child = stream.read((size if size is not None else MAX_MEMBER) + 1)
                if len(child) > MAX_MEMBER or (size is not None and len(child) != size):
                    return "unavailable", None
                return _entry(child, nested) if nested else ("text", child)
    except PasswordError:
        return "encrypted", None
    except ARCHIVE_ERRORS:
        pass
    return "unavailable", None


def preview(data, request):
    row = {"request": request, "status": "unavailable", "text": "", "encoding": None,
           "line": 1, "next": None, "limited": False}
    state, blob = _entry(data, [int(part) for part in request["id"].split(".")])
    if blob is None:
        row["status"] = state
        return row
    if len(blob) != request["size"] or hashlib.sha256(blob).hexdigest() != request["sha256"]:
        row["status"] = "mismatch"
        return row
    if not blob:
        row["status"] = "empty"
        return row
    prefix = blob[:t.MAX_TEXT]
    encoding = None
    if sample_format(blob) == "other" and text_codec.probe(prefix[:4096], ""):
        encoding = text_codec.detect(prefix)[0]
        body = prefix.decode(encoding, errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        if "\x00" in body:
            encoding = None
    if encoding is None:
        body = "\n".join(f"0x{match.start():08x}  {match[0].decode('ascii')}"
                         for match in STRINGS.finditer(prefix))
    clean = t.safe_text(body)
    body = clean[:t.MAX_TEXT]
    start = request["offset"]
    if start >= len(body):
        row["status"] = "no_text"
        return row
    end = min(start + t.PAGE, len(body))
    # Prefer a complete line, except for individual lines longer than one page.
    if end < len(body) and (line_end := body.rfind("\n", start + t.PAGE // 2, end)) >= 0:
        end = line_end + 1
    row.update(status="text" if encoding else "strings", encoding=encoding, text=body[start:end],
               line=body.count("\n", 0, start) + 1, next=end if end < len(body) else None,
               limited=len(blob) > len(prefix) or len(clean) > len(body))
    return row
