"""One bounded sample and one report. No paths, commands or secrets on the wire."""
import hashlib
import json
import re
import struct
from typing import BinaryIO

MAX_SAMPLE = 128 << 20
MAX_REPLY = 64 << 10
DIGEST = re.compile(r"[0-9a-f]{64}")
SAMPLE_TAGS = (b"SAMP", b"ADOC")
ENGINES = ("static", "yara", "clamav")
STATES = ("complete", "partial", "failed", "unavailable")
FORMATS = ("zip", "tar", "7z", "rar", "arj", "gzip", "bzip2", "xz", "zstd", "lz4", "pdf", "pe", "elf", "other")

# Only this constant is allowed to return detailed engine startup diagnostics.
# Normal evidence reports never include subprocess exceptions or stderr.
SMOKE_PDF = (b"%PDF-1.4\n1 0 obj\n<< /Type /Annot /A << /S /URI /URI "
             b"(https://example.test/) >> >>\nendobj\n%%EOF\n")
MAX_DIAGNOSTIC = 420


def read_exact(stream: BinaryIO, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        block = stream.read(min(size - len(data), 1 << 20))
        if not block:
            raise ValueError("VM sent an incomplete frame")
        data.extend(block)
    return bytes(data)


def header(magic: bytes, size: int) -> bytes:
    return struct.pack(">4sI", magic, size)


def read_tagged_frame(stream: BinaryIO, allowed: tuple[bytes, ...], cap: int) -> tuple[bytes, bytes]:
    tag, size = struct.unpack(">4sI", read_exact(stream, 8))
    if tag not in allowed or not 1 <= size <= cap:
        raise ValueError("invalid VM frame")
    return tag, read_exact(stream, size)


def read_frame(stream: BinaryIO, magic: bytes, cap: int) -> bytes:
    return read_tagged_frame(stream, (magic,), cap)[1]


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key in VM report")
        result[key] = value
    return result


def _label(value: object) -> bool:
    return type(value) is str and 0 < len(value) <= 180 and value.isprintable()


def decode_report(raw: bytes, sample: bytes) -> dict:
    if not 0 < len(raw) <= MAX_REPLY:
        raise ValueError("invalid VM report size")
    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("invalid VM report JSON") from exc
    if type(report) is not dict:
        raise ValueError("VM report is not an object")
    if "startup_diagnostics" in report:
        detail = report["startup_diagnostics"]
        if (sample != SMOKE_PDF or type(detail) is not dict or not detail or not set(detail) <= set(ENGINES)
                or not all(type(line) is str and 0 < len(line) <= MAX_DIAGNOSTIC and line.isprintable()
                           for line in detail.values())):
            raise ValueError("unexpected VM startup diagnostics")
    if (set(report) - {"startup_diagnostics"} != {"sha256", "size", "format", "engines"}
            or report["sha256"] != hashlib.sha256(sample).hexdigest()
            or type(report["size"]) is not int or report["size"] != len(sample)
            or report["format"] not in FORMATS or type(report["engines"]) is not dict
            or set(report["engines"]) != set(ENGINES)):
        raise ValueError("VM report does not match the sample")
    for result in report["engines"].values():
        if (type(result) is not dict or set(result) != {"status", "checked", "findings"}
                or result["status"] not in STATES or type(result["checked"]) is not int
                or not 0 <= result["checked"] <= 65 or type(result["findings"]) is not list
                or len(result["findings"]) > 32 or not all(_label(item) for item in result["findings"])
                or (result["status"] in ("failed", "unavailable") and
                    (result["checked"] or result["findings"]))
                or (result["status"] == "complete" and result["checked"] == 0)):
            raise ValueError("invalid engine status in VM report")
    return report
