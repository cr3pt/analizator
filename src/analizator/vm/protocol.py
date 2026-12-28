"""One bounded sample and one report. No paths, commands or secrets on the wire."""
import hashlib
import json
import re
import struct
from typing import BinaryIO

MAX_SAMPLE = 128 << 20
MAX_REPLY = 64 << 10
DIGEST = re.compile(r"[0-9a-f]{64}")
CUSTOM_TAG = b"CSTM"
CUSTOM_REPLY = b"CSTR"
CUSTOM_MANIFEST_CAP = 8192
CUSTOM_FRAME_CAP = MAX_SAMPLE + 4 + CUSTOM_MANIFEST_CAP
SAMPLE_TAGS = (b"SAMP", b"ADOC")
ENGINES = ("static", "yara", "clamav")
STATES = ("complete", "partial", "failed", "unavailable")
MAX_MEMBERS = 64
INVENTORY_VERSION = 2
MEMBER_ID = re.compile(r"[1-9][0-9]?(?:\.[1-9][0-9]?)?", re.ASCII)
MEMBER_STATIC_ONLY = ("read_only", "header_only")
MEMBER_READ = ("complete", "partial", "empty", *MEMBER_STATIC_ONLY)
MEMBER_STATES = (*MEMBER_READ, "skipped_access", "skipped_encrypted", "skipped_limit", "read_error")
MEMBER_UNKNOWN = ("not_listed", "failed", "unavailable")
MEMBER_ENGINES = (*MEMBER_STATES, *MEMBER_UNKNOWN)
MEMBER_FIELDS = {"id", "name", "size", "sha256"}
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


def read_tagged_frame(stream: BinaryIO, allowed: tuple[bytes, ...], cap: int, *,
                      other_cap: int | None = None) -> tuple[bytes, bytes]:
    tag, size = struct.unpack(">4sI", read_exact(stream, 8))
    if other_cap is not None and tag != CUSTOM_TAG:
        cap = other_cap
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


def safe_label(value: str, cap: int) -> str:
    """Bound the escaped UTF-8/JSON representation, not merely character count."""
    clean = "".join(c if c.isprintable() else "?" for c in value[:cap]) or "?"
    if len(value) <= len(clean) and len(json.dumps(clean, ensure_ascii=True)) <= cap:
        return clean
    while clean and len(json.dumps(clean + "...", ensure_ascii=True)) > cap:
        clean = clean[:-1]
    return clean + "..."


def member_metadata(row: dict) -> bool:
    ident, name, size, digest = (row[key] for key in ("id", "name", "size", "sha256"))
    return (type(ident) is str and MEMBER_ID.fullmatch(ident) is not None
            and all(int(part) <= MAX_MEMBERS for part in ident.split("."))
            and _label(name) and len(json.dumps(name, ensure_ascii=True)) <= 96
            and (size is None or (type(size) is int and 0 <= size < (1 << 64)))
            and (digest is None or (type(digest) is str and DIGEST.fullmatch(digest)
                                    and size is not None and size <= (32 << 20))))


def validate_members(rows: object, engines: dict) -> None:
    if type(rows) is not list or not 0 <= len(rows) <= MAX_MEMBERS:
        raise ValueError("invalid VM archive inventory")
    last: tuple[int, ...] = ()
    seen: set[str] = set()
    for row in rows:
        if (type(row) is not dict or set(row) != MEMBER_FIELDS | {"engines"}
                or not member_metadata(row) or type(row["engines"]) is not dict
                or set(row["engines"]) != set(ENGINES)):
            raise ValueError("invalid VM archive member")
        ident = row["id"]
        address = tuple(int(part) for part in ident.split("."))
        parent, sep, _ = ident.rpartition(".")
        if address <= last or (sep and parent not in seen):
            raise ValueError("invalid VM archive member order")
        last = address
        seen.add(ident)
        statuses = row["engines"]
        if (any(status not in MEMBER_ENGINES or (engine != "static" and status in MEMBER_STATIC_ONLY)
                or (engines[engine]["status"] in MEMBER_UNKNOWN
                and status != engines[engine]["status"])
                or (engines[engine]["status"] == "complete" and status != "complete")
                or (status in ("failed", "unavailable")
                and status != engines[engine]["status"]) for engine, status in statuses.items())
                or ((row["sha256"] is not None) != any(state in MEMBER_READ for state in statuses.values()))
                or not any(state in MEMBER_STATES for state in statuses.values())
                or (row["size"] != 0 and "empty" in statuses.values())):
            raise ValueError("inconsistent VM archive coverage")
    for engine in ENGINES:
        if sum(row["engines"][engine] == "complete" for row in rows) > engines[engine]["checked"]:
            raise ValueError("VM archive coverage exceeds the reported count")


def validate_engine(result: object) -> None:
    if (type(result) is not dict or set(result) != {"status", "checked", "findings"}
            or result["status"] not in STATES or type(result["checked"]) is not int
            or not 0 <= result["checked"] <= MAX_MEMBERS + 1 or type(result["findings"]) is not list
            or len(result["findings"]) > 32 or not all(_label(item) for item in result["findings"])
            or (result["status"] in ("failed", "unavailable") and
                (result["checked"] or result["findings"]))
            or (result["status"] == "complete" and result["checked"] == 0)):
        raise ValueError("invalid engine status in VM report")

def decode_report(raw: bytes, sample: bytes, *, require_inventory: bool = False) -> dict:
    if not 0 < len(raw) <= MAX_REPLY:
        raise ValueError("invalid VM report size")
    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("invalid VM report JSON") from exc
    if type(report) is not dict:
        raise ValueError("VM report is not an object")
    version = report.get("inventory_version")
    if require_inventory or "inventory_version" in report:
        if type(version) is not int or version not in ((INVENTORY_VERSION,) if require_inventory else (1, INVENTORY_VERSION)):
            raise ValueError("Outdated VM guest; rebuild the isolated VM to get per-member results")
    try:
        # History and CLI use canonical ASCII JSON; a guest cannot use raw
        # multi-byte names to exceed the cap on the persisted representation.
        if len(json.dumps(report, ensure_ascii=True, separators=(",", ":"))) > MAX_REPLY:
            raise ValueError("VM report exceeds persisted size limit")
    except RecursionError as exc:
        raise ValueError("invalid VM report nesting") from exc
    if "startup_diagnostics" in report:
        detail = report["startup_diagnostics"]
        if (sample != SMOKE_PDF or type(detail) is not dict or not detail or not set(detail) <= set(ENGINES)
                or not all(type(line) is str and 0 < len(line) <= MAX_DIAGNOSTIC and line.isprintable()
                           for line in detail.values())):
            raise ValueError("unexpected VM startup diagnostics")
    if (set(report) - {"startup_diagnostics", "members", "members_truncated", "inventory_version"} != {"sha256", "size", "format", "engines"}
            or report["sha256"] != hashlib.sha256(sample).hexdigest()
            or type(report["size"]) is not int or report["size"] != len(sample)
            or report["format"] not in FORMATS or type(report["engines"]) is not dict
            or set(report["engines"]) != set(ENGINES)):
        raise ValueError("VM report does not match the sample")
    for result in report["engines"].values():
        validate_engine(result)
    if "members_truncated" in report and (report["members_truncated"] is not True
                                          or type(report.get("members")) is not list
                                          or len(report["members"]) != MAX_MEMBERS):
        raise ValueError("invalid VM archive inventory limit")
    if require_inventory and report["format"] not in ("pdf", "pe", "elf", "other") and "members" not in report:
        raise ValueError("VM archive result did not report an inventory")
    if "members" in report:
        if report["format"] in ("pdf", "pe", "elf", "other"):
            raise ValueError("unexpected VM archive inventory")
        validate_members(report["members"], report["engines"])
    return report
