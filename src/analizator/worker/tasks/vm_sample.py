"""Static analysis only, under the guest's real worker sandbox."""
import hashlib
import io
import tarfile
import zipfile
import zlib
from contextlib import closing, nullcontext
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.detect.disguised_name import archive_shortcuts, extensions
from analizator.imageio.archive import archive_format
from analizator.unpack.members import FORMATS, iter_members
from analizator.unpack.pdf_inspect import _entries
from analizator.vm import archive_scope
from analizator.vm import protocol as p
from analizator.worker.client import Channel

try:
    from pyzipper.zipfile import BadZipFile as AESBadZipFile
except ImportError:
    AESBadZipFile = zipfile.BadZipFile

ARCHIVE_ERRORS = (OSError, EOFError, ValueError, RuntimeError, tarfile.TarError,
                  zipfile.BadZipFile, AESBadZipFile, zlib.error)
MAX_ENTRIES = p.MAX_MEMBERS
MAX_MEMBER = 32 << 20
MAX_EXPANDED = 128 << 20
PDF_LIMIT = 32 << 20


def sample_format(data: bytes) -> str:
    fmt = archive_scope.identify(data[:512]) or archive_format(data[:512])
    if fmt in p.FORMATS:
        return fmt
    for magic, name in ((b"%PDF-", "pdf"), (b"MZ", "pe"), (b"\x7fELF", "elf")):
        if data.startswith(magic):
            return name
    return "other"


def _members(source, fmt, blob, directory=None):
    if fmt in ("zip", "tar"):
        yield from _entries(source, fmt, directory)
    else:
        if fmt == "arj":
            from analizator.worker.tasks.vm_arj import arj_members

            members = arj_members(blob)
        else:
            members = iter_members(source, fmt, directory=directory)
        for member in members:
            if member.name is None and fmt == "gzip":
                member.name = _gzip_name(blob)
            yield member.name or "data", member.size, "skipped" if member.skip else "ready", lambda member=member: member


def _gzip_name(blob: bytes) -> str | None:
    if len(blob) < 10 or not blob[3] & 8:
        return None
    start = 10
    if blob[3] & 4:
        start = 12 + int.from_bytes(blob[10:12], "little")
    end = blob.find(b"\0", start, start + 1024)
    return blob[start:end].decode("latin-1") if end > start else None


def analyse(data, engine, scanner=None, *, documents=False):
    findings: list[str] = []
    inventory: list[dict] = []
    fmt = sample_format(data)
    expanded = entries = checked = 0
    partial = False

    def add(text: str):
        nonlocal partial
        if len(findings) < 32:
            findings.append(p.safe_label(text, 180))
        else:
            partial = True

    def visit(blob, name, depth, locator="", member=None):
        nonlocal expanded, entries, checked, partial
        kind = sample_format(blob)
        if member is not None:
            member["size"] = len(blob)
            member["sha256"] = hashlib.sha256(blob).hexdigest()
            member["status"] = "complete"
        if engine == "static":
            checked += 1
            if documents and depth and kind not in ("pdf", "pe", "elf"):
                from analizator.worker.tasks.vm_documents import inspect_document

                if document := inspect_document(blob, name):
                    label, indicators, incomplete = document
                    partial |= incomplete
                    if incomplete and member is not None:
                        member["status"] = "partial"
                    summary = "; ".join(indicators[:6]) if indicators else "no selected indicators"
                    if len(indicators) > 6 or len(summary) > 90:
                        summary = summary[:87] + "..."
                        partial = True
                        if member is not None:
                            member["status"] = "partial"
                    add(f"{name}: {label} — {summary}")
                    return
            if kind == "pdf":
                from analizator.preview.pdf import inspect_structure
                if len(blob) > PDF_LIMIT:
                    partial = True
                    if member is not None:
                        member["status"] = "partial"
                else:
                    report = inspect_structure(blob)
                    partial |= bool(report["warnings"])
                    if report["warnings"] and member is not None:
                        member["status"] = "partial"
                    for item in report["indicators"]:
                        add(f"{name}: {item}")
            elif kind in ("pe", "elf"):
                add(f"{name}: {kind.upper()} executable header (not executed)")
        elif blob:
            hits, warnings = scanner(blob, name)
            checked += int(not warnings)
            partial |= bool(warnings)
            if warnings and member is not None:
                member["status"] = "partial"
            for item in hits:
                add(f"{name}: {item}")
        elif member is not None:
            member["status"] = "empty"
            partial = True
        # ClamAV checks the outer container and every accessible member explicitly.
        # Its internal recursion/coverage isn't inferred from the container result.
        if kind in FORMATS or kind == "arj":
            if depth >= 2:
                partial = True
                return
            names: list[tuple[str, str]] = []
            folders: list[str] = []

            def directory(path: str) -> None:
                if len(folders) < MAX_ENTRIES and len(path) <= 4096:
                    folders.append(path)

            try:
                with io.BytesIO(blob) as source, closing(_members(
                    source, kind, blob, directory if engine == "static" else None
                )) as members:
                    for ordinal, (member_name, size, state, open_member) in enumerate(members, 1):
                        if entries == MAX_ENTRIES:
                            partial = True
                            break
                        entries += 1
                        member_id = f"{locator}.{ordinal}" if locator else str(ordinal)
                        name = p.safe_label(str(member_name), 96)
                        entry = {"id": member_id, "name": name, "size": size if type(size) is int and 0 <= size < (1 << 64)
                                 else None, "sha256": None, "status": "skipped_access"}
                        inventory.append(entry)
                        if engine == "static" and len(member_name) <= 4096:
                            names.append((member_id, member_name))
                        if engine == "static" and (match := extensions(member_name)):
                            pretend, actual = match
                            add(f"#{member_id} {str(member_name)[-72:]}: document-like name .{pretend} ends in .{actual} (not executed)")
                        if (state != "ready" or open_member is None
                                or (size is not None and not 0 <= size <= MAX_MEMBER)
                                or expanded + (size or 0) > MAX_EXPANDED):
                            if state == "encrypted":
                                entry["status"] = "skipped_encrypted"
                            elif state == "ready" and open_member is not None:
                                entry["status"] = "skipped_limit"
                            partial = True
                            if documents and state == "skipped" and kind == "arj":
                                add(f"#{entries} {str(member_name)[-72:]}: ARJ member skipped (compression, encryption or invalid data)")
                            continue
                        cap = min(MAX_MEMBER, MAX_EXPANDED - expanded)
                        entry["status"] = "read_error"
                        try:
                            item = open_member()
                            if item.stream is None:
                                entry["status"] = "skipped_access"
                                partial = True
                                continue
                            with closing(item.stream) as stream:
                                child = stream.read((cap if size is None else size) + 1)
                        except ARCHIVE_ERRORS:
                            expanded += cap if size is None else size
                            partial = True
                            continue  # ZIP and some other readers can still yield sibling entries.
                        expanded += min(cap, len(child))
                        if len(child) > cap or (size is not None and len(child) != size):
                            partial = True
                            if len(child) > cap:
                                entry["status"] = "skipped_limit"
                            if size is None:
                                break
                            continue
                        visit(child, f"#{member_id} {str(member_name)[-72:]}", depth + 1, member_id, entry)
            except ARCHIVE_ERRORS:
                partial = True
            if names:
                clones = archive_shortcuts([path for _, path in names], folders)
                for ident, path in names:
                    if path in clones:
                        add(f"#{ident} {path[-72:]}: shortcut named like a sibling folder (not executed)")
        elif archive_format(blob[:512]) is not None or kind == "arj":
            partial = True  # additional archive formats are left to ClamAV

    visit(data, "sample", 0)
    return {"format": fmt, "result": {"status": "partial" if partial else "complete",
                                      "checked": checked, "findings": findings}, "members": inventory}


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    from analizator.vm import text_preview

    fields = {"size", "engine", "clamav", "documents"}
    if (type(params) is not dict or set(params) not in (fields, fields | {"preview"})
            or type(params["documents"]) is not bool
            or type(size := params["size"]) is not int or not 0 < size <= p.MAX_SAMPLE
            or (engine := params["engine"]) not in p.ENGINES
            or (engine == "clamav") != (params["clamav"] is not None)):
        return 2
    request = params.get("preview")
    if "preview" in params and (engine != "static" or params["documents"] or not text_preview.valid(request)):
        return 2
    channel = Channel(inp, out)
    channel.hello(__name__, __version__)
    data = b"".join(channel.read(offset, min(1 << 20, size - offset))
                    for offset in range(0, size, 1 << 20))
    if len(data) != size or (params["documents"] and not archive_scope.identify(data[:512])):
        return 2
    if request is not None:
        from analizator.worker.tasks.vm_text import preview

        channel.artifact(Artifact(__name__, "text", "", None, preview(data, request)))
        channel.done()
        return 0
    if engine == "static":
        context = nullcontext()
    else:
        from analizator.worker.tasks.archive_pdf_engine import archive_pdf_engine
        context = archive_pdf_engine(engine, params["clamav"], generic_sample=True)
    with context as scanner:
        row = analyse(data, engine, scanner, documents=params["documents"])
    channel.artifact(Artifact(__name__, engine, "", None, row))
    channel.done()
    return 0
