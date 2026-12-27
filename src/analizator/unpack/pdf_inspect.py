"""Static PDF-in-archive inspection. Member bytes stay inside the sandboxed worker."""
import hashlib
import json
import re
import stat
from collections.abc import Callable, Iterator
from contextlib import closing
from typing import IO, Any

from analizator.contracts.types import Artifact
from analizator.detect.disguised_name import extensions
from analizator.unpack.members import Member, _zip_member, _zip_open, iter_members

FORMATS = ("zip", "tar")
MAX_ARCHIVE = 1 << 30
MAX_ENTRIES = 1000
MAX_DIRECTORY_JSON = 448
MAX_DOCUMENTS = 32
MAX_PDF = 32 << 20
MAX_TOTAL = 128 << 20
HEAD = 1024
MODULE = "worker.archive_pdf"
STATES = frozenset({"ready", "encrypted", "skipped", "too_large", "not_selected",
                    "not_pdf", "analysed", "hashed", "read_error", "limit"})
SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


def validate_selection(list_only: Any, selected: Any) -> None:
    if (type(list_only) is not bool or type(selected) is not list or len(selected) > MAX_DOCUMENTS
            or any(type(i) is not int or not 1 <= i <= MAX_ENTRIES for i in selected)
            or len(set(selected)) != len(selected) or (list_only and selected)):
        raise ValueError("invalid archive PDF member selection")


def _entries(fh: IO[bytes], fmt: str, directory: Callable[[str], None] | None = None) -> Iterator[tuple[str, int | None, str, Callable[[], Member] | None]]:
    if fmt == "zip":
        with _zip_open(fh, None) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    if directory is not None:
                        directory(info.filename)
                    continue
                mode = stat.S_IFMT(info.external_attr >> 16)
                if mode not in (0, stat.S_IFREG):
                    yield info.filename, info.file_size, "skipped", None
                elif info.flag_bits & 1:
                    yield info.filename, info.file_size, "encrypted", None
                else:
                    yield info.filename, info.file_size, "ready", lambda info=info: _zip_member(archive, info)
    else:
        for member in iter_members(fh, fmt, directory=directory):
            if member.stream is None:
                yield member.name or "", member.size, "skipped", None
            else:
                with closing(member.stream):
                    yield member.name or "", member.size, "ready", lambda member=member: member


def inspect(fh: IO[bytes], fmt: str, list_only: bool, selected: list[int],
            send: Callable[[Artifact], None], *,
            scanner: Callable[[bytes, str], tuple[list[str], list[str]]] | None = None,
            hash_only: bool = False) -> None:
    """List metadata or inspect selected entries without filesystem extraction or rendering."""
    import zipfile
    import zlib

    from analizator.preview.pdf import inspect_structure

    if hash_only and (list_only or len(selected) != 1 or scanner is not None):
        raise ValueError("archive hashing requires precisely one entry")

    total = inspected = 0
    truncated = False
    wanted, seen = set(selected), set()
    directories: list[str] = []
    directories_limited = False

    def remember_directory(name: str) -> None:
        nonlocal directories_limited
        if not list_only:
            return
        if len(directories) >= MAX_ENTRIES or len(json.dumps(name, ensure_ascii=True)) > MAX_DIRECTORY_JSON:
            directories_limited = True
        else:
            directories.append(name)

    with closing(_entries(fh, fmt, remember_directory if list_only else None)) as entries:
        for idx, (name, size, state, open_member) in enumerate(entries, 1):
            if idx > MAX_ENTRIES:
                truncated = True
                break
            if idx in wanted:
                seen.add(idx)
            data: dict[str, Any] = {"index": idx, "name": name[:512],
                                    "name_truncated": len(name) > 512, "size": size, "status": state}
            if match := extensions(name):
                data["disguised_name"] = list(match)
            if state == "ready":
                if size is None or size < 0:
                    data["status"] = "skipped"
                elif size > MAX_PDF:
                    data["status"] = "too_large"
                elif not list_only and wanted and idx not in wanted:
                    data["status"] = "not_selected"
                elif hash_only:
                    assert open_member is not None
                    try:
                        member = open_member()
                        if member.stream is None:
                            data["status"] = "skipped"
                        else:
                            with closing(member.stream) as stream:
                                digest = hashlib.sha256()
                                remaining = size
                                while remaining and (chunk := stream.read(min(remaining, 1 << 20))):
                                    digest.update(chunk)
                                    remaining -= len(chunk)
                                if remaining or stream.read(1):
                                    data["status"] = "read_error"
                                else:
                                    data.update(status="hashed", sha256=digest.hexdigest())
                    except (OSError, EOFError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error):
                        data["status"] = "read_error"
                elif not list_only:
                    probe = min(HEAD, size)
                    if total + probe > MAX_TOTAL or inspected >= MAX_DOCUMENTS:
                        data["status"] = "limit"
                    else:
                        assert open_member is not None
                        total += probe  # charge attempted reads even when a decoder reports an error
                        try:
                            member = open_member()
                            if member.stream is None:
                                data["status"] = "skipped"
                            else:
                                with closing(member.stream) as stream:
                                    head = stream.read(probe)
                                    if len(head) != probe:
                                        data["status"] = "read_error"
                                    elif not re.match(rb"%PDF-[0-9]\.[0-9]", head):
                                        data["status"] = "not_pdf"
                                    elif total + size - probe > MAX_TOTAL:
                                        data["status"] = "limit"
                                    else:
                                        inspected += 1
                                        total += size - probe
                                        payload = head + stream.read(size - probe)
                                        try:
                                            if len(payload) != size:
                                                data["status"] = "read_error"
                                            else:
                                                if scanner is None:
                                                    detail = inspect_structure(payload)
                                                else:
                                                    indicators, warnings = scanner(payload, name[:512])
                                                    detail = {"version": "?", "objects": 0, "indicators": indicators,
                                                              "warnings": warnings}
                                                data.update(status="analysed", sha256=hashlib.sha256(payload).hexdigest(),
                                                            **detail)
                                        finally:
                                            del payload
                        except (OSError, EOFError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error):
                            data["status"] = "read_error"
            send(Artifact(MODULE, "member", "", None, data))
    if wanted - seen:
        raise ValueError("selected archive member is outside the inventory")
    if directories or directories_limited:
        send(Artifact(MODULE, "complete", "", None, {"truncated": truncated, "directories": directories,
                                                    "directories_limited": directories_limited}))
    else:
        send(Artifact(MODULE, "complete", "", None, {"truncated": truncated}))
