"""Hash, list and statically inspect selected PDF members with no filesystem extraction."""
import argparse
import json
import os
from collections import Counter
from typing import Any

from analizator.contracts.types import Artifact
from analizator.imageio.archive import HEAD_BYTES, archive_format
from analizator.imageio.blob import FileBlob
from analizator.ipc.messages import ProtocolError
from analizator.unpack import pdf_inspect as spec
from analizator.unpack.run import _hash_file, _same_source_path, _source_stamp
from analizator.worker.evidence import EvidenceReadHandler
from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker

TASK = "analizator.worker.tasks.archive_pdf"
LIMITS = Limits(memory_bytes=768 << 20, cpu_seconds=45, wall_seconds=90, max_artifacts=spec.MAX_ENTRIES + 1)
MEMBER_KEYS = {"index", "name", "name_truncated", "size", "status"}
RESULT_KEYS = {"sha256", "version", "objects", "indicators", "warnings"}


def _text_list(value: Any) -> bool:
    return type(value) is list and len(value) <= 32 and all(type(v) is str and len(v) <= 512 for v in value)


class _Report:
    def __init__(self, list_only: bool, selected: list[int]) -> None:
        self.members: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = []
        self.truncated: bool | None = None
        self.list_only, self.selected = list_only, set(selected)
        self.total_bytes = 0

    def feed(self, row: Artifact) -> None:
        error = "invalid archive PDF worker report"
        if row.module != spec.MODULE or row.source_path or self.truncated is not None:
            raise ProtocolError(error)
        data = row.data
        if row.kind == "complete":
            if set(data) != {"truncated"} or type(data["truncated"]) is not bool:
                raise ProtocolError(error)
            self.truncated = data["truncated"]
            return
        if (row.kind != "member" or not MEMBER_KEYS <= data.keys() or len(self.members) >= spec.MAX_ENTRIES
                or type(data["index"]) is not int or data["index"] != len(self.members) + 1
                or type(data["name"]) is not str or len(data["name"]) > 512
                or type(data["name_truncated"]) is not bool
                or (data["size"] is not None and (type(data["size"]) is not int or not 0 <= data["size"] < 2**64))
                or type(data["status"]) is not str or data["status"] not in spec.STATES
                or set(data) != (MEMBER_KEYS | RESULT_KEYS if data["status"] == "analysed" else MEMBER_KEYS)):
            raise ProtocolError(error)
        self.members.append({k: data[k] for k in ("index", "name", "name_truncated", "size", "status")})
        if data["status"] != "analysed":
            return
        if (self.list_only or (self.selected and data["index"] not in self.selected)
                or len(self.results) >= spec.MAX_DOCUMENTS
                or type(data["size"]) is not int or not 0 < data["size"] <= spec.MAX_PDF
                or type(data["sha256"]) is not str or not spec.SHA256.fullmatch(data["sha256"])
                or type(data["version"]) is not str or len(data["version"]) > 8
                or type(data["objects"]) is not int or not 0 <= data["objects"] <= 1_000_000
                or not _text_list(data["indicators"]) or not _text_list(data["warnings"])):
            raise ProtocolError(error)
        self.total_bytes += data["size"]
        if self.total_bytes > spec.MAX_TOTAL:
            raise ProtocolError(error)
        self.results.append({**self.members[-1], **{key: data[key] for key in sorted(RESULT_KEYS)}})

    def finish(self, fmt: str, archive_sha256: str) -> dict[str, Any]:
        warnings = []
        if self.truncated is None or any(index > len(self.members) for index in self.selected):
            raise ValueError("archive inspection did not confirm the entire result")
        if self.truncated:
            warnings.append(f"Inventory stopped at {spec.MAX_ENTRIES} entries")
        if not self.list_only:
            restricted = {"encrypted", "skipped", "too_large", "read_error", "limit"}
            missing = Counter(row["status"] for row in self.members
                              if row["status"] in restricted and (not self.selected or row["index"] in self.selected))
            warnings.extend(f"{count} entries: {status}" for status, count in sorted(missing.items()))
            if any(row["warnings"] for row in self.results):
                warnings.append("Some PDF documents have limited structural coverage (see their warnings)")
        return {"archive_sha256": archive_sha256, "format": fmt, "status": "partial" if warnings else "complete",
                "members": self.members, "results": self.results, "warnings": warnings}


def inspect_archive(path: str, *, list_only: bool = False, selected: list[int] | None = None,
                    expect_sha256: str | None = None) -> dict[str, Any]:
    selected = [] if selected is None else selected
    spec.validate_selection(list_only, selected)
    if expect_sha256 is not None and not spec.SHA256.fullmatch(expect_sha256):
        raise ValueError("invalid expected archive SHA-256")
    if selected and expect_sha256 is None:
        raise ValueError("--member requires --expect-sha256 from the archive inventory")
    path = os.path.abspath(path)
    blob = FileBlob(path, regular_only=True)
    try:
        st = blob.stat()
        if not 0 < blob.size <= spec.MAX_ARCHIVE:
            raise ValueError("archive must be nonempty and no larger than 1 GiB")
        fmt = archive_format(blob.pread(min(blob.size, HEAD_BYTES), 0))
        if fmt not in spec.FORMATS:
            raise ValueError("archive PDF inspection supports ZIP and uncompressed TAR (format detected by header)")
        sha = _hash_file(blob).sha256
        if expect_sha256 is not None and sha != expect_sha256:
            raise ValueError("archive SHA-256 changed; list its entries again before selecting them")
        collector = _Report(list_only, selected)
        handler = EvidenceReadHandler(blob.size, lambda offset, length: blob.pread(length, offset))
        result = run_worker(TASK, LIMITS, handler, params={"format": fmt, "size": blob.size,
                            "list_only": list_only, "selected": selected}, on_artifact=collector.feed, sandbox=True)
        if result.status == "sandbox":
            raise ValueError("archive PDF inspection requires a working worker sandbox; no report produced")
        if result.status != "ok":
            message = result.errors[-1] if result.errors else result.detail
            raise ValueError(f"archive PDF worker {result.status}: {message}"[:480])
        if (_source_stamp(st) != _source_stamp(blob.stat()) or
                not _same_source_path(st, os.stat(path, follow_symlinks=False), windows=os.name == "nt")):
            raise ValueError("archive changed during inspection; report discarded")
        return collector.finish(fmt, sha)
    finally:
        blob.close()


def command(args: argparse.Namespace) -> int:
    result = inspect_archive(args.archive, list_only=args.list, selected=args.member, expect_sha256=args.expect_sha256)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0


def add_parser(sub: Any) -> None:
    parser = sub.add_parser("archive-pdf", help="list or inspect PDFs in ZIP/plain TAR without extracting files")
    parser.add_argument("archive")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true", help="list entries only; do not read document content")
    mode.add_argument("--member", type=int, action="append", help="inspect this inventory index (repeatable)")
    parser.add_argument("--expect-sha256", help="require this archive hash before inspecting selected entries")
    parser.set_defaults(func=command)
