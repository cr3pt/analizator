"""Hash, list and statically inspect selected PDF members with no filesystem extraction."""
import argparse
import json
import os
from collections import Counter
from typing import Any

from analizator.contracts.types import Artifact
from analizator.detect.disguised_name import archive_shortcuts, extensions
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
    def __init__(self, list_only: bool, selected: list[int], hash_only: bool = False) -> None:
        self.members: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = []
        self.truncated: bool | None = None
        self.directories: list[str] = []
        self.directories_limited = False
        self.list_only, self.selected, self.hash_only = list_only, set(selected), hash_only
        self.total_bytes = 0

    def feed(self, row: Artifact) -> None:
        error = "invalid archive PDF worker report"
        if row.module != spec.MODULE or row.source_path or self.truncated is not None:
            raise ProtocolError(error)
        data = row.data
        if row.kind == "complete":
            if (set(data) not in ({"truncated"}, {"truncated", "directories", "directories_limited"})
                    or type(data["truncated"]) is not bool):
                raise ProtocolError(error)
            if "directories" in data:
                dirs = data["directories"]
                if (not self.list_only or type(dirs) is not list or len(dirs) > spec.MAX_ENTRIES
                        or any(type(d) is not str or len(d) > spec.MAX_DIRECTORY_JSON
                               or len(json.dumps(d, ensure_ascii=True)) > spec.MAX_DIRECTORY_JSON for d in dirs)
                        or type(data["directories_limited"]) is not bool):
                    raise ProtocolError(error)
                self.directories = dirs
                self.directories_limited = data["directories_limited"]
            self.truncated = data["truncated"]
            return
        fields = MEMBER_KEYS | ({"disguised_name"} if "disguised_name" in data else set())
        if data.get("status") == "hashed":
            fields |= {"sha256"}
        if (row.kind != "member" or not MEMBER_KEYS <= data.keys() or len(self.members) >= spec.MAX_ENTRIES
                or type(data["index"]) is not int or data["index"] != len(self.members) + 1
                or type(data["name"]) is not str or len(data["name"]) > 512
                or type(data["name_truncated"]) is not bool
                or (data["size"] is not None and (type(data["size"]) is not int or not 0 <= data["size"] < 2**64))
                or type(data["status"]) is not str or data["status"] not in spec.STATES
                or set(data) != (fields | RESULT_KEYS if data["status"] == "analysed" else fields)):
            raise ProtocolError(error)
        finding = data.get("disguised_name")
        if "disguised_name" in data:
            if (type(finding) is not list or len(finding) != 2 or not all(type(v) is str and 0 < len(v) <= 5 for v in finding)
                    or extensions(f"x.{finding[0]}.{finding[1]}") != tuple(finding)
                    or (not data["name_truncated"] and extensions(data["name"]) != tuple(finding))):
                raise ProtocolError(error)
        elif not data["name_truncated"] and (match := extensions(data["name"])):
            # An older parser may omit the field; visible names are still verifiable.
            finding = list(match)
        self.members.append({k: data[k] for k in ("index", "name", "name_truncated", "size", "status")})
        if finding:
            self.members[-1]["disguised_name"] = finding
        if data["status"] == "hashed":
            if (not self.hash_only or self.list_only or data["index"] not in self.selected or self.results
                    or type(data["size"]) is not int or data["size"] > spec.MAX_PDF
                    or type(data["sha256"]) is not str or not spec.SHA256.fullmatch(data["sha256"])):
                raise ProtocolError(error)
            self.results.append({**self.members[-1], "sha256": data["sha256"]})
            return
        if data["status"] != "analysed":
            return
        if (self.hash_only or self.list_only or (self.selected and data["index"] not in self.selected)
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
        if self.list_only:
            if self.directories_limited:
                warnings.append("Some archive directory names exceeded the inventory limits")
            safe_names = [m["name"] for m in self.members if not m["name_truncated"]]
            shortcuts = archive_shortcuts(safe_names, self.directories)
            for row in self.members:
                if not row["name_truncated"] and row["name"] in shortcuts:
                    row["shortcut_named_like_folder"] = True
        if not self.list_only:
            restricted = {"encrypted", "skipped", "too_large", "read_error", "limit"}
            missing = Counter(row["status"] for row in self.members
                              if row["status"] in restricted and (not self.selected or row["index"] in self.selected))
            warnings.extend(f"{count} entries: {status}" for status, count in sorted(missing.items()))
            if any(row.get("warnings") for row in self.results):
                warnings.append("Some PDF documents have limited structural coverage (see their warnings)")
        return {"archive_sha256": archive_sha256, "format": fmt, "status": "partial" if warnings else "complete",
                "members": self.members, "results": self.results, "warnings": warnings}


def inspect_archive(path: str, *, list_only: bool = False, selected: list[int] | None = None,
                    expect_sha256: str | None = None, hash_only: bool = False) -> dict[str, Any]:
    selected = [] if selected is None else selected
    spec.validate_selection(list_only, selected)
    if expect_sha256 is not None and not spec.SHA256.fullmatch(expect_sha256):
        raise ValueError("invalid expected archive SHA-256")
    if hash_only and (list_only or len(selected) != 1):
        raise ValueError("archive hashing requires precisely one entry")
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
        collector = _Report(list_only, selected, hash_only)
        handler = EvidenceReadHandler(blob.size, lambda offset, length: blob.pread(length, offset))
        params = {"format": fmt, "size": blob.size, "list_only": list_only, "selected": selected}
        if hash_only:
            params["hash_only"] = True
        result = run_worker(TASK, LIMITS, handler, params=params, on_artifact=collector.feed, sandbox=True)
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
    hash_index = getattr(args, "hash_member", None)
    result = inspect_archive(args.archive, list_only=args.list,
                             selected=args.member if hash_index is None else [hash_index],
                             expect_sha256=args.expect_sha256, hash_only=hash_index is not None)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0


def add_parser(sub: Any) -> None:
    parser = sub.add_parser("archive-pdf", help="list or inspect PDFs in ZIP/plain TAR without extracting files")
    parser.add_argument("archive")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true", help="list entries only; do not read document content")
    mode.add_argument("--hash-member", type=int, help="hash only this inventory entry")
    mode.add_argument("--member", type=int, action="append", help="inspect this inventory index (repeatable)")
    parser.add_argument("--expect-sha256", help="require this archive hash before inspecting selected entries")
    parser.set_defaults(func=command)

    from analizator.unlock import add_arguments as unlock_arguments

    image = sub.add_parser("archive-pdf-image", help="inspect PDF members of a ZIP or TAR inside an image, no export")
    image.add_argument("image")
    image.add_argument("--path", required=True, help="absolute file path inside the selected filesystem")
    image.add_argument("--partition", type=int)
    image.add_argument("--volume", type=int, default=0)
    image.add_argument("--snapshot")
    image.add_argument("--shadow", type=int)
    mode = image.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true", help="list archive entries without analysing them")
    mode.add_argument("--hash-member", type=int, help="hash only this inventory entry")
    mode.add_argument("--member", type=int, action="append", help="inspect this inventory index (repeatable)")
    image.add_argument("--expect-sha256")
    image.add_argument("--yara", action="store_true", help="also check selected PDFs using installed YARA rules")
    image.add_argument("--clamav", action="store_true", help="also check selected PDFs using installed ClamAV signatures")
    unlock_arguments(image)
    image.set_defaults(func=command_image, tz=None)


def _image_report(fs: Any, path: str, options: dict[str, Any], *,
                  yara: bytes | None = None, clamav: dict[str, Any] | None = None) -> dict[str, Any]:
    from analizator.worker.tasks.archive_pdf_image import MAX_IMAGE_ARCHIVE

    collector = _Report(options["list_only"], options["selected"], options["engine"] == "hash")
    source: dict[str, Any] | None = None

    def accept(row: Artifact) -> None:
        nonlocal source
        if row.module == spec.MODULE and row.kind == "source":
            data = row.data
            if (source is not None or row.source_path or set(data) != {"archive_sha256", "format", "size"}
                    or data["format"] not in spec.FORMATS or type(data["archive_sha256"]) is not str
                    or not spec.SHA256.fullmatch(data["archive_sha256"])
                    or type(data["size"]) is not int or not 0 < data["size"] <= MAX_IMAGE_ARCHIVE
                    or (options["expected"] is not None and options["expected"] != data["archive_sha256"])):
                raise ProtocolError("invalid archive source identity")
            source = dict(data)
        elif source is None:
            raise ProtocolError("archive worker did not report the source first")
        else:
            collector.feed(row)

    worker_warnings = fs.inspect_archive_pdf(path, options, accept, yara=yara, clamav=clamav)
    if worker_warnings or source is None:
        raise ValueError("archive image worker did not confirm a complete read")
    return collector.finish(source["format"], source["archive_sha256"])


def _merge_engine(report: dict[str, Any], supplemental: dict[str, Any], name: str) -> dict[str, Any]:
    initial = {result["index"]: result for result in report["results"]}
    incoming = {result["index"]: result for result in supplemental["results"]}
    if (supplemental["archive_sha256"] != report["archive_sha256"] or incoming.keys() != initial.keys()
            or any(incoming[index]["sha256"] != record["sha256"] for index, record in initial.items())):
        raise ValueError("scanner output does not match the previously inspected PDFs")
    checked = 0
    label = "YARA" if name == "yara" else "ClamAV"
    for index, raw in incoming.items():
        dest = initial[index]
        dest["indicators"].extend(f"{label}: {detail}" for detail in raw["indicators"])
        dest["warnings"].extend(f"{label}: {detail}" for detail in raw["warnings"])
        checked += int(not raw["warnings"])
    return {"status": "complete" if checked == len(initial) else "partial", "checked": checked}


def command_image(args: argparse.Namespace) -> int:
    from analizator.commands_fs import _clamav, _yara, opened
    from analizator.fsbackend import WorkerFs
    from analizator.rules.installed import use_lease
    from analizator.worker.tasks.archive_pdf_image import validate

    hash_index = getattr(args, "hash_member", None)
    selection = (args.member or []) if hash_index is None else [hash_index]
    options = {"list_only": args.list, "selected": selection, "expected": args.expect_sha256,
               "engine": None if hash_index is None else "hash"}
    validate(options, args.path, None)
    if not args.path.startswith("/") or getattr(args, "unsafe_no_sandbox", False):
        raise ValueError("archive inspection requires an absolute path inside the image and sandboxed parsing")
    names = [name for name in ("yara", "clamav") if getattr(args, name)]
    if names and (args.list or not selection or hash_index is not None):
        raise ValueError("select archive entries before requesting YARA or ClamAV")
    with opened(args) as (_, fs, partition):
        if not isinstance(fs, WorkerFs):
            raise ValueError("archive inspection requires a sandboxed filesystem worker")
        report = _image_report(fs, args.path, options)
        report["source"] = {"image": os.path.basename(args.image), "path": args.path,
                            "partition": partition.index, "volume": args.volume,
                            "snapshot": args.snapshot, "shadow": args.shadow}
        report["engines"] = {}
        for name in names:
            status = {"status": "unavailable", "checked": 0}
            if report["results"]:
                try:
                    with use_lease("installed"):
                        yara = _yara("installed") if name == "yara" else None
                        clam = _clamav("installed", 32) if name == "clamav" else None
                        if yara is None and clam is None:
                            raise ValueError("no installed scanner resources")
                        status["status"] = "failed"
                        extra = _image_report(fs, args.path, {**options, "engine": name,
                                              "expected": report["archive_sha256"],
                                              "selected": [row["index"] for row in report["results"]]},
                                              yara=yara[0] if yara else None, clamav=clam[0] if clam else None)
                        status = _merge_engine(report, extra, name)
                except (ImportError, OSError, RuntimeError, ValueError):
                    report["status"] = "partial"
                    report["warnings"].append(f"{name}: {status['status']}; static results kept")
            else:
                status["status"] = "not_run"
            if status["status"] == "partial":
                report["status"] = "partial"
                report["warnings"].append(f"{name}: some PDF contents could not be checked")
            report["engines"][name] = status
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))
    return 0
