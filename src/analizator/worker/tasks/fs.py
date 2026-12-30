# FILE: src/analizator/worker/tasks/fs.py
"""Filesystem task run inside the sandboxed worker (T-012f): parse a partition with pytsk3.

The parent exposes ONE partition window as evidence (offsets start at 0). Operations:
- walk:    stream FileEntry records (path, recursive)
- scan:    run detectors that need file contents (signatures, launchd, macho, ...) and stream artifacts
- digests: stream "file_digest" artifacts (MD5/SHA-1/SHA-256); the parent matches hash lists
- search:  full-text / regex hits ("search_hit" artifacts, detect/search.py)
- preview: safe preview blocks of one file (preview/run.py, T-044)
- bitlocker: BitLocker metadata and protectors; BitLocker, LUKS and (on request) VeraCrypt volumes
  are decrypted first (T-058, T-071, fs_crypto.py)
Params are validated strictly; anything unexpected is a hard error (exit 2).
"""
import base64
import os
from collections.abc import Iterator
from time import monotonic
from typing import Any, BinaryIO

from analizator import __version__, scan_activity
from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.plugins.registry import WORKER_IDS
from analizator.worker.client import Channel, RemoteImage
from analizator.worker.tasks.fs_bitlocker import valid_key_id
from analizator.worker.tasks.fs_carve import run_carve
from analizator.worker.tasks.fs_crypto import SECRET_KINDS
from analizator.worker.tasks.fs_scan import SIMPLE, scan_artifacts, validate_clamav

__all__ = ["SIMPLE", "scan_artifacts"]

OPS = frozenset({"windows_records", "probe", "index", "history", "browse", "walk", "scan", "digests", "stat", "read", "search", "recover", "carve", "preview",
                 "snapshots", "bitlocker", "export", "dump", "serve", "tcc_candidates",
                 "shadows", "archive_pdf", "file_sha256"})
MAX_READ_OP = 1 << 20  # one GUI preview page; base64 fits in one IPC frame
DETECTORS = WORKER_IDS
MAX_HITS = 100_000
META_MODULE = "worker.fs"
MAX_NAME = 1024
_KEYS = {"op", "size", "path", "recursive", "detectors", "max_size", "volume", "offset", "length", "patterns",
         "max_hits", "types", "scope", "secret_kind", "container", "window", "clamav", "plugin", "page", "include_ads",
         "query", "snapshot", "key_id", "shadow", "progress", "index_bytes", "cursor", "include_xattrs", "priority_phase",
         "count_first", "logical_sector", "ewf_cache_bytes", "digest_batch", "digest_feed", "scan_feed", "scan_catalog", "scan_header_routes", "scan_history", "scan_typed_routes",
         "scan_cached_sha256",
         "scan_no_precount", "hash_cursor", "hash_checkpoint", "digest_classify", "file_resume", "archive_pdf", "file_identity", "scan_layout", "deep_covered"}
MAX_SNAP_NAME = 255
MAX_SHADOW = 512


class TaskParamsError(ValueError):
    pass


def validate(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or set(params) - _KEYS or not {"op", "size"} <= set(params):
        raise TaskParamsError(f"invalid params keys: {sorted(params) if isinstance(params, dict) else params!r}")
    p = {"path": "/", "recursive": True, "detectors": [], "max_size": 1 << 30, "volume": 0,
         "offset": 0, "length": 0, "patterns": None, "max_hits": 10_000, "types": ["jpeg"], "scope": "unallocated", "secret_kind": None,
         "container": None, "window": None, "clamav": None, "plugin": "auto", "page": 0, "query": "", "snapshot": None,
         "key_id": None, "shadow": None, "progress": False, "include_ads": False, "include_xattrs": False, **params}
    if p["op"] not in OPS:
        raise TaskParamsError(f"unknown op {p['op']!r}")
    if "scan_layout" in p and (p["op"] != "probe" or p["scan_layout"] is not True):
        raise TaskParamsError("scan layout is available only in the probe")
    if p["op"] == "tcc_candidates" and (p["path"] != "/" or p["recursive"] is not True):
        raise TaskParamsError("TCC discovery always uses the volume root")
    if type(p["length"]) is not int or not 0 <= p["length"] <= MAX_READ_OP:
        raise TaskParamsError(f"length must be 0..{MAX_READ_OP}")
    for name in ("size", "max_size", "volume", "offset"):
        if name == "max_size" and p["op"] == "digests" and p[name] is None:
            continue
        if type(p[name]) is not int or p[name] < 0:
            raise TaskParamsError(f"{name} must be a non-negative integer")
    if type(p["path"]) is not str or not p["path"].startswith("/") or type(p["recursive"]) is not bool:
        raise TaskParamsError("path must be absolute and recursive a bool")
    for option in ("include_ads", "include_xattrs"):
        if option in params and (p["op"] != "export" or type(p[option]) is not bool):
            raise TaskParamsError(f"{option} must be a bool for export")
    if type(p["progress"]) is not bool:
        raise TaskParamsError("progress must be a bool")
    if "count_first" in p and (p["op"] != "digests" or type(p["count_first"]) is not bool):
        raise TaskParamsError("count_first must be a bool for digests")
    for option in ("digest_batch", "digest_feed"):
        if option in p and (p["op"] != "digests" or p[option] is not True
                            or p.get("count_first") is not False or p["path"] != "/"):
            raise TaskParamsError(f"{option} requires digests without a count or directory filter")
    if "digest_classify" in p and (p["op"] != "digests" or p["digest_classify"] is not True
                                    or p.get("count_first") is not False or p["path"] != "/"):
        raise TaskParamsError("file classification requires a digest pass over the volume")
    if p.get("digest_batch") and p.get("digest_feed"):
        raise TaskParamsError("multiple digest input sources")
    if "hash_checkpoint" in p or "hash_cursor" in p:
        from analizator.worker.tasks.scan_index import valid_cursor

        if (p["op"] != "digests" or p.get("hash_checkpoint") is not True or not p["progress"]
                or p.get("digest_feed") or p.get("digest_batch") or p.get("count_first", True)
                or ("hash_cursor" in p and not valid_cursor(p["hash_cursor"]))):
            raise TaskParamsError("invalid digest checkpoint")
    if "scan_no_precount" in p and (p["scan_no_precount"] is not True or p["op"] != "scan" or "cursor" in p):
        raise TaskParamsError("scan_no_precount requires a scan without a signature cursor")
    if "file_resume" in p:
        from analizator.worker.tasks.fs_scan import scan_steps
        from analizator.worker.tasks.scan_index import valid_file_resume

        mark = p["file_resume"]
        if (p["op"] != "scan" or not p["progress"] or p.get("scan_feed") or "cursor" in p
                or type(p["detectors"]) is not list or not valid_file_resume(mark)
                or mark["name"] not in scan_steps(p["detectors"], p.get("priority_phase"))[:1]):
            raise TaskParamsError("invalid file detector checkpoint")
    if "scan_typed_routes" in p:
        from analizator.server_coverage import TEXT_SERVER_STAGES

        typed = ("evtx", "minidump", "browsers", "mysql", *TEXT_SERVER_STAGES)
        if (p["scan_typed_routes"] is not True or p["op"] != "scan"
                or type(p["detectors"]) is not list or len(p["detectors"]) != 1
                or p["detectors"][0] not in typed or not (p.get("scan_feed") or p.get("scan_catalog"))):
            raise TaskParamsError("typed routes require a single preselected parser input")
    if "scan_cached_sha256" in p:
        from analizator.file_scan_history import DIGEST_CACHE_DETECTORS

        if (p["scan_cached_sha256"] is not True or p["op"] != "scan"
                or type(p["detectors"]) is not list
                or not any(name in DIGEST_CACHE_DETECTORS for name in p["detectors"] if type(name) is str)
                or (p.get("priority_phase") not in ("unrecognized", "recognized")
                    and not (p.get("scan_feed") is True and p["detectors"] == ["clamav"]))):
            raise TaskParamsError("cached SHA-256 requires an eligible priority pass")
    if "scan_history" in p and (p["scan_history"] is not True or p["op"] not in ("scan", "digests")):
        raise TaskParamsError("file history is available only in scan or digest tasks")
    if "deep_covered" in p:
        from analizator.case_scans import valid_deep_covered

        if p["op"] != "scan" or p["detectors"] != ["deep_formats"] or not valid_deep_covered(p["deep_covered"]):
            raise TaskParamsError("deep coverage exclusions require a dedicated DEEP SEARCH pass")
    if "scan_header_routes" in p:
        from analizator.scan_priority import valid_header_routes

        if (not valid_header_routes(p["scan_header_routes"]) or p["op"] != "scan"
                or p["detectors"] != ["signatures"] or "cursor" in p or "priority_phase" in p):
            raise TaskParamsError("header routes require a dedicated full signatures pass")
    if "scan_catalog" in p and (p["scan_catalog"] is not True or p["op"] != "scan"
                                or p.get("scan_feed") or p.get("index_bytes") != 0
                                or type(p["detectors"]) is not list or len(p["detectors"]) != 1
                                or p["detectors"][0] == "tcc"):
        raise TaskParamsError("scan_catalog requires a single scan stage without another input source")
    if "scan_feed" in p:
        from analizator.scan_priority import FEED_ENGINES

        dets = p["detectors"]
        if (p["scan_feed"] is not True or p["op"] != "scan" or type(dets) is not list
                or len(dets) != 1 or not isinstance(dets[0], str) or dets[0] not in FEED_ENGINES or "cursor" in p or "priority_phase" in p):
            raise TaskParamsError("scan_feed requires a single file detector and no worker-side filter")
    if "index_bytes" in p or "cursor" in p:
        from analizator.worker.tasks.scan_index import MAX_INDEX, valid_cursor

        budget = p.get("index_bytes", 0)
        if p["op"] != "scan" or type(budget) is not int or not 0 <= budget <= MAX_INDEX:
            raise TaskParamsError("invalid scan index budget")
        if "cursor" in p and (not p["progress"] or not valid_cursor(p["cursor"])):
            raise TaskParamsError("invalid signature checkpoint")
    if "priority_phase" in p:
        from analizator.scan_priority import FILE_ENGINES, PHASES

        if p["op"] != "scan" or p["priority_phase"] not in PHASES:
            raise TaskParamsError("invalid preliminary scan phase")
        if "cursor" in p or (p["priority_phase"] == "recognized" and (
                type(p["detectors"]) is not list or any(n not in FILE_ENGINES for n in p["detectors"]))):
            raise TaskParamsError("invalid preliminary scan scope")
    if p["op"] == "search":
        from analizator.detect.search import validate as validate_patterns

        try:
            p["patterns"] = validate_patterns(p["patterns"])
        except ValueError as exc:
            raise TaskParamsError(str(exc)) from exc
    if p["op"] == "carve":
        from analizator.carve import header_regex

        if type(p["types"]) is not list or p["scope"] not in ("unallocated", "all"):
            raise TaskParamsError("carve: types must be a list and scope unallocated|all")
        try:
            if "query" in params:
                from analizator.carve_text import MAX_HITS as TEXT_LIMIT
                from analizator.carve_text import validate as validate_text

                validate_text(p["query"])
                if (p["types"] or p["scope"] != "unallocated" or p["snapshot"] is not None
                        or p["shadow"] is not None or not 1 <= p["max_hits"] <= TEXT_LIMIT):
                    raise ValueError("carve text requires unallocated space on a live volume and a valid hit limit")
            else:
                header_regex(p["types"])
        except (ValueError, TypeError) as exc:
            raise TaskParamsError(str(exc)) from exc
    if p["op"] == "windows_records" and (type(p["query"]) is not str or len(p["query"]) > 1024
                                          or p["plugin"] not in ("literal", "regex")):
        raise TaskParamsError("invalid record search")
    if p["op"] == "file_sha256" or "file_identity" in p:
        from analizator.worker.tasks.file_sha256 import validate as validate_file_hash

        if p["op"] != "file_sha256":
            raise TaskParamsError("file hash identity requires the file_sha256 operation")
        validate_file_hash(p["path"], p.get("file_identity"))
    if p["op"] == "archive_pdf" or "archive_pdf" in p:
        from analizator.worker.tasks.archive_pdf_image import validate as validate_archive_pdf

        if p["op"] != "archive_pdf":
            raise TaskParamsError("archive PDF options require the archive_pdf operation")
        validate_archive_pdf(p.get("archive_pdf"), p["path"], p["clamav"])
    if p["op"] == "preview":
        from analizator.preview.run import check_params

        if not check_params(p["plugin"], p["page"], p["offset"], p["query"]):
            raise TaskParamsError("preview: unknown plugin, bad page, offset or query")
    _validate_container(p)
    if "logical_sector" in p:
        sector = p["logical_sector"]
        if p["container"] is not None or type(sector) is not int or not 512 <= sector <= 65536:
            raise TaskParamsError("invalid logical sector size")
    if "ewf_cache_bytes" in p:
        from analizator.scan_resources import MAX_EWF_CACHE

        budget = p["ewf_cache_bytes"]
        if (p["op"] not in ("scan", "digests") or p["container"] not in ("e01", "ex01")
                or type(budget) is not int or not (256 << 10) <= budget <= MAX_EWF_CACHE):
            raise TaskParamsError("invalid EWF scan cache budget")
    snap = p["snapshot"]
    if snap is not None and (type(snap) is not str or not 0 < len(snap) <= MAX_SNAP_NAME):
        raise TaskParamsError(f"snapshot must be a name of 1..{MAX_SNAP_NAME} characters")
    sh = p["shadow"]
    if sh is not None and (type(sh) is not int or not 0 < sh <= MAX_SHADOW or snap is not None):
        raise TaskParamsError(f"shadow must be 1..{MAX_SHADOW} (and not with snapshot)")
    if p["secret_kind"] not in SECRET_KINDS or not valid_key_id(p["key_id"]):
        raise TaskParamsError("secret_kind must be password, recovery, bek or veracrypt and key_id a GUID")
    if type(p["max_hits"]) is not int or not 0 < p["max_hits"] <= MAX_HITS:
        raise TaskParamsError(f"max_hits must be 1..{MAX_HITS}")
    dets = p["detectors"]
    if type(dets) is not list or any(d not in DETECTORS for d in dets) or len(set(dets)) != len(dets):
        raise TaskParamsError(f"detectors must be a subset of {sorted(DETECTORS)}")
    try:
        archive_clamav = p["op"] == "archive_pdf" and p["archive_pdf"]["engine"] == "clamav"
        p["clamav"] = validate_clamav(p["clamav"], "clamav" in dets or archive_clamav)
    except ValueError as exc:
        raise TaskParamsError(str(exc)) from exc
    return p


def _validate_container(p: dict[str, Any]) -> None:
    """container: kind decoded in this worker (T-037c); window: [offset, length] of the partition."""
    if p["container"] is None:
        if p["window"] is not None:
            raise TaskParamsError("window needs container")
        return
    from analizator.worker.container import KINDS

    w = p["window"]
    if p["container"] not in KINDS or type(w) is not list or len(w) != 2 or \
            any(type(x) is not int or x < 0 for x in w) or w[1] != p["size"]:
        raise TaskParamsError("container must be a known kind and window [offset, size]")


def magic_type(fs: Any, entry: FileEntry) -> str:
    from analizator.plugins.standard.signatures import HEADER_LEN, identify

    if entry.kind != "file" or not entry.allocated:
        return ""
    try:
        sig = identify(fs.read(entry.path, 0, HEADER_LEN))
    except (OSError, ValueError, RuntimeError, AttributeError):
        return "unavailable"
    return f"{sig.name} ({sig.category})" if sig else "unknown"


def folder_kind(fs: Any, path: str) -> str:
    """Inspect one level only. Never classify an unreadable directory as empty."""
    mask = 0
    before = len(getattr(fs, "errors", []))
    try:
        for entry in children(fs, path):
            if entry.allocated:
                mask |= 1 if entry.kind == "dir" else 2
            if mask == 3:
                return "Mixed"
    except (OSError, ValueError, RuntimeError):
        return "Unknown"
    if len(getattr(fs, "errors", [])) != before:
        return "Unknown"
    return ("Empty", "Folders", "Files")[mask]


def children(fs: Any, path: str) -> Iterator[FileEntry]:
    """Direct children only; relies on walk() yielding a directory's entries before descending."""
    base = path.rstrip("/")
    # TSK can stop before descending even when all descendants are empty.
    direct = getattr(fs, "direct_children", None)
    for e in direct(path) if direct is not None else fs.walk(path):
        if e.path.rsplit("/", 1)[0] != base:
            break
        yield e


def export_entries(fs: Any, path: str, recursive: bool, include_ads: bool = False, *,
                   include_xattrs: bool = False) -> Iterator[FileEntry]:
    """Export a file or directory; implicitly included NTFS streams require opt-in."""
    from analizator.fs.tsk import ntfs_stream_parts

    ntfs = getattr(fs, "fs_type", None) == "ntfs"
    top = fs.stat(path)
    if top.kind != "dir":
        yield top  # a stream selected by path is explicit, even without the flag
        if ntfs and include_ads and ntfs_stream_parts(top.path) is None:
            yield from fs.alternate_streams(top)
        return
    if include_xattrs:
        yield top  # the selected directory can have its own xattrs
    entries = fs.walk(path) if recursive else children(fs, path)
    for entry in entries:
        if include_ads or not ntfs or ntfs_stream_parts(entry.path) is None:
            yield entry


def digest_artifacts(fs: Any, p: dict[str, Any], errors: list[str], tracker: Any = None, *,
                     ch: Channel | None = None, activity: scan_activity.Activity | None = None,
                     trace: Any = None) -> Iterator[Artifact]:
    from analizator.detect.hashlist import digest_files
    from analizator.worker.tasks.fs_progress import NoTracker

    t = tracker or NoTracker()
    fused = p.get("digest_classify") is True
    reported_reads = 0
    feed_limit = None if fused else p["max_size"]
    t.plan(fs, ["hashes"], count_first=p.get("count_first", True))
    if p.get("digest_batch"):
        import os

        from analizator.worker.bootstrap import TMP_ENV
        from analizator.worker.digest_batch import BATCH_FILE, MAX_BATCH_BYTES, unpack

        with open(os.path.join(os.environ[TMP_ENV], BATCH_FILE), "rb") as stream:
            entries = iter(unpack(stream.read(MAX_BATCH_BYTES + 1), feed_limit))
    elif p.get("digest_feed"):
        from analizator.worker.digest_batch import feed

        if ch is None:
            raise ValueError("digest feed requires the supervisor channel")
        # Requesting the next batch lets the parent commit this batch's cursor.
        entries = feed(ch, feed_limit, trace.flush if trace is not None else None)
    else:
        entries = fs.walk(p["path"])
    if trace is not None:
        def inventory(source: Iterator[FileEntry]) -> Iterator[FileEntry]:
            for entry in source:
                trace.record(entry)
                yield entry

        entries = inventory(entries)
    if p.get("hash_checkpoint"):
        from analizator.worker.tasks.scan_index import signature_entries

        skipped: list[str] = []

        def candidates(source: Iterator[FileEntry]) -> Iterator[FileEntry]:
            for e in source:
                if fused:
                    if e.kind == "file" and e.path != "/":
                        yield e
                    continue
                if e.kind != "file" or e.path == "/" or not e.allocated:
                    continue
                limit = p["max_size"]
                if limit is None or 0 < e.size <= limit:
                    yield e
                elif not e.size:
                    continue
                elif len(skipped) < 1000:
                    skipped.append(f"{e.path}: skipped, size {e.size} exceeds {p['max_size']}")
                elif len(skipped) == 1000:
                    skipped.append("further oversized files skipped")

        def save(count: int, digest: str) -> None:
            if len(errors) == reported_reads and not getattr(fs, "errors", []):
                if trace is not None:
                    trace.flush()
                t.emit({"phase": "hash_cursor", "cursor": [count, digest]})

        entries = signature_entries(candidates(entries), p.get("hash_cursor"), save)
    else:
        skipped = []
    if fused:
        from analizator.scan_classification import read

        for entry in t.walk(entries):
            if entry.kind == "file" and entry.path != "/":
                before = len(errors)
                result = read(fs, entry, p["max_size"], errors, activity)
                yield result
                if result.data.get("hash_reason") == "read":
                    reported_reads += len(errors) - before
        return
    options = {"activity": activity} if activity is not None else {}
    for e, d in digest_files(fs, t.walk(entries), errors, p["max_size"], **options):
        if trace is not None:
            trace.record(e, detector="hashes", state="checked")
        yield Artifact("detect.hashlist", "file_digest", e.path, e.mtime_ns,
                       {"size": d.size, "md5": d.md5, "sha1": d.sha1, "sha256": d.sha256})
    errors.extend(skipped)


def _tracker(ch: Channel) -> Any:
    from analizator.worker.tasks.fs_progress import Tracker

    return Tracker(lambda d: ch.artifact(Artifact(META_MODULE, "scan_progress", "/", None, d)))


def _activity(ch: Channel) -> scan_activity.Activity | None:
    gate = os.environ.get(scan_activity.WORKER_ENV)
    if gate:
        try:
            mapping = scan_activity.open_gate(gate)
        except (OSError, ValueError):
            pass
        else:
            return scan_activity.Activity(
                mapping, lambda d: ch.artifact(Artifact(META_MODULE, scan_activity.KIND, "/", None, d)))
    return None


def open_fs(image: Any, size: int, volume: int, secret: str | None = None, kind: str | None = None,
            snapshot: str | None = None) -> Any:
    """APFS container -> libfsapfs (one volume) or own parser (snapshot); UDF and ISO 9660 ->
    own parsers (T-069); anything else -> pytsk3."""
    from analizator.fs.apfs import ApfsFileSystem, is_apfs

    apfs = size >= 4096 and is_apfs(image)
    if snapshot is not None:
        if not apfs:
            raise ValueError("--snapshot needs an APFS container")
        from analizator.fs.apfs_snapfs import ApfsSnapshotFileSystem

        return ApfsSnapshotFileSystem(image, 0, size, volume, snapshot, secret)
    if apfs:
        if kind == "recovery":
            return ApfsFileSystem(image, 0, size, volume, recovery_key=secret)
        return ApfsFileSystem(image, 0, size, volume, password=secret)
    from analizator.fs.udf import UdfFileSystem, is_udf

    if is_udf(image, size):  # before pytsk3: UDF bridge discs also carry ISO 9660, UDF has the full names
        return UdfFileSystem(image, 0, size)
    from analizator.fs.iso9660 import Iso9660FileSystem, is_iso9660

    if is_iso9660(image, size):
        return Iso9660FileSystem(image, 0, size)
    from analizator.fs.tsk import TskFileSystem

    return TskFileSystem(image, Partition(0, 0, size, "none", ""))


def list_shadows(ch: Channel, image: Any) -> None:
    """One vss_store artifact per Volume Shadow Copy, oldest first (T-066)."""
    from analizator.fs.vss import Volume

    for s in Volume(image).stores:
        ch.artifact(Artifact(META_MODULE, "vss_store", "/", s.creation_ns or None,
                             {k: (v[:MAX_NAME] if isinstance(v, str) else v) for k, v in s.info.items()}))


def list_snapshots(ch: Channel, image: Any, size: int) -> None:
    """One apfs_volume artifact per volume, with its snapshots (T-010d1)."""
    from analizator.fs.apfs import is_apfs
    from analizator.fs.apfs_snap import ApfsContainer

    if size < 4096 or not is_apfs(image):
        raise ValueError("not an APFS container")
    c = ApfsContainer(image, 0, size)
    for v in c.volumes():
        snaps = [{"name": s.name[:MAX_NAME], "xid": s.xid, "create_ns": s.create_ns, "change_ns": s.change_ns}
                 for s in c.snapshots(v)]
        ch.artifact(Artifact(META_MODULE, "apfs_volume", "/", None,
                             {"index": v.index, "name": v.name[:MAX_NAME], "role": v.role,
                              "encrypted": not v.fs_flags & 1, "snapshots": snaps}))


def _size(view: Any, image: Any, p: dict[str, Any]) -> int:
    """Window size, or the decrypted volume's size once an encryption layer replaced the image."""
    return int(p["size"]) if view is image else int(view.info().size)


def _shadow(image: Any, index: int) -> Any:
    from analizator.fs.vss import Volume
    from analizator.fs.vss_read import ShadowVolume

    return ShadowVolume(Volume(image), index)


def run(ch: Channel, p: dict[str, Any], fs_factory: Any = None) -> None:
    from analizator.unlock import take_from_env
    from analizator.worker.tasks import fs_bitlocker as bitlocker
    from analizator.worker.tasks import fs_crypto as crypto

    secret = take_from_env()  # first thing: out of os.environ before any evidence is parsed
    def stage(name: str) -> None:
        if p["progress"] and p["op"] in ("probe", "browse", "bitlocker", "shadows", "snapshots"):
            ch.artifact(Artifact(META_MODULE, "open_stage", "/", None, {"stage": name}))

    image: Any
    if p["container"] is not None:
        stage("container")
        from analizator.worker.container import Window, open_container

        dmg_secret = None if p["secret_kind"] == "veracrypt" else secret
        from analizator.scan_resources import DEFAULT_EWF_CACHE

        container = open_container(ch, p["container"], dmg_secret,
                                   ewf_cache_bytes=p.get("ewf_cache_bytes", DEFAULT_EWF_CACHE))
        image = Window(container, *p["window"])
    else:
        # Small random header reads otherwise fetch 256 KiB per miss. Keep the same 32 MiB LRU.
        header_passes = {"signatures", "deep_formats", "deep_browsers"}
        if p["op"] == "index" or (p["op"] == "scan" and header_passes.intersection(p["detectors"])):
            image = RemoteImage(ch, p["size"], p.get("logical_sector", 512), window=64 << 10, cache_windows=512)
        else:
            image = RemoteImage(ch, p["size"], p.get("logical_sector", 512))
    if p["op"] == "bitlocker":
        stage("metadata")
        return bitlocker.info(ch, image)
    if p["op"] in ("dump", "serve"):  # decoded bytes of the window; decrypted only with a secret (T-065/T-070)
        from analizator.worker.tasks.fs_dump import run_dump, run_serve

        src = crypto.layer(ch, image, p, secret) if secret else image
        size = _size(src, image, p)
        if p["shadow"] is not None:
            src = _shadow(src, p["shadow"])
            size = src.size
        ch.artifact(Artifact(META_MODULE, "view_size", "/", None, {"size": size}))  # before any chunk
        return (run_dump if p["op"] == "dump" else run_serve)(ch, src, size)
    stage("volume")
    plain = crypto.layer(ch, image, p, secret)
    stage("filesystem")
    p, image = {**p, "size": _size(plain, image, p)}, plain
    if p["op"] == "shadows":
        return list_shadows(ch, image)
    if p["shadow"] is not None:  # T-066: the volume as it was in this shadow copy
        shadow = _shadow(image, p["shadow"])
        p, image = {**p, "size": shadow.size}, shadow
    if p["op"] == "carve" and p["scope"] == "all":
        return run_carve(ch, image, p, None)
    if p["op"] == "snapshots":
        return list_snapshots(ch, image, p["size"])
    if fs_factory is None:
        fs_secret = None if p["secret_kind"] == "veracrypt" else secret
        fs = open_fs(image, p["size"], p["volume"], fs_secret, p["secret_kind"], p["snapshot"])
    else:
        fs = fs_factory(image, Partition(0, 0, p["size"], "none", ""))
    # first message after hello: metadata for the parent, never stored as evidence
    ch.artifact(Artifact(META_MODULE, "fs_info", "/", None, {"fs_type": str(fs.fs_type)}))
    stage("root")
    errors: list[str] = []
    if p["op"] == "probe":
        # Verify the root is readable without serializing an entire listing.
        next(children(fs, "/"), None)
        if getattr(fs, "errors", None):
            raise OSError(fs.errors[0])
        if p.get("scan_layout"):
            from analizator.scan_scope import detect

            ch.artifact(Artifact(META_MODULE, "scan_layout", "/", None, {"platform": detect(fs)}))
        return
    if p["op"] == "browse":
        entries_here = list(children(fs, p["path"]))
        for entry in entries_here:
            ch.entry(entry)
            if entry.kind == "dir" and entry.allocated:
                ch.artifact(Artifact(META_MODULE, "folder_kind", entry.path, None,
                                     {"kind": folder_kind(fs, entry.path)}))
    elif p["op"] == "index":
        from analizator.worker.tasks.file_index import describe

        for e in fs.walk():
            ch.entry(e)
            if (len(e.path) <= 4096 or ch.stream_results) and e.kind == "file" and e.allocated and e.size:
                magic, content = describe(fs, e)
                ch.artifact(Artifact(META_MODULE, "index_text", e.path, None, {"magic": magic, "text": content}))
    elif p["op"] == "history":
        from analizator.plugins.standard.browsers import history

        entry = fs.stat(p["path"])
        if entry.kind != "file" or not entry.allocated:
            raise ValueError("history requires an allocated file")
        for i, record in enumerate(history(fs, entry, errors)):
            if i >= p["max_hits"]:
                errors.append("History truncated at the display limit")
                break
            ch.artifact(record)
    elif p["op"] == "walk":
        entries = fs.walk(p["path"]) if p["recursive"] else children(fs, p["path"])
        for e in entries:
            ch.entry(e)
    elif p["op"] == "tcc_candidates":
        from analizator.plugins.standard.macos_tcc import candidate_entries
        from analizator.worker.tasks.fs_progress import EVERY

        last_time = float("-inf")
        examined = sent = 0

        def emit_count(n: int) -> None:
            nonlocal last_time, sent
            ch.artifact(Artifact(META_MODULE, "scan_progress", "/", None, {"phase": "count", "files": n}))
            last_time, sent = monotonic(), n

        def observed(n: int) -> None:
            nonlocal examined
            examined = n
            if n != sent and monotonic() - last_time >= EVERY:
                emit_count(n)

        for entry in candidate_entries(fs, fs.walk, observed if p["progress"] else None):
            ch.entry(entry)
        if examined != sent:
            emit_count(examined)
    elif p["op"] == "stat":
        entry = fs.stat(p["path"])
        ch.entry(entry)
        try:
            sizes = {k[:MAX_NAME]: len(v) for k, v in list(fs.xattrs(p["path"]).items())[:256]}
        except (OSError, ValueError, AttributeError) as exc:
            sizes, errors = {}, [f"xattrs: {exc}"]
        ch.artifact(Artifact(META_MODULE, "xattr_sizes", p["path"], None, {"sizes": sizes, "magic": magic_type(fs, entry)}))
    elif p["op"] == "read":
        data = fs.read(p["path"], p["offset"], p["length"])
        ch.artifact(Artifact(META_MODULE, "file_data", p["path"], None,
                             {"offset": p["offset"], "b64": base64.b64encode(data).decode("ascii")}))
    elif p["op"] == "windows_records":
        from analizator.artifacts.windows_records import browse

        for record in browse(fs, p["path"], p["query"], p["plugin"] == "regex", p["max_hits"], errors):
            ch.artifact(record)
    elif p["op"] == "file_sha256":
        from analizator.worker.tasks.file_sha256 import KIND, calculate

        value = calculate(fs, p["path"], p["file_identity"])
        ch.artifact(Artifact(META_MODULE, KIND, p["path"], None, {"sha256": value}))
    elif p["op"] == "archive_pdf":
        from analizator.worker.tasks.archive_pdf_image import run as inspect_archive_pdf

        inspect_archive_pdf(fs, p["path"], p["archive_pdf"], p["clamav"], ch.artifact)
    elif p["op"] == "preview":
        from analizator.preview.run import run_preview

        run_preview(fs, p["path"], p["plugin"], p["page"], p["max_size"], ch.artifact, p["offset"], p["query"])
    elif p["op"] == "search":
        from analizator.detect.search import search_files

        for a in search_files(fs, fs.walk(p["path"]), p["patterns"], errors, p["max_hits"], p["max_size"]):
            ch.artifact(a)
    elif p["op"] == "carve":
        return run_carve(ch, image, p, fs)
    elif p["op"] == "recover":
        from analizator.recover import recover_messages

        for a in recover_messages(fs, fs.walk(p["path"]), p["max_size"], errors):
            ch.artifact(a)
    elif p["op"] == "export":
        from analizator.recover import export_messages

        entries = export_entries(fs, p["path"], p["recursive"], p["include_ads"],
                                 include_xattrs=p["include_xattrs"])
        for a in export_messages(fs, entries, p["max_size"], errors, include_xattrs=p["include_xattrs"]):
            ch.artifact(a)
    else:
        tracker = _tracker(ch) if p["progress"] else None
        activity = _activity(ch)
        options: dict[str, Any] = {"activity": activity} if activity is not None else {}
        if p.get("scan_cached_sha256"):
            from analizator.file_scan_history import content_identity

            def cached_sha256(entry: FileEntry) -> str | None:
                try:
                    identity = content_identity(entry)
                except ValueError:
                    return None  # The entry cannot have a persisted classification identity.
                return ch.cached_sha256(identity)

            options["cached_sha256"] = cached_sha256
        trace = None
        if p.get("scan_history"):
            from analizator.scan_history_trace import KIND, Trace

            trace = Trace(lambda d: ch.artifact(Artifact(META_MODULE, KIND, "/", None, d)))
            options["trace"] = trace
        if p.get("scan_feed"):
            from analizator.worker.digest_batch import feed

            arts = scan_artifacts(fs, p, errors, tracker=tracker,
                                  feed_entries=lambda done: feed(ch, None, done), **options)
        elif p.get("scan_catalog"):
            from analizator.worker.digest_batch import feed

            arts = scan_artifacts(fs, p, errors, tracker=tracker,
                                  catalog_entries=lambda: feed(ch, None, catalog=True), **options)
        elif p["op"] == "scan":
            arts = scan_artifacts(fs, p, errors, tracker=tracker, **options)
        else:
            arts = digest_artifacts(fs, p, errors, tracker, ch=ch, **options)
        try:
            for a in arts:
                ch.artifact(a)
        finally:
            if trace is not None:
                trace.flush()
            if activity is not None:
                arts.close()
                activity.gate.close()
    for msg in dict.fromkeys([*errors, *getattr(fs, "errors", [])]):
        ch.error(msg)


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.fs", __version__)
    try:
        run(ch, p)
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        from analizator.fs.tsk import FilesystemOpenError

        ch.error(f"cannot open filesystem: {exc}" if isinstance(exc, FilesystemOpenError)
                 else f"task failed: {type(exc).__name__}: {exc}")
        ch.done()
        return 1
    ch.done()
    return 0
