# FILE: src/analizator/worker/tasks/fs.py
"""Filesystem task run inside the sandboxed worker (T-012f): parse a partition with pytsk3.

The parent exposes ONE partition window as evidence (offsets start at 0). Operations:
- walk:    stream FileEntry records (path, recursive)
- scan:    run detectors that need file contents (signatures, launchd, macho, ...) and stream artifacts
- digests: stream "file_digest" artifacts (MD5/SHA-1/SHA-256); the parent matches hash lists
- search:  full-text / regex hits ("search_hit" artifacts, detect/search.py)
Params are validated strictly; anything unexpected is a hard error (exit 2).
"""
import base64
import os
from collections.abc import Iterator
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.worker.client import Channel, RemoteImage
from analizator.worker.tasks.fs_carve import run_carve

OPS = frozenset({"walk", "scan", "digests", "stat", "read", "search", "recover", "carve"})
MAX_READ_OP = 1 << 20  # one GUI preview page; base64 fits in one IPC frame
DETECTORS = frozenset({"signatures", "launchd", "quarantine", "tcc", "dsstore", "macho", "profiles", "btm",
                       "system", "fsevents", "knowledgec", "biome", "unifiedlog", "browsers", "messages",
                       "notes", "authlog", "shellhistory", "cron", "trash", "yara"})
MAX_HITS = 100_000
META_MODULE = "worker.fs"
MAX_NAME = 1024
_KEYS = {"op", "size", "path", "recursive", "detectors", "max_size", "volume", "offset", "length", "patterns",
         "max_hits", "types", "scope"}


class TaskParamsError(ValueError):
    pass


def validate(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or set(params) - _KEYS or not {"op", "size"} <= set(params):
        raise TaskParamsError(f"invalid params keys: {sorted(params) if isinstance(params, dict) else params!r}")
    p = {"path": "/", "recursive": True, "detectors": [], "max_size": 1 << 30, "volume": 0,
         "offset": 0, "length": 0, "patterns": None, "max_hits": 10_000, "types": ["jpeg"], "scope": "unallocated",
         **params}
    if p["op"] not in OPS:
        raise TaskParamsError(f"unknown op {p['op']!r}")
    if type(p["length"]) is not int or not 0 <= p["length"] <= MAX_READ_OP:
        raise TaskParamsError(f"length must be 0..{MAX_READ_OP}")
    for name in ("size", "max_size", "volume", "offset"):
        if type(p[name]) is not int or p[name] < 0:
            raise TaskParamsError(f"{name} must be a non-negative integer")
    if type(p["path"]) is not str or not p["path"].startswith("/") or type(p["recursive"]) is not bool:
        raise TaskParamsError("path must be absolute and recursive a bool")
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
            header_regex(p["types"])
        except (ValueError, TypeError) as exc:
            raise TaskParamsError(str(exc)) from exc
    if type(p["max_hits"]) is not int or not 0 < p["max_hits"] <= MAX_HITS:
        raise TaskParamsError(f"max_hits must be 1..{MAX_HITS}")
    dets = p["detectors"]
    if type(dets) is not list or any(d not in DETECTORS for d in dets) or len(set(dets)) != len(dets):
        raise TaskParamsError(f"detectors must be a subset of {sorted(DETECTORS)}")
    return p


def children(fs: Any, path: str) -> Iterator[FileEntry]:
    """Direct children only; relies on walk() yielding a directory's entries before descending."""
    base = path.rstrip("/")
    for e in fs.walk(path):
        if e.path.rsplit("/", 1)[0] != base:
            break
        yield e


def _worker_rules() -> bytes:
    from analizator.detect.yara_scan import RULES_FILE
    from analizator.worker.bootstrap import TMP_ENV

    with open(os.path.join(os.environ[TMP_ENV], RULES_FILE), "rb") as fh:
        return fh.read()


def scan_artifacts(fs: Any, p: dict[str, Any], errors: list[str],
                   rules: bytes | None = None) -> Iterator[Artifact]:
    if "signatures" in p["detectors"]:
        from analizator.detect.signatures import scan_signatures

        yield from scan_signatures(fs, fs.walk(), errors)
    if "launchd" in p["detectors"]:
        from analizator.detect.persistence_launchd import scan_launchd

        yield from scan_launchd(fs, fs.walk(), errors)
    if "quarantine" in p["detectors"]:
        from analizator.artifacts.macos_quarantine import scan_events_db, scan_xattrs

        yield from scan_events_db(fs, fs.walk(), errors)
        yield from scan_xattrs(fs, fs.walk(), errors)
    if "tcc" in p["detectors"]:
        from analizator.artifacts.macos_tcc import scan_tcc

        yield from scan_tcc(fs, fs.walk(), errors)
    if "dsstore" in p["detectors"]:
        from analizator.artifacts.macos_dsstore import scan_dsstore

        yield from scan_dsstore(fs, fs.walk(), errors)
    if "macho" in p["detectors"]:
        from analizator.detect.macho_scan import scan_macho

        yield from scan_macho(fs, fs.walk(), errors)
    if "profiles" in p["detectors"]:
        from analizator.artifacts.macos_profiles import scan_profiles

        yield from scan_profiles(fs, fs.walk(), errors)
    if "btm" in p["detectors"]:
        from analizator.artifacts.macos_btm import scan_btm

        yield from scan_btm(fs, fs.walk(), errors)
    if "system" in p["detectors"]:
        from analizator.artifacts.macos_system import scan_system

        yield from scan_system(fs, fs.walk(), errors)
    if "fsevents" in p["detectors"]:
        from analizator.artifacts.macos_fsevents import scan_fsevents

        yield from scan_fsevents(fs, fs.walk(), errors)
    if "knowledgec" in p["detectors"]:
        from analizator.artifacts.macos_knowledgec import scan_knowledgec

        yield from scan_knowledgec(fs, fs.walk(), errors)
    if "biome" in p["detectors"]:
        from analizator.artifacts.macos_biome import scan_biome

        yield from scan_biome(fs, fs.walk(), errors)
    if "unifiedlog" in p["detectors"]:
        from analizator.artifacts.macos_unifiedlog import scan_unifiedlog

        yield from scan_unifiedlog(fs, fs.walk(), errors)
    if "browsers" in p["detectors"]:
        from analizator.artifacts.browsers import scan_browsers

        yield from scan_browsers(fs, fs.walk(), errors)
    if "messages" in p["detectors"]:
        from analizator.artifacts.macos_messages import scan_messages

        yield from scan_messages(fs, fs.walk(), errors)
    if "notes" in p["detectors"]:
        from analizator.artifacts.macos_notes import scan_notes

        yield from scan_notes(fs, fs.walk(), errors)
    if "authlog" in p["detectors"]:
        from analizator.artifacts.unix_auth import scan_authlog

        yield from scan_authlog(fs, fs.walk(), errors)
    if "shellhistory" in p["detectors"] or "cron" in p["detectors"]:
        from analizator.artifacts.unix_shell import scan_shell

        yield from scan_shell(fs, fs.walk(), errors, "shellhistory" in p["detectors"], "cron" in p["detectors"])
    if "trash" in p["detectors"]:
        from analizator.artifacts.macos_trash import scan_trash

        yield from scan_trash(fs, fs.walk(), errors)
    if "yara" in p["detectors"]:
        from analizator.detect.yara_scan import scan_yara

        yield from scan_yara(fs, fs.walk(), rules if rules is not None else _worker_rules(), errors)


def digest_artifacts(fs: Any, p: dict[str, Any], errors: list[str]) -> Iterator[Artifact]:
    from analizator.detect.hashlist import digest_files

    for e, d in digest_files(fs, fs.walk(), errors, p["max_size"]):
        yield Artifact("detect.hashlist", "file_digest", e.path, e.mtime_ns,
                       {"size": d.size, "md5": d.md5, "sha1": d.sha1, "sha256": d.sha256})


def open_fs(image: Any, size: int, volume: int) -> Any:
    """APFS container -> libfsapfs (one volume); anything else -> pytsk3."""
    from analizator.fs.apfs import ApfsFileSystem, is_apfs

    if size >= 4096 and is_apfs(image):
        return ApfsFileSystem(image, 0, size, volume)
    from analizator.fs.tsk import TskFileSystem

    return TskFileSystem(image, Partition(0, 0, size, "none", ""))


def run(ch: Channel, p: dict[str, Any], fs_factory: Any = None) -> None:
    image = RemoteImage(ch, p["size"])
    if p["op"] == "carve" and p["scope"] == "all":
        return run_carve(ch, image, p, None)
    if fs_factory is None:
        fs = open_fs(image, p["size"], p["volume"])
    else:
        fs = fs_factory(image, Partition(0, 0, p["size"], "none", ""))
    # first message after hello: metadata for the parent, never stored as evidence
    ch.artifact(Artifact(META_MODULE, "fs_info", "/", None, {"fs_type": str(fs.fs_type)}))
    errors: list[str] = []
    if p["op"] == "walk":
        entries = fs.walk(p["path"]) if p["recursive"] else children(fs, p["path"])
        for e in entries:
            ch.entry(e)
    elif p["op"] == "stat":
        ch.entry(fs.stat(p["path"]))
        try:
            sizes = {k[:MAX_NAME]: len(v) for k, v in list(fs.xattrs(p["path"]).items())[:256]}
        except (OSError, ValueError, AttributeError) as exc:
            sizes, errors = {}, [f"xattrs: {exc}"]
        ch.artifact(Artifact(META_MODULE, "xattr_sizes", p["path"], None, {"sizes": sizes}))
    elif p["op"] == "read":
        data = fs.read(p["path"], p["offset"], p["length"])
        ch.artifact(Artifact(META_MODULE, "file_data", p["path"], None,
                             {"offset": p["offset"], "b64": base64.b64encode(data).decode("ascii")}))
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
    else:
        arts = scan_artifacts(fs, p, errors) if p["op"] == "scan" else digest_artifacts(fs, p, errors)
        for a in arts:
            ch.artifact(a)
    for msg in dict.fromkeys([*errors, *getattr(fs, "errors", [])]):
        ch.error(msg)


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.fs", __version__)
    try:
        run(ch, p)
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        ch.error(f"task failed: {type(exc).__name__}: {exc}")
        ch.done()
        return 1
    ch.done()
    return 0
