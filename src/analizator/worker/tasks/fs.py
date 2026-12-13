# FILE: src/analizator/worker/tasks/fs.py
"""Filesystem task run inside the sandboxed worker (T-012f): parse a partition with pytsk3.

The parent exposes ONE partition window as evidence (offsets start at 0). Operations:
- walk:    stream FileEntry records (path, recursive)
- scan:    run detectors that need file contents (signatures, launchd, macho, ...) and stream artifacts
- digests: stream "file_digest" artifacts (MD5/SHA-1/SHA-256); the parent matches hash lists
- search:  full-text / regex hits ("search_hit" artifacts, detect/search.py)
- preview: safe preview blocks of one file (preview/run.py, T-044)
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

OPS = frozenset({"walk", "scan", "digests", "stat", "read", "search", "recover", "carve", "preview"})
MAX_READ_OP = 1 << 20  # one GUI preview page; base64 fits in one IPC frame
DETECTORS = frozenset({"signatures", "launchd", "quarantine", "tcc", "dsstore", "macho", "profiles", "btm",
                       "system", "fsevents", "knowledgec", "biome", "unifiedlog", "browsers", "messages",
                       "notes", "keychain", "spotlight", "authlog", "journal", "shellhistory", "cron", "trash", "yara"})
MAX_HITS = 100_000
META_MODULE = "worker.fs"
MAX_NAME = 1024
_KEYS = {"op", "size", "path", "recursive", "detectors", "max_size", "volume", "offset", "length", "patterns",
         "max_hits", "types", "scope", "secret_kind", "container", "window", "plugin", "page"}


class TaskParamsError(ValueError):
    pass


def validate(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or set(params) - _KEYS or not {"op", "size"} <= set(params):
        raise TaskParamsError(f"invalid params keys: {sorted(params) if isinstance(params, dict) else params!r}")
    p = {"path": "/", "recursive": True, "detectors": [], "max_size": 1 << 30, "volume": 0,
         "offset": 0, "length": 0, "patterns": None, "max_hits": 10_000, "types": ["jpeg"], "scope": "unallocated", "secret_kind": None,
         "container": None, "window": None, "plugin": "auto", "page": 0, **params}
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
    if p["op"] == "preview":
        from analizator.preview.run import check_params

        if not check_params(p["plugin"], p["page"]):
            raise TaskParamsError("preview: unknown plugin or bad page")
    _validate_container(p)
    if p["secret_kind"] not in (None, "password", "recovery"):
        raise TaskParamsError("secret_kind must be password or recovery")
    if type(p["max_hits"]) is not int or not 0 < p["max_hits"] <= MAX_HITS:
        raise TaskParamsError(f"max_hits must be 1..{MAX_HITS}")
    dets = p["detectors"]
    if type(dets) is not list or any(d not in DETECTORS for d in dets) or len(set(dets)) != len(dets):
        raise TaskParamsError(f"detectors must be a subset of {sorted(DETECTORS)}")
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


# detector -> (module, functions called as fn(fs, fs.walk(), errors)); order = scan order
SIMPLE: dict[str, tuple[str, tuple[str, ...]]] = {
    "signatures": ("analizator.detect.signatures", ("scan_signatures",)),
    "launchd": ("analizator.detect.persistence_launchd", ("scan_launchd",)),
    "quarantine": ("analizator.artifacts.macos_quarantine", ("scan_events_db", "scan_xattrs")),
    "tcc": ("analizator.artifacts.macos_tcc", ("scan_tcc",)),
    "dsstore": ("analizator.artifacts.macos_dsstore", ("scan_dsstore",)),
    "macho": ("analizator.detect.macho_scan", ("scan_macho",)),
    "profiles": ("analizator.artifacts.macos_profiles", ("scan_profiles",)),
    "btm": ("analizator.artifacts.macos_btm", ("scan_btm",)),
    "system": ("analizator.artifacts.macos_system", ("scan_system",)),
    "fsevents": ("analizator.artifacts.macos_fsevents", ("scan_fsevents",)),
    "knowledgec": ("analizator.artifacts.macos_knowledgec", ("scan_knowledgec",)),
    "biome": ("analizator.artifacts.macos_biome", ("scan_biome",)),
    "unifiedlog": ("analizator.artifacts.macos_unifiedlog", ("scan_unifiedlog",)),
    "browsers": ("analizator.artifacts.browsers", ("scan_browsers",)),
    "messages": ("analizator.artifacts.macos_messages", ("scan_messages",)),
    "notes": ("analizator.artifacts.macos_notes", ("scan_notes",)),
    "keychain": ("analizator.artifacts.macos_keychain", ("scan_keychain",)),
    "spotlight": ("analizator.artifacts.macos_spotlight", ("scan_spotlight",)),
    "authlog": ("analizator.artifacts.unix_auth", ("scan_authlog",)),
    "journal": ("analizator.artifacts.linux_journal", ("scan_journal",)),
}


def scan_artifacts(fs: Any, p: dict[str, Any], errors: list[str],
                   rules: bytes | None = None) -> Iterator[Artifact]:
    import importlib

    dets = p["detectors"]
    for name, (module, funcs) in SIMPLE.items():
        if name in dets:
            mod = importlib.import_module(module)
            for fn in funcs:
                yield from getattr(mod, fn)(fs, fs.walk(), errors)
    if "shellhistory" in dets or "cron" in dets:
        from analizator.artifacts.unix_shell import scan_shell

        yield from scan_shell(fs, fs.walk(), errors, "shellhistory" in dets, "cron" in dets)
    if "trash" in dets:
        from analizator.artifacts.macos_trash import scan_trash

        yield from scan_trash(fs, fs.walk(), errors)
    if "yara" in dets:
        from analizator.detect.yara_scan import scan_yara

        yield from scan_yara(fs, fs.walk(), rules if rules is not None else _worker_rules(), errors)


def digest_artifacts(fs: Any, p: dict[str, Any], errors: list[str]) -> Iterator[Artifact]:
    from analizator.detect.hashlist import digest_files

    for e, d in digest_files(fs, fs.walk(), errors, p["max_size"]):
        yield Artifact("detect.hashlist", "file_digest", e.path, e.mtime_ns,
                       {"size": d.size, "md5": d.md5, "sha1": d.sha1, "sha256": d.sha256})


def open_fs(image: Any, size: int, volume: int, secret: str | None = None, kind: str | None = None) -> Any:
    """APFS container -> libfsapfs (one volume); anything else -> pytsk3."""
    from analizator.fs.apfs import ApfsFileSystem, is_apfs

    if size >= 4096 and is_apfs(image):
        if kind == "recovery":
            return ApfsFileSystem(image, 0, size, volume, recovery_key=secret)
        return ApfsFileSystem(image, 0, size, volume, password=secret)
    from analizator.fs.tsk import TskFileSystem

    return TskFileSystem(image, Partition(0, 0, size, "none", ""))


def run(ch: Channel, p: dict[str, Any], fs_factory: Any = None) -> None:
    from analizator.unlock import take_from_env

    secret = take_from_env()  # first thing: out of os.environ before any evidence is parsed
    image: Any
    if p["container"] is not None:
        from analizator.worker.container import Window, open_container

        image = Window(open_container(ch, p["container"], secret), *p["window"])
    else:
        image = RemoteImage(ch, p["size"])
    if p["op"] == "carve" and p["scope"] == "all":
        return run_carve(ch, image, p, None)
    if fs_factory is None:
        fs = open_fs(image, p["size"], p["volume"], secret, p["secret_kind"])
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
    elif p["op"] == "preview":
        from analizator.preview.run import run_preview

        run_preview(fs, p["path"], p["plugin"], p["page"], p["max_size"], ch.artifact)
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
        from analizator.fs.tsk import FilesystemOpenError

        ch.error(f"cannot open filesystem: {exc}" if isinstance(exc, FilesystemOpenError)
                 else f"task failed: {type(exc).__name__}: {exc}")
        ch.done()
        return 1
    ch.done()
    return 0
