# FILE: src/analizator/fsbackend.py
"""Where filesystem parsing runs (T-012f): in the sandboxed worker (default) or in-process.

Both backends expose the same push-style API used by the CLI. The worker backend gives the
worker only a window over ONE partition, through IPC (SPEC 4.5); pytsk3 and the detectors
never run in the main process. The in-process backend exists for tests with fake filesystems.
"""
import base64
import binascii
from collections.abc import Callable, Iterable
from contextlib import nullcontext
from dataclasses import replace
from threading import Lock
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.plugins.registry import BY_NAME
from analizator.worker.evidence import image_handler
from analizator.worker.limits import Limits

if TYPE_CHECKING:
    from analizator.file_scan_history import DigestCache
    from analizator.parallel_digests import Plan, ReadCache
    from analizator.parallel_scan_groups import Consumer, ElasticGroup, Group

TASK = "analizator.worker.tasks.fs"
META_MODULE = "worker.fs"
# RAM guides lane/cache planning. Long filesystem jobs end on completion or cancellation.
FS_LIMITS = Limits(memory_bytes=2 << 30, enforce_memory=False, cpu_seconds=None, wall_seconds=None,
                   max_artifacts=None, stream_results=True)

CLAMAV_RESIDENT = 2 << 30  # scheduling estimate, plus 1 GiB private workspace per slot
CLAMAV_MEMORY = 6 << 30  # full official signature set: ~1.5 GB resident, more address space

EntrySink = Callable[[FileEntry], None]
IndexSink = Callable[[FileEntry, str, str], None]
ArtifactSink = Callable[[Artifact], None]
ProgressSink = Callable[[dict[str, Any]], None]  # fs_progress reports, checked by scan_eta.check


MAX_READ_OP = 1 << 20
# One preview (T-044): one file decoded by an untrusted-format decoder, so tight limits.
PREVIEW_LIMITS = Limits(memory_bytes=1536 << 20, cpu_seconds=60, wall_seconds=120.0, max_artifacts=4096)
PREVIEW_MAX_BYTES = 64 << 20


class WorkerFailed(RuntimeError):
    """The worker did not finish normally (crash, limit, protocol or sandbox error)."""


class ScanResourceFailure(WorkerFailed):
    """A scan with an index can be retried once with streaming metadata."""


class EvidenceError(RuntimeError):
    """The worker ran normally and reported that it cannot use the evidence (e.g. no filesystem)."""


def _tracker(on_progress: ProgressSink | None) -> Any:
    from analizator.worker.tasks.fs_progress import Tracker

    return Tracker(on_progress) if on_progress is not None else None


def _header_progress(on_progress: ProgressSink | None, routes: tuple[str, ...]) -> ProgressSink | None:
    if on_progress is None or not routes:
        return on_progress

    def progress(update: dict[str, Any]) -> None:
        if update.get("phase") in ("plan", "file_cursor", "complete"):
            update = {**update, "header_routes": list(routes)}
        on_progress(update)

    return progress


class InProcessFs:
    def __init__(self, fs: Any) -> None:
        self._fs = fs
        self.digest_cache: DigestCache | None = None
        self.fs_type = str(fs.fs_type)

    def windows_records(self, path: str, query: str, regex: bool, limit: int, sink: ArtifactSink) -> list[str]:
        from analizator.artifacts.windows_records import browse

        errors: list[str] = []
        for record in browse(self._fs, path, query, regex, limit, errors):
            sink(record)
        return errors

    def history(self, path: str, sink: ArtifactSink) -> list[str]:
        from analizator.plugins.standard.browsers import history

        errors: list[str] = []
        for i, record in enumerate(history(self._fs, self._fs.stat(path), errors)):
            if i >= 50000:
                errors.append("History truncated at the display limit")
                break
            sink(record)
        return errors

    def index_files(self, sink: IndexSink) -> list[str]:
        from analizator.worker.tasks.file_index import describe

        for e in self._fs.walk():
            sink(e, *describe(self._fs, e))
        return self._errors([])

    def _errors(self, extra: list[str]) -> list[str]:
        return [*extra, *getattr(self._fs, "errors", [])]

    def browse(self, path: str, sink: EntrySink) -> dict[str, str]:
        from analizator.worker.tasks.fs import children, folder_kind

        kinds = {}
        for entry in list(children(self._fs, path)):
            sink(entry)
            if entry.kind == "dir" and entry.allocated:
                kinds[entry.path] = folder_kind(self._fs, entry.path)
        return kinds

    def walk(self, path: str, recursive: bool, sink: EntrySink) -> list[str]:
        from analizator.worker.tasks.fs import children

        for e in self._fs.walk(path) if recursive else children(self._fs, path):
            sink(e)
        return self._errors([])

    def scan(self, detectors: list[str], sink: ArtifactSink, yara_rules: bytes | None = None,
             clamav: dict[str, Any] | None = None, on_progress: ProgressSink | None = None,
             cursor: list[Any] | None = None, *, streaming: bool = False,
             priority: tuple[str, bytes] | None = None,
             file_resume: dict[str, Any] | None = None,
             header_routes: tuple[str, ...] = (),
             deep_covered: tuple[str, ...] = ()) -> list[str]:
        from analizator.file_scan_history import content_identity
        from analizator.worker.tasks.fs import scan_artifacts

        errors: list[str] = []
        params = {"detectors": detectors, "clamav": clamav, "cursor": cursor}
        on_progress = _header_progress(on_progress, header_routes)
        if header_routes:
            params["scan_header_routes"] = list(header_routes)
        if deep_covered:
            params["deep_covered"] = list(deep_covered)
        if streaming:
            params["index_bytes"] = 0
        if file_resume is not None:
            params["file_resume"] = {key: file_resume[key] for key in ("name", "cursor")}
        if priority is not None:
            params["priority_phase"] = priority[0]

        cache = self.digest_cache if priority is not None else None
        with cache.open() if cache is not None else nullcontext() as lookup:
            def cached_sha256(entry: FileEntry) -> str | None:
                try:
                    identity = content_identity(entry)
                except ValueError:
                    return None
                return lookup(identity) if lookup is not None else None

            for a in scan_artifacts(self._fs, params, errors, yara_rules, _tracker(on_progress),
                                    priority_data=priority[1] if priority is not None else None,
                                    cached_sha256=cached_sha256 if lookup is not None else None):
                sink(a)
        return self._errors(errors)

    def digests(self, max_size: int | None, sink: ArtifactSink, path: str = "/",
                on_progress: ProgressSink | None = None, *, count_first: bool = True,
                hash_checkpoint: bool = False, hash_cursor: list[Any] | None = None,
                classify: bool = False) -> list[str]:
        from analizator.worker.tasks.fs import digest_artifacts

        errors: list[str] = []
        params: dict[str, Any] = {"max_size": max_size, "path": path, "count_first": count_first}
        if classify:
            params["digest_classify"] = True
        if hash_checkpoint:
            params["hash_checkpoint"] = True
        if hash_cursor is not None:
            params["hash_cursor"] = hash_cursor
        for a in digest_artifacts(self._fs, params, errors, _tracker(on_progress)):
            sink(a)
        return self._errors(errors)


    def search(self, patterns: list[dict[str, Any]], max_hits: int, max_size: int, sink: ArtifactSink,
               path: str = "/") -> list[str]:
        from analizator.detect.search import search_files, validate

        errors: list[str] = []
        for a in search_files(self._fs, self._fs.walk(path), validate(patterns), errors, max_hits, max_size):
            sink(a)
        return self._errors(errors)

    def recover(self, max_size: int, sink: ArtifactSink, path: str = "/") -> list[str]:
        from analizator.recover import recover_messages

        errors: list[str] = []
        for a in recover_messages(self._fs, self._fs.walk(path), max_size, errors):
            sink(a)
        return self._errors(errors)

    def export(self, path: str, recursive: bool, max_size: int, sink: ArtifactSink, *,
               include_ads: bool = False, include_xattrs: bool = False) -> list[str]:
        from analizator.recover import export_messages
        from analizator.worker.tasks.fs import export_entries

        errors: list[str] = []
        entries = export_entries(self._fs, path, recursive, include_ads, include_xattrs=include_xattrs)
        for a in export_messages(self._fs, entries, max_size, errors, include_xattrs=include_xattrs):
            sink(a)
        return self._errors(errors)

    def carve(self, types: list[str], scope: str, sink: ArtifactSink, *,
              text: str | None = None, max_hits: int = 1000) -> list[str]:
        raise RuntimeError("carving reads the raw partition and needs the worker backend")

    def probe_scan_layout(self) -> str:
        from analizator.scan_scope import detect

        return detect(self._fs)

    def stat(self, path: str) -> tuple[FileEntry, dict[str, int]]:
        from analizator.worker.tasks.fs import magic_type

        e = self._fs.stat(path)
        self.magic = magic_type(self._fs, e)
        try:
            sizes = {k: len(v) for k, v in self._fs.xattrs(path).items()}
        except (OSError, ValueError, AttributeError):
            sizes = {}
        return e, sizes

    def file_sha256(self, path: str, identity: tuple[int, int]) -> str:
        from analizator.worker.tasks.file_sha256 import calculate

        return calculate(self._fs, path, list(identity))

    def read(self, path: str, offset: int, size: int) -> bytes:
        return bytes(self._fs.read(path, max(0, offset), max(0, min(size, MAX_READ_OP))))

    def preview(self, path: str, plugin: str = "auto", page: int = 0, offset: int = 0, query: str = "") -> Any:
        """Tests with fake filesystems only: same blocks and validation as the worker path."""
        from analizator.preview.run import run_preview
        from analizator.preview.validate import Collector

        col = Collector()
        run_preview(self._fs, path, plugin, page, PREVIEW_MAX_BYTES, col.add, offset, query)
        return col.result()


class _ControlHandler:
    """Evidence read handler plus the serve-mode control channel (Stat on the CONTROL index)."""

    def __init__(self, inner: Any, control: int, next_request: Callable[[], int | None]) -> None:
        self._inner, self._control, self._next = inner, control, next_request

    def __call__(self, req: Any) -> bytes:
        return bytes(self._inner(req))

    def stat(self, file: int) -> int | None:
        if file == self._control:
            return self._next()
        inner = getattr(self._inner, "stat", None)
        if inner is None:
            raise OSError("stat not supported")
        return inner(file)  # type: ignore[no-any-return]


class WorkerFs:
    def __init__(self, img: Any, part: Partition, limits: Limits = FS_LIMITS, volume: int = 0,
                 sandbox: bool = True, unlock: tuple[str, str] | None = None,
                 snapshot: str | None = None, key_id: str | None = None, shadow: int | None = None) -> None:
        self._img, self._part, self._limits, self._volume = img, part, limits, volume
        self._snapshot, self._key_id, self._shadow = snapshot, key_id, shadow
        self.bitlocker: dict[str, Any] | None = None  # set when the worker unlocked a BitLocker volume
        self.view_size: int | None = None  # dump/serve: size of the decrypted / shadow-copy view
        self.on_view_size: Callable[[int], None] | None = None
        self._unlock = unlock
        self._sandbox = sandbox
        self.fs_type = "unknown"
        self.digest_workers = 1
        self.digest_pool: tuple[Plan, Any] | None = None
        self.feed_cache: ReadCache | None = None
        self._catalog: Any = None
        self._scan_blocks: Any = None
        self.file_history_sink: Callable[[list[Any]], None] | None = None
        self.digest_cache: DigestCache | None = None
        self.type_routes: dict[str, Iterable[FileEntry]] | None = None

    def _share_reads(self, child: WorkerFs) -> None:
        """Keep the store in the broker. Children only receive validated range replies."""
        child._scan_blocks = self._scan_blocks
        child.feed_cache = self.feed_cache if self._scan_blocks is None else None

    def prepare_scan_catalog(self) -> None:
        from analizator.scan_catalog import ScanCatalog

        if self._img is not None and self._eligible_parallel_source():
            self._catalog = ScanCatalog()

    def _walk_scan_files(self, walker: WorkerFs, consume: EntrySink, read_lock: Any) -> list[str]:
        from analizator.parallel_digests import FeedHandler

        def walk(emit: EntrySink) -> list[str]:
            from analizator.file_scan_history import Record

            history = self.file_history_sink
            batch: list[Record] = []

            def observed(entry: FileEntry) -> None:
                if history is not None and entry.kind == "file" and entry.path != "/":
                    batch.append(Record(entry))
                    if len(batch) >= 128:
                        history(batch.copy())
                        batch.clear()
                emit(entry)

            warnings = walker._run({"op": "walk", "path": "/", "recursive": True}, on_entry=observed,
                                   wrap=lambda source: FeedHandler(source, read_lock))
            if history is not None and batch:
                history(batch)
            return warnings

        catalog = self._catalog
        if catalog is None:
            return walk(consume)
        # Replayed readers may never launch a worker. Probe metadata was
        # already supplied by their parent, not by the untrusted entries.
        walker.fs_type, walker.bitlocker = self.fs_type, self.bitlocker
        return catalog.walk(walk, consume)

    def _run(self, params: dict[str, Any], on_artifact: ArtifactSink | None = None,
             on_entry: EntrySink | None = None, meta_kind: str | None = None,
             files: dict[str, bytes] | None = None, limits: Limits | None = None,
             read_dirs: tuple[str, ...] = (), wrap: Callable[[Any], Any] | None = None,
             on_progress: ProgressSink | None = None) -> list[str]:
        """meta_kind: worker.fs metadata artifact routed to on_artifact (others are dropped);
        scan_progress metadata goes to on_progress, which also asks the worker to send it."""
        from analizator.diagnostics import event
        from analizator.scan_eta import check
        from analizator.worker.open_progress import current_progress
        from analizator.worker.supervisor import run_worker

        history = (self.file_history_sink if params["op"] in ("scan", "digests")
                   and not params.get("digest_classify") else None)
        allowed: frozenset[str] = frozenset()
        if history is not None:
            allowed = (frozenset({"hashes"}) if params["op"] == "digests"
                       else frozenset([*params["detectors"], *params.get("scan_header_routes", [])]))
            params = {**params, "scan_history": True}
        stage = str(params["op"])
        steps: list[str] = []
        opening = current_progress()
        if opening is not None and params["op"] in ("probe", "browse", "bitlocker", "shadows", "snapshots"):
            params = {**params, "progress": True}

        def arts(a: Artifact) -> None:
            nonlocal stage, steps
            if a.module == META_MODULE:
                if a.kind == "file_history":
                    if history is not None:
                        from analizator.scan_history_trace import unpack

                        history(unpack(a.data, allowed))
                    return
                if opening is not None and a.kind == "open_stage":
                    opening.stage(a.data.get("stage"))
                    return
                if a.kind == "fs_info":
                    self.fs_type = str(a.data.get("fs_type", "unknown"))[:32]
                elif a.kind == "bitlocker_unlocked":
                    self.bitlocker = dict(a.data)
                elif a.kind == "view_size":
                    v = a.data.get("size")
                    if type(v) is not int or not 0 < v <= self._part.length or self.view_size is not None:
                        raise WorkerFailed("worker sent a bad view size")
                    self.view_size = v
                    if self.on_view_size is not None:
                        self.on_view_size(v)
                elif a.kind == "scan_progress" and on_progress is not None:
                    if a.data.get("phase") == "discovery":
                        return  # parent-side telemetry only
                    report = check(a.data)
                    if report:
                        if report["phase"] == "plan":
                            steps = report["steps"]
                            stage = "plan"
                        elif report["phase"] == "count":
                            stage = f"count entries={report['files']}"
                        elif report["step"] < len(steps):
                            stage = f"{steps[report['step']]} entries={report['files']}"
                        step = report.get("step")
                        detector = None
                        if report["phase"] == "step" and type(step) is int and step < len(steps):
                            if steps[step] in params.get("detectors", []) or steps[step] == "hashes":
                                detector = steps[step]
                        event("progress", phase=report["phase"], detector=detector, entries=report["files"],
                              size=report.get("bytes"), served=getattr(handler, "bytes_served", 0))
                    # Only the parent scheduler may report pool size.
                    update = {**a.data, "served": getattr(handler, "bytes_served", 0)}
                    update.pop("process_slots", None)
                    update.pop("header_routes", None)
                    on_progress(update)
                elif a.kind == meta_kind and on_artifact is not None:
                    on_artifact(a)
            elif on_artifact is not None and meta_kind is None:
                on_artifact(a)

        from analizator.isolated import IsolatedImage

        handler: Any
        if isinstance(self._img, IsolatedImage) and self._scan_blocks is None:
            handler = self._img.handler()
            params = {**params, "size": self._part.length, "container": self._img.kind,
                      "window": [self._part.offset, self._part.length]}
            if self._img.kind in ("e01", "ex01") and params["op"] in ("scan", "digests"):
                from analizator.scan_resources import (
                    DEFAULT_EWF_CACHE,
                    available_memory,
                    cache_budget,
                    ewf_cache_bytes,
                )

                try:
                    budget = cache_budget(self._limits.memory_bytes, available_memory())
                except (ImportError, OSError):
                    budget = params.get("index_bytes", 0) + DEFAULT_EWF_CACHE
                cache = ewf_cache_bytes(budget, params.get("index_bytes", 0))
                # The scan's streaming retry should release cache memory as well as the index.
                if params.get("index_bytes") == 0:
                    cache = min(cache, DEFAULT_EWF_CACHE)
                params["ewf_cache_bytes"] = cache
                if "index_bytes" in params:
                    params["index_bytes"] = max(0, min(params["index_bytes"], budget - cache))
                event("ewf_cache", op=params["op"], cache_bytes=cache, index_bytes=params.get("index_bytes"))
        else:
            handler = image_handler(self._img, offset=self._part.offset, length=self._part.length,
                                    cache=self._scan_blocks)
            params = {**params, "size": handler.size}
            if isinstance(self._img, IsolatedImage):
                params["logical_sector"] = self._img.info().sector_size
        if wrap is not None:
            handler = wrap(handler)
        elif self.feed_cache is not None and params["op"] in ("digests", "scan"):
            from analizator.parallel_digests import FeedHandler

            handler = FeedHandler(handler, Lock(), cache=self.feed_cache)
        if on_progress is not None:
            params = {**params, "progress": True}
        from analizator.file_scan_history import DIGEST_CACHE_DETECTORS

        cache = (self.digest_cache if self._sandbox and params["op"] == "scan"
                 and (params.get("priority_phase") or
                      (params.get("scan_feed") is True and params["detectors"] == ["clamav"]))
                 and DIGEST_CACHE_DETECTORS.intersection(params["detectors"]) else None)
        with cache.open() if cache is not None else nullcontext() as lookup:
            extra = {}
            if lookup is not None:
                params = {**params, "scan_cached_sha256": True}
                extra["on_cached_sha256"] = lookup
            res = run_worker(TASK, limits or self._limits, handler, on_artifact=arts, on_entry=on_entry, files=files,
                             sandbox=self._sandbox, read_dirs=read_dirs, secret=self._unlock[1] if self._unlock else None,
                             params={**params, "volume": self._volume, "snapshot": self._snapshot, "key_id": self._key_id,
                                     "shadow": self._shadow,
                                     "secret_kind": self._unlock[0] if self._unlock else None}, **extra)
        errors = list(res.errors)
        if res.status == "failed" and not any(e.startswith("task failed: MemoryError:") for e in errors):
            raise EvidenceError("; ".join(errors[-3:])[:500])
        if res.status != "ok":
            from analizator.cli_output import printable

            # Put trusted process information before potentially lengthy parser messages.
            detail = res.detail if res.status == "crashed" else ""
            fields = [detail, f"op={params['op']}", f"last={stage}", f"elapsed={res.elapsed_s:.1f}s"]
            if res.returncode is not None:
                fields.append(f"rc={res.returncode}")
            if params.get("container"):
                fields.append(f"format={params['container']}")
            tail = res.stderr_tail.strip().splitlines()[-1:]
            if not detail and not tail:
                tail = [res.detail]
            text = " ".join(filter(None, fields + errors[-3:] + tail))
            message = f"worker {res.status}: {printable(text[:500])}"[:500]
            if params["op"] == "scan" and (params.get("index_bytes") or params.get("scan_feed")) and (
                res.status in ("memory", "failed") or (res.status == "crashed" and res.signal == 9)
            ):
                raise ScanResourceFailure(message)
            if res.status == "failed":
                raise EvidenceError(message)
            raise WorkerFailed(message)
        return errors

    def inspect_archive_pdf(self, path: str, options: dict[str, Any], sink: ArtifactSink, *,
                            yara: bytes | None = None, clamav: dict[str, Any] | None = None) -> list[str]:
        from analizator.plugins.standard.clamav_scan import TEMP_BYTES, read_dirs
        from analizator.plugins.standard.yara_scan import RULES_FILE

        if not self._sandbox:
            raise ValueError("archive PDF inspection requires the filesystem worker sandbox")
        limits = Limits(memory_bytes=CLAMAV_MEMORY if clamav else 1 << 30,
                        cpu_seconds=60, wall_seconds=120,
                        max_artifacts=1020, max_file_bytes=TEMP_BYTES if clamav else 0)
        return self._run({"op": "archive_pdf", "path": path, "archive_pdf": options, "clamav": clamav},
                         on_artifact=sink, limits=limits, files={RULES_FILE: yara} if yara is not None else None,
                         read_dirs=read_dirs(clamav) if clamav is not None else ())

    def apfs_volumes(self) -> list[dict[str, Any]]:
        """APFS volumes of the container with their snapshots (T-010d1)."""
        out: list[dict[str, Any]] = []
        self._run({"op": "snapshots"}, on_artifact=lambda a: out.append(dict(a.data)), meta_kind="apfs_volume")
        return out

    def vss_stores(self) -> list[dict[str, Any]]:
        """Volume Shadow Copies of the (NTFS) partition, oldest first (T-066)."""
        out: list[dict[str, Any]] = []
        self._run({"op": "shadows"}, on_artifact=lambda a: out.append(dict(a.data)), meta_kind="vss_store")
        return out

    def probe(self) -> None:
        """Open the filesystem and probe the root in one sandboxed worker."""
        self._run({"op": "probe"})

    def probe_scan_layout(self) -> str:
        from analizator.scan_scope import PLATFORMS

        out: list[str] = []

        def accept(art: Artifact) -> None:
            value = art.data.get("platform")
            if out or art.source_path != "/" or type(value) is not str or value not in PLATFORMS:
                raise WorkerFailed("scan probe returned bad platform metadata")
            out.append(value)

        self._run({"op": "probe", "scan_layout": True}, on_artifact=accept, meta_kind="scan_layout")
        if not out:
            raise WorkerFailed("scan probe did not return platform metadata")
        return out[0]

    def bitlocker_info(self) -> dict[str, Any]:
        """Metadata and protectors (Identifiers) of a BitLocker volume, without unlocking (T-058)."""
        out: list[dict[str, Any]] = []
        self._run({"op": "bitlocker"}, on_artifact=lambda a: out.append(dict(a.data)), meta_kind="bitlocker_info")
        if not out:
            raise EvidenceError("worker returned no BitLocker metadata")
        return out[0]

    def browse(self, path: str, sink: EntrySink) -> dict[str, str]:
        kinds: dict[str, str] = {}

        def meta(a: Artifact) -> None:
            kind = a.data.get("kind")
            if isinstance(kind, str) and kind in ("Mixed", "Folders", "Files", "Empty"):
                kinds[a.source_path] = kind

        self._run({"op": "browse", "path": path}, on_entry=sink, on_artifact=meta, meta_kind="folder_kind")
        return kinds

    def index_files(self, sink: IndexSink) -> list[str]:
        pending: FileEntry | None = None

        def entry(e: FileEntry) -> None:
            nonlocal pending
            if pending is not None:
                raise WorkerFailed("index: missing file metadata")
            if (len(e.path) <= 4096 or self._limits.stream_results) and e.kind == "file" and e.allocated and e.size:
                pending = e
            else:
                sink(e, "", "")

        def metadata(a: Artifact) -> None:
            nonlocal pending
            magic, text = a.data.get("magic"), a.data.get("text")
            if (pending is None or pending.path != a.source_path or not isinstance(magic, str)
                    or len(magic) > 128 or not isinstance(text, str) or len(text) > 65536):
                raise WorkerFailed("index: invalid file metadata")
            sink(pending, magic, text)
            pending = None

        errors = self._run({"op": "index"}, on_entry=entry, on_artifact=metadata, meta_kind="index_text")
        if pending is not None:
            raise WorkerFailed("index: incomplete stream")
        return errors

    def windows_records(self, path: str, query: str, regex: bool, limit: int, sink: ArtifactSink) -> list[str]:
        return self._run({"op": "windows_records", "path": path, "query": query,
                          "plugin": "regex" if regex else "literal", "max_hits": limit}, on_artifact=sink)

    def history(self, path: str, sink: ArtifactSink) -> list[str]:
        return self._run({"op": "history", "path": path, "max_hits": 50000}, on_artifact=sink)

    def walk(self, path: str, recursive: bool, sink: EntrySink) -> list[str]:
        return self._run({"op": "walk", "path": path, "recursive": recursive}, on_entry=sink)

    def scan(self, detectors: list[str], sink: ArtifactSink, yara_rules: bytes | None = None,
             clamav: dict[str, Any] | None = None, on_progress: ProgressSink | None = None,
             cursor: list[Any] | None = None, *, streaming: bool = False,
             priority: tuple[str, bytes] | None = None,
             read_lock: Any = None, file_resume: dict[str, Any] | None = None,
             header_routes: tuple[str, ...] = (),
             deep_covered: tuple[str, ...] = ()) -> list[str]:
        """clamav: {lib, db[, max_size]} (T-046): both directories become sandbox read paths, and the
        worker gets room for the signature set (memory) and for ClamAV's unpacked temp files."""
        from analizator.parallel_digests import FeedHandler
        from analizator.plugins.standard.yara_scan import RULES_FILE
        from analizator.worker.tasks.scan_index import MAX_INDEX

        files = {RULES_FILE: yara_rules} if yara_rules is not None else {}
        if priority is not None:
            from analizator.scan_priority import FILE

            files[FILE] = priority[1]

        budget = min(MAX_INDEX, self._limits.memory_bytes // 5)
        try:
            from analizator.scan_resources import available_memory, cache_budget

            budget = min(budget, cache_budget(self._limits.memory_bytes, available_memory()))
        except (ImportError, OSError):
            budget = 0
        if self._scan_blocks is not None and self._scan_blocks.plan.compact:
            budget //= 2
        params: dict[str, Any] = {"op": "scan", "detectors": detectors, "index_bytes": 0 if streaming else budget}
        on_progress = _header_progress(on_progress, header_routes)
        if header_routes:
            params["scan_header_routes"] = list(header_routes)
        if deep_covered:
            params["deep_covered"] = list(deep_covered)
        if cursor is not None:
            params["cursor"] = cursor
        if priority is not None:
            params["priority_phase"] = priority[0]
        if file_resume is not None:
            params["file_resume"] = {key: file_resume[key] for key in ("name", "cursor")}
        wrap = None
        if cursor is None:
            # First useful detector may populate the metadata index. Don't
            # delay the scan just to estimate the number of files.
            params["scan_no_precount"] = True
        if read_lock is not None:
            def wrap(source: Any) -> Any:
                return FeedHandler(source, read_lock, cache=self.feed_cache)

        catalog_warnings: list[str] = []
        typed = self.type_routes.get(detectors[0]) if self.type_routes is not None and len(detectors) == 1 else None
        replay = (not streaming and len(detectors) == 1 and detectors[0] != "tcc"
                  and self._catalog is not None and self._catalog.complete())
        if typed is not None or replay:
            from itertools import islice

            from analizator.worker.digest_batch import pack

            if typed is not None:
                entries = iter(typed)
                params["scan_typed_routes"] = True
            else:
                assert self._catalog is not None
                entries = self._catalog.replay()
                catalog_warnings = self._catalog.warnings.copy()
            lock = read_lock if read_lock is not None else Lock()

            def get_batch() -> bytes:
                batch = list(islice(entries, 16))
                return pack(batch, None, catalog=True) if batch else b""

            def wrap(source: Any) -> Any:
                return FeedHandler(source, lock, get_batch, self.feed_cache)

            params.update(index_bytes=0, scan_catalog=True)
        if clamav is None:
            return [*catalog_warnings, *self._run(params, on_artifact=sink, files=files,
                                                 on_progress=on_progress, wrap=wrap)]
        from analizator.plugins.standard.clamav_scan import TEMP_BYTES, read_dirs

        limits = replace(self._limits, memory_bytes=max(self._limits.memory_bytes, CLAMAV_MEMORY),
                         max_file_bytes=TEMP_BYTES)
        return self._run({**params, "clamav": clamav}, on_artifact=sink, files=files, limits=limits,
                         read_dirs=read_dirs(clamav), on_progress=on_progress, wrap=wrap)

    def _eligible_parallel_source(self) -> bool:
        from analizator.parallel_digests import MIN_VOLUME

        if (self._part.length < MIN_VOLUME or not self._sandbox or (self._unlock is not None and self._unlock[0] == "veracrypt")
                or self._shadow is not None or self._snapshot is not None or self._volume):
            return False
        from pathlib import Path

        from analizator.isolated import IsolatedImage

        if isinstance(self._img, IsolatedImage):
            return self._img.kind != "encrypted-dmg"
        return Path(self._img.info().path).is_file()

    def engine_reserve(self, yara: bool) -> int:
        """Leave space for a reader and two ClamAV consumers, plus a concurrent YARA pool."""
        from analizator.parallel_digests import HOST_RESERVE, MIN_LANE_MEMORY, Plan

        if not self._eligible_parallel_source():
            return 0
        reserve = HOST_RESERVE + self._scan_cost("clamav", Plan(3, CLAMAV_RESIDENT))[1]
        if yara:
            reserve += self._scan_cost("yara", Plan(2, MIN_LANE_MEMORY))[1]
        return reserve

    def _parallel_plan(self, detector: str | None = None) -> Plan | None:
        if not self._eligible_parallel_source():
            return None
        from analizator.parallel_digests import plan

        if detector is None:
            import os

            from analizator.parallel_digests import available_memory, classification_plan

            try:
                return classification_plan(self._part.length, os.process_cpu_count() or 1,
                                           available_memory(), self._limits.memory_bytes)
            except (ImportError, OSError):
                return None
        if detector == "clamav":
            # Each worker holds the engine and a private volatile workspace.
            config = plan(self._part.length, CLAMAV_RESIDENT, minimum_lane=CLAMAV_RESIDENT, min_workers=2,
                          scratch_per_lane=1 << 30)
        elif detector in ("groups", "signatures"):
            from analizator.parallel_digests import STRUCTURAL_RESERVE

            config = plan(self._part.length, self._limits.memory_bytes, min_workers=2,
                          scratch_per_lane=STRUCTURAL_RESERVE if detector == "groups" else 0)
        else:
            config = plan(self._part.length, self._limits.memory_bytes, min_workers=2 if detector == "yara" else 4)
        return config

    def pipeline_plan(self, engines: list[str]) -> tuple[dict[str, Plan], int]:
        import os

        from analizator.parallel_digests import available_memory, together

        if not self._eligible_parallel_source():
            return {}, 0
        try:
            available = available_memory()
        except (ImportError, OSError):
            return {}, 0
        cpus = os.process_cpu_count() or 1
        # A RAM-backed scan has no disk latency to hide by interleaving engines.
        # Let classification use its full pool, then run all pending detectors.
        if self._scan_blocks is not None:
            return {}, 0
        budget = min(1 << 30, max(0, available) // 16)
        from analizator.parallel_digests import classification_plan

        dedicated = classification_plan(self._part.length, cpus, available, self._limits.memory_bytes)
        for selected in ([engines, ["yara"]] if len(engines) > 1 else [engines]):
            pools = together(self._part.length, cpus, available - (budget * 5 + 3) // 4,
                             self._limits.memory_bytes, CLAMAV_RESIDENT, cpus, tuple(selected))
            # For disk-backed scans overlap only if classification retains
            # at least half its slots, including more than a single consumer.
            if pools and dedicated and pools["groups"].workers >= max(3, (dedicated.workers + 1) // 2):
                return pools, budget
        return {}, 0

    def mixed_plan(self, structural: int, engines: list[str]) -> dict[str, Plan]:
        import os

        from analizator.parallel_digests import available_memory, together

        if not self._eligible_parallel_source():
            return {}
        try:
            return together(self._part.length, os.process_cpu_count() or 1, available_memory(),
                            self._limits.memory_bytes, CLAMAV_RESIDENT, structural, tuple(engines))
        except (ImportError, OSError):
            return {}

    @staticmethod
    def _scan_cost(name: str, plan: Plan) -> tuple[int, int]:
        from analizator.parallel_digests import LANE_RESERVE, STRUCTURAL_RESERVE

        reserve = LANE_RESERVE + {"groups": STRUCTURAL_RESERVE, "clamav": 1 << 30}.get(name, 0)
        return plan.workers, plan.workers * (plan.lane_bytes + reserve)

    def deferred_tail_plans(self, current: dict[str, Plan], tail: list[str]) -> dict[str, Plan]:
        """Only queue the prefix of the tail that can fit in the already reserved budget."""
        from analizator.parallel_digests import MIN_LANE_MEMORY, Plan

        limits = [self._scan_cost(name, config) for name, config in current.items()]
        slots, ram = sum(x for x, _ in limits), sum(y for _, y in limits)
        queued: dict[str, Plan] = {}
        for name in tail:
            lane = CLAMAV_RESIDENT if name == "clamav" else max(
                MIN_LANE_MEMORY, min(self._limits.memory_bytes, current["signatures"].lane_bytes))
            _, per_slot = self._scan_cost(name, Plan(1, lane))
            count = min(slots, ram // per_slot)
            if count < 2:
                continue  # An unaffordable ClamAV pool must not prevent a later YARA pool.
            queued[name] = Plan(count, lane)
        return queued

    def detector_plan(self, detector: str) -> Plan | None:
        spec = BY_NAME.get(detector)
        if spec is None or spec.pool == "none":
            return None
        return self._parallel_plan(detector)

    def group_plan(self) -> Plan | None:
        return self._parallel_plan("groups")

    def _group_share(self, names: list[str], config: Plan, waiting: int) -> Plan:
        from analizator.scan_priority import SPARSE_SHARDS

        # A sparse discovery walk needs a reader and a consumer. With a known
        # input queue, share slots with waiting stages. A lone job gets the pool.
        if waiting and len(names) == 1 and names[0] in SPARSE_SHARDS:
            routed = self.type_routes is not None and names[0] in self.type_routes
            share = max(2, config.workers // (waiting + 1)) if routed else 2
            return replace(config, workers=min(config.workers, share))
        return config

    def _stage_task(self, names: list[str], config: Plan, priority: tuple[str, bytes] | None,
                    read_lock: Any, file_resume: dict[str, Any] | None) -> tuple[Group | ElasticGroup, int]:
        from analizator.parallel_scan_groups import ElasticGroup
        from analizator.scan_priority import SHARDABLE, SPARSE_SHARDS, stage
        from analizator.worker.tasks.fs_scan import scan_steps

        if not names or set(names) & {"yara", "clamav"}:
            raise ValueError("file engines use a dedicated parallel scan")
        phase = priority[0] if priority else None

        def serial(write: ArtifactSink, progress: ProgressSink) -> list[str]:
            active = scan_steps(names, phase)
            options = {"file_resume": file_resume} if file_resume and file_resume["name"] in active else {}
            return self.scan(names, write, on_progress=progress, priority=priority, read_lock=read_lock, **options)

        name = names[0]
        if len(names) != 1 or name not in SHARDABLE or config.workers < 2:
            return serial, 1
        mark = file_resume["cursor"] if file_resume and file_resume["name"] == stage(name, phase) else None

        def make(slots: int) -> Group:
            if slots == 1:
                return serial

            def execute(write: ArtifactSink, progress: ProgressSink) -> list[str]:
                return self.scan_parallel(name, replace(config, workers=slots), write, None, None, progress, priority,
                                          read_lock=read_lock, file_cursor=mark)
            return execute

        # A sparse stage must never hold up the next jobs just to get a second
        # slot. If only one slot is free, start it with the serial parser.
        return (ElasticGroup(make, minimum=1), config.workers) if name in SPARSE_SHARDS else (
            ElasticGroup(make), config.workers)

    def _ready_lane(self, lane: WorkerFs, consumer: Consumer) -> Consumer:
        write, progress, finish = consumer

        def update(event: dict[str, Any]) -> None:
            if lane.fs_type != "unknown":
                self.fs_type, self.bitlocker = lane.fs_type, lane.bitlocker
            progress(event)

        return write, update, finish

    def scan_groups(self, groups: list[list[str]], config: Plan, sink: ArtifactSink,
                    begin: Callable[[], ProgressSink], on_result: Callable[[list[str]], None],
                    priority: tuple[str, bytes] | None, *, read_lock: Any = None,
                    observe: Callable[[int, dict[str, Any]], None] | None = None,
                    preview: Callable[[Artifact], Artifact | None] | None = None,
                    file_resume: dict[str, Any] | None = None,
                    file_resumes: dict[str, dict[str, Any]] | None = None,
                    ready: Callable[[int, list[str]], Consumer] | None = None) -> None:
        from analizator.diagnostics import event
        from analizator.parallel_scan_groups import run
        from analizator.worker.tasks.fs_scan import scan_steps

        if len(groups) < 2 or config.workers < 2:
            raise ValueError("parallel detector groups exceed the worker budget")
        limits = replace(self._limits, memory_bytes=config.lane_bytes)
        read_lock = read_lock if read_lock is not None else Lock()
        lanes = [WorkerFs(self._img, self._part, limits, self._volume, sandbox=self._sandbox, unlock=self._unlock,
                          snapshot=self._snapshot, key_id=self._key_id, shadow=self._shadow) for _ in groups]

        for lane in lanes:
            lane._catalog = self._catalog
            lane.file_history_sink = self.file_history_sink
            lane.digest_cache = self.digest_cache
            self._share_reads(lane)
            lane.type_routes = self.type_routes
            lane.fs_type, lane.bitlocker = self.fs_type, self.bitlocker
        phase = priority[0] if priority else None
        steps = [list(dict.fromkeys(scan_steps(names, phase))) for names in groups]
        resumes = file_resumes or ({file_resume["name"]: file_resume} if file_resume else {})
        jobs = [lane._stage_task(names, self._group_share(names, config, len(groups) - i - 1), priority, read_lock,
                                next((resumes[name] for name in stages if name in resumes), None))
                for i, (lane, names, stages) in enumerate(zip(lanes, groups, steps, strict=True))]
        event("detector_groups", workers=min(config.workers, sum(slots for _, slots in jobs)), lane_bytes=config.lane_bytes)
        run([task for task, _ in jobs], sink, begin, on_result, observe=observe, preview=preview,
            capacity=(config.workers, 0), costs=[(slots, 0) for _, slots in jobs],
            ready=(lambda index: self._ready_lane(lanes[index], ready(index, steps[index]))) if ready else None)
        self.fs_type, self.bitlocker = lanes[-1].fs_type, lanes[-1].bitlocker

    def scan_mixed(self, groups: list[list[str]], configs: dict[str, Plan], sink: ArtifactSink,
                   begin: Callable[[], ProgressSink], on_result: Callable[[list[str]], None],
                   yara_rules: bytes | None, clamav: dict[str, Any] | None, priority: tuple[str, bytes] | None, *,
                   observe: Callable[[int, dict[str, Any]], None] | None = None,
                    preview: Callable[[Artifact], Artifact | None] | None = None,
                   file_resume: dict[str, Any] | None = None,
                   deferred: dict[str, Plan] | None = None,
                   header_routes: tuple[str, ...] = (),
                   file_resumes: dict[str, dict[str, Any]] | None = None,
                   ready: Callable[[int, list[str]], Consumer] | None = None) -> None:
        from analizator.parallel_scan_groups import ElasticGroup, run
        from analizator.scan_priority import stage
        from analizator.worker.tasks.fs_scan import scan_steps

        read_lock = Lock()
        phase = priority[0] if priority else None

        def lane(config: Plan | None = None) -> WorkerFs:
            limits = self._limits if config is None else replace(self._limits, memory_bytes=config.lane_bytes)
            worker = WorkerFs(self._img, self._part, limits, self._volume, sandbox=self._sandbox,
                              unlock=self._unlock, snapshot=self._snapshot, key_id=self._key_id, shadow=self._shadow)
            worker._catalog = self._catalog
            worker.file_history_sink = self.file_history_sink
            worker.digest_cache = self.digest_cache
            self._share_reads(worker)
            worker.type_routes = self.type_routes
            worker.fs_type, worker.bitlocker = self.fs_type, self.bitlocker
            return worker

        resumes = file_resumes or ({file_resume["name"]: file_resume} if file_resume else {})

        def engine(name: str, fs: WorkerFs, config: Plan) -> Group:
            def execute(write: ArtifactSink, progress: ProgressSink) -> list[str]:
                mark = resumes.get(stage(name, phase))
                options = {"file_cursor": mark["cursor"]} if mark else {}
                return fs.scan_parallel(name, config, write, yara_rules if name == "yara" else None,
                                        clamav if name == "clamav" else None, progress, priority,
                                        read_lock=read_lock, preview=preview, **options)
            return execute

        front = [(name, lane(), configs[name]) for name in ("signatures",) if name in configs]
        tail = [(name, lane(), configs[name]) for name in ("clamav", "yara") if name in configs]
        group_lanes = [lane(configs["groups"]) for _ in groups]
        steps = [[stage(name, phase)] for name, _, _ in front]
        if header_routes:
            if steps != [["signatures"]] or phase is not None:
                raise ValueError("header routes need the full signatures pass")
            steps[0].extend(header_routes)
        group_steps = [list(dict.fromkeys(scan_steps(names, phase))) for names in groups]
        steps += group_steps
        steps += [[stage(name, phase)] for name, _, _ in tail]
        jobs = [fs._stage_task(names, self._group_share(names, configs["groups"], len(groups) - i - 1),
                              priority, read_lock,
                              next((resumes[name] for name in stages if name in resumes), None))
                for i, (names, fs, stages) in enumerate(zip(groups, group_lanes, group_steps, strict=True))]
        tasks: list[Group | ElasticGroup] = [engine(name, fs, config) for name, fs, config in front]
        tasks += [task for task, _ in jobs]
        tasks += [engine(name, fs, config) for name, fs, config in tail]
        costs = [self._scan_cost(name, config) for name, _, config in front]
        costs += [self._scan_cost("groups", replace(configs["groups"], workers=slots)) for _, slots in jobs]
        costs += [self._scan_cost(name, config) for name, _, config in tail]

        def queued(name: str, fs: WorkerFs, plan: Plan) -> ElasticGroup:
            return ElasticGroup(lambda slots: engine(name, fs, replace(plan, workers=slots)))

        lanes = [fs for _, fs, _ in front] + group_lanes + [fs for _, fs, _ in tail]
        for name, config in (deferred or {}).items():
            deferred_lane = lane()
            lanes.append(deferred_lane)
            tasks.append(queued(name, deferred_lane, config))
            steps.append([stage(name, phase)])
            costs.append(self._scan_cost(name, config))
        budget = [self._scan_cost(name, config) for name, config in configs.items()]
        capacity = sum(slots for slots, _ in budget), sum(size for _, size in budget)
        run(tasks, sink, begin, on_result, observe=observe, preview=preview,
            preview_groups=len(front) + len(groups), preview_from=len(front), capacity=capacity, costs=costs,
            ready=(lambda index: self._ready_lane(lanes[index], ready(index, steps[index]))) if ready else None)
        self.fs_type, self.bitlocker = lanes[-1].fs_type, lanes[-1].bitlocker

    def scan_parallel(self, detector: str, config: Plan, sink: ArtifactSink,
                      yara_rules: bytes | None, clamav: dict[str, Any] | None,
                      on_progress: ProgressSink, priority: tuple[str, bytes] | None, *, read_lock: Any = None,
                      preview: Callable[[Artifact], Artifact | None] | None = None,
                      file_cursor: list[Any] | None = None, header_routes: tuple[str, ...] = (),
                      deep_covered: tuple[str, ...] = (),
                      feed: Callable[[EntrySink], list[str]] | None = None) -> list[str]:
        from analizator.diagnostics import event
        from analizator.parallel_digests import FeedHandler, run_ordered
        from analizator.plugins.standard.clamav_scan import TEMP_BYTES, read_dirs
        from analizator.plugins.standard.yara_scan import RULES_FILE, Coverage, validate_coverage
        from analizator.scan_priority import (
            FILE_ENGINES,
            SHARDABLE,
            key,
            stage,
            unpack,
            valid_header_routes,
        )
        from analizator.worker.tasks.scan_index import candidate

        if header_routes and (detector != "signatures" or priority is not None
                              or not valid_header_routes(list(header_routes))):
            raise ValueError("invalid header routes")
        spec = BY_NAME.get(detector)
        if spec is None or spec.pool == "none" or (spec.strategy == "clamav") != (clamav is not None):
            raise ValueError("invalid parallel detector")
        module = spec.artifact_modules[0]
        phase, packed = priority if priority is not None and detector in FILE_ENGINES else (None, b"")
        keys = unpack(packed)
        include = candidate(detector)
        step = stage(detector, phase)
        limits = replace(self._limits, memory_bytes=CLAMAV_MEMORY if clamav is not None else config.lane_bytes,
                         max_file_bytes=TEMP_BYTES if clamav else 0)
        files = {RULES_FILE: yara_rules} if yara_rules is not None and detector == "yara" else {}
        dirs = read_dirs(clamav) if clamav is not None else ()
        read_lock = read_lock if read_lock is not None else Lock()
        totals_lock = Lock()
        warnings: list[str] = []
        coverage = Coverage().summary()
        visited = assigned = 0

        def lane() -> WorkerFs:
            worker = WorkerFs(self._img, self._part, limits, self._volume, sandbox=self._sandbox, unlock=self._unlock,
                              snapshot=self._snapshot, key_id=self._key_id, shadow=self._shadow)
            worker.file_history_sink = self.file_history_sink
            worker.digest_cache = self.digest_cache
            self._share_reads(worker)
            return worker

        walker = lane()

        typed = self.type_routes.get(detector) if self.type_routes is not None else None

        def walk(consume: EntrySink) -> list[str]:
            nonlocal visited, assigned
            if typed is not None:
                for e in typed:
                    visited += 1
                    matched = bool(keys and e.allocated and e.size and key(e.path) in keys)
                    if phase is None or matched == (phase == "recognized"):
                        assigned += 1
                        consume(e)
                return []
            targeted = detector == "tcc" and file_cursor is None

            def route(e: FileEntry) -> None:
                nonlocal visited, assigned
                if not targeted:
                    visited += 1
                if not include(e):
                    return
                matched = bool(keys and e.allocated and e.size and key(e.path) in keys)
                if phase is None or matched == (phase == "recognized"):
                    assigned += 1
                    consume(e)

            def examined(d: dict[str, Any]) -> None:
                nonlocal visited
                from analizator.scan_eta import check

                if (event := check(d)) is not None and event["phase"] == "count":
                    visited = max(visited, event["files"])

            if feed is not None:
                return feed(route)
            if not targeted:
                return self._walk_scan_files(walker, route, read_lock)
            return walker._run({"op": "tcc_candidates", "path": "/", "recursive": True}, on_entry=route,
                               on_progress=examined, wrap=lambda source: FeedHandler(source, read_lock))

        def scan(get: Callable[[], bytes], consume: ArtifactSink, acknowledge: ProgressSink) -> list[str]:
            completed = False
            last = Coverage().summary()

            def report(update: dict[str, Any]) -> None:
                nonlocal completed, last
                if update.get("phase") == "file_batch":
                    warnings = update.get("warnings")
                    overflow = update.get("overflow")
                    if (completed or type(warnings) is not list or len(warnings) > 100 or type(overflow) is not bool
                            or any(type(w) is not str or len(w) > 512 for w in warnings)):
                        raise ValueError("invalid parallel detector batch")
                    metadata = {"warnings": warnings, "overflow": overflow}
                    if detector == "yara":
                        incoming = validate_coverage(update.get("yara_coverage"))
                        delta = dict(incoming)
                        for field in Coverage.__dataclass_fields__:
                            delta[field] = int(incoming[field]) - int(last[field])
                        metadata["yara_coverage"] = validate_coverage(delta)
                        last = incoming
                    elif "yara_coverage" in update:
                        raise ValueError("unexpected parallel detector coverage")
                    acknowledge(metadata)
                    return
                if update.get("phase") != "complete":
                    return
                if completed or update.get("name") != detector:
                    raise ValueError("invalid parallel detector completion")
                completed = True
                if detector == "yara":
                    incoming = validate_coverage(update.get("yara_coverage"))
                    if incoming != last:
                        raise ValueError("parallel YARA coverage differs from acknowledged batches")
                    with totals_lock:
                        for name in Coverage.__dataclass_fields__:
                            coverage[name] = int(coverage[name]) + int(incoming[name])

            params = {"op": "scan", "detectors": [detector], "index_bytes": 0, "scan_feed": True}
            if deep_covered:
                params["deep_covered"] = list(deep_covered)
            if header_routes:
                params["scan_header_routes"] = list(header_routes)
            if typed is not None:
                params["scan_typed_routes"] = True
            if clamav is not None:
                params["clamav"] = clamav
            errors = lane()._run(params, on_artifact=consume, files=files, read_dirs=dirs, on_progress=report,
                                 wrap=lambda source: FeedHandler(source, read_lock, get, self.feed_cache))
            if not completed:
                raise ValueError("parallel detector did not report completion")
            return errors

        event("detector_workers", detector=detector, workers=config.workers, lane_bytes=config.lane_bytes)
        def progress(update: dict[str, Any]) -> None:
            if header_routes and update.get("phase") in ("plan", "file_cursor"):
                update = {**update, "header_routes": list(header_routes)}
            on_progress(update)

        allowed = (*spec.artifact_modules, *(m for route in header_routes for m in BY_NAME[route].artifact_modules))
        warnings = run_ordered(workers=config.workers, max_size=None, walk=walk, engine=scan, sink=sink,
                               progress=progress if header_routes else on_progress, module=module, step=step, preview=preview,
                               allowed_modules=allowed, engine_cursor=file_cursor, stream_results=True,
                               discovery=(lambda: (max(visited, assigned), assigned)) if detector in SHARDABLE else None)
        self.fs_type, self.bitlocker = walker.fs_type, walker.bitlocker
        details: dict[str, Any] = {}
        if detector == "yara":
            relevant = ("files_scanned", "files_skipped_empty", "files_skipped_unallocated",
                        "files_skipped_size", "files_read_error", "files_engine_error")
            if sum(int(coverage[name]) for name in relevant) + (file_cursor[0] if file_cursor else 0) != assigned:
                raise ValueError("parallel YARA coverage does not match the assigned files")
            details["yara_coverage"] = validate_coverage(coverage)
        on_progress({"phase": "complete", "name": step, "warnings": [str(w)[:512] for w in warnings[:100]],
                     **({"header_routes": list(header_routes)} if header_routes else {}), **details})
        return warnings

    def _digests_parallel(self, max_size: int | None, sink: ArtifactSink, on_progress: ProgressSink | None,
                          config: Plan, *, hash_checkpoint: bool = False,
                          hash_cursor: list[Any] | None = None, classify: bool = False) -> list[str]:
        from analizator.diagnostics import event
        from analizator.parallel_digests import FeedHandler, run_ordered

        limits = replace(self._limits, memory_bytes=config.lane_bytes)
        read_lock = self.digest_pool[1] if self.digest_pool else Lock()
        event("digest_workers", workers=config.workers, lane_bytes=config.lane_bytes)

        def lane() -> WorkerFs:
            worker = WorkerFs(self._img, self._part, limits, self._volume, sandbox=self._sandbox, unlock=self._unlock,
                              snapshot=self._snapshot, key_id=self._key_id, shadow=self._shadow)
            worker.file_history_sink = self.file_history_sink
            worker.digest_cache = self.digest_cache
            self._share_reads(worker)
            return worker

        walker = lane()
        if classify:
            walker.file_history_sink = None  # The parent records each durable classification once.

        def walk(consume: EntrySink) -> list[str]:
            return self._walk_scan_files(walker, consume, read_lock)

        def digest(get: Callable[[], bytes], consume: ArtifactSink) -> list[str]:
            return lane()._run({"op": "digests", "max_size": max_size, "count_first": False, "digest_feed": True,
                                **({"digest_classify": True} if classify else {})},
                               on_artifact=consume, wrap=lambda source: FeedHandler(source, read_lock, get, self.feed_cache))

        self.digest_workers = config.workers
        errors = run_ordered(workers=config.workers, max_size=max_size, walk=walk, digest=digest,
                             sink=sink, progress=on_progress, hash_checkpoint=hash_checkpoint,
                             hash_cursor=hash_cursor, classify=classify, dispatch=self.digest_pool is not None)
        self.fs_type, self.bitlocker = walker.fs_type, walker.bitlocker
        return errors

    def digests(self, max_size: int | None, sink: ArtifactSink, path: str = "/",
                on_progress: ProgressSink | None = None, *, count_first: bool = True,
                hash_checkpoint: bool = False, hash_cursor: list[Any] | None = None,
                classify: bool = False) -> list[str]:
        self.digest_workers = 1
        if not count_first and path == "/":
            config = self.digest_pool[0] if self.digest_pool else self._parallel_plan()
            if config is not None:
                if hash_checkpoint:
                    return self._digests_parallel(max_size, sink, on_progress, config,
                                                  hash_checkpoint=True, hash_cursor=hash_cursor,
                                                  **({"classify": True} if classify else {}))
                return self._digests_parallel(max_size, sink, on_progress, config,
                                              **({"classify": True} if classify else {}))
        params: dict[str, Any] = {"op": "digests", "max_size": max_size, "path": path, "count_first": count_first}
        if classify:
            params["digest_classify"] = True
        if hash_checkpoint:
            params["hash_checkpoint"] = True
        if hash_cursor is not None:
            params["hash_cursor"] = hash_cursor
        return self._run(params, on_artifact=sink, on_progress=on_progress)

    def search(self, patterns: list[dict[str, Any]], max_hits: int, max_size: int, sink: ArtifactSink,
               path: str = "/") -> list[str]:
        return self._run({"op": "search", "patterns": patterns, "max_hits": max_hits, "max_size": max_size,
                          "path": path}, on_artifact=sink)

    def recover(self, max_size: int, sink: ArtifactSink, path: str = "/") -> list[str]:
        from analizator.recover import KIND

        return self._run({"op": "recover", "max_size": max_size, "path": path}, on_artifact=sink, meta_kind=KIND)

    def export(self, path: str, recursive: bool, max_size: int, sink: ArtifactSink, *,
               include_ads: bool = False, include_xattrs: bool = False) -> list[str]:
        from analizator.recover import KIND

        return self._run({"op": "export", "path": path, "recursive": recursive, "max_size": max_size,
                          "include_ads": include_ads, "include_xattrs": include_xattrs},
                         on_artifact=sink, meta_kind=KIND)

    def carve(self, types: list[str], scope: str, sink: ArtifactSink, *,
              text: str | None = None, max_hits: int = 1000) -> list[str]:
        from analizator.recover import KIND

        request = {"op": "carve", "types": types, "scope": scope}
        if text is not None:
            request.update(query=text, max_hits=max_hits)
        return self._run(request, on_artifact=sink, meta_kind=KIND)

    def dump(self, sink: Callable[[int, bytes], None]) -> list[str]:
        """Decoded bytes of the partition in order (T-065); decrypted when the backend has a secret, as
        in a shadow copy with `shadow`. The worker is untrusted: it announces the view size (at most the
        partition) first; offsets must be contiguous and chunks bounded. Size: self.view_size."""
        from analizator.worker.tasks.fs_dump import CHUNK, KIND

        state = {"next": 0}

        def chunk(a: Artifact) -> None:
            raw, off = a.data.get("b64"), a.data.get("offset")
            if not isinstance(raw, str) or off != state["next"]:
                raise WorkerFailed("dump: chunk out of order")
            try:
                data = base64.b64decode(raw.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError) as exc:
                raise WorkerFailed("dump: bad base64") from exc
            if self.view_size is None or not data or len(data) > CHUNK or off + len(data) > self.view_size:
                raise WorkerFailed("dump: bad chunk size")
            sink(off, data)
            state["next"] = off + len(data)

        errors = self._run({"op": "dump"}, on_artifact=chunk, meta_kind=KIND)
        if state["next"] != self.view_size:
            raise WorkerFailed(f"dump: worker sent {state['next']} of {self.view_size} bytes")
        return errors

    def serve(self, next_request: Callable[[], int | None], sink: ArtifactSink) -> list[str]:
        """T-070: long-lived worker answering reads; next_request() blocks and returns the encoded
        request (fs_dump.run_serve) or None to stop. Chunks go to sink unvalidated: the caller checks."""
        from analizator.worker.tasks.fs_dump import CONTROL, KIND

        def wrap(inner: Any) -> Any:
            return _ControlHandler(inner, CONTROL, next_request)

        return self._run({"op": "serve"}, on_artifact=sink, meta_kind=KIND, wrap=wrap)

    def stat(self, path: str) -> tuple[FileEntry, dict[str, int]]:
        got: list[FileEntry] = []
        sizes: dict[str, int] = {}
        self.magic = ""

        def meta(a: Artifact) -> None:
            self.magic = str(a.data.get("magic") or "")[:128]
            raw = a.data.get("sizes")
            if isinstance(raw, dict):
                sizes.update({str(k): v for k, v in raw.items() if type(v) is int and v >= 0})

        def entry(e: FileEntry) -> None:
            if got:
                raise WorkerFailed("stat: worker returned more than one entry")
            got.append(e)

        self._run({"op": "stat", "path": path}, on_artifact=meta, on_entry=entry, meta_kind="xattr_sizes")
        if len(got) != 1:
            raise WorkerFailed("stat: worker returned no entry")
        return got[0], sizes

    def file_sha256(self, path: str, identity: tuple[int, int]) -> str:
        from analizator.worker.tasks.file_sha256 import KIND, validate

        validate(path, list(identity))
        result: list[str] = []

        def accept(a: Artifact) -> None:
            value = a.data.get("sha256")
            if (result or a.source_path != path or type(value) is not str
                    or len(value) != 64 or value.strip("0123456789abcdef")):
                raise WorkerFailed("file hash: malformed reply")
            result.append(value)

        errors = self._run({"op": KIND, "path": path, "file_identity": list(identity)},
                           on_artifact=accept, meta_kind=KIND, limits=replace(self._limits, max_artifacts=16))
        if errors or len(result) != 1:
            raise WorkerFailed("file hash: no verified result")
        return result[0]

    def read(self, path: str, offset: int, size: int) -> bytes:
        length = max(0, min(size, MAX_READ_OP))
        chunks: list[bytes] = []

        def meta(a: Artifact) -> None:
            raw = a.data.get("b64")
            if not isinstance(raw, str) or a.data.get("offset") != offset:
                raise WorkerFailed("read: malformed reply")
            try:
                data = base64.b64decode(raw.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError) as exc:
                raise WorkerFailed("read: bad base64") from exc
            if len(data) > length:
                raise WorkerFailed("read: more data than requested")
            chunks.append(data)

        self._run({"op": "read", "path": path, "offset": max(0, offset), "length": length},
                  on_artifact=meta, meta_kind="file_data")
        if len(chunks) != 1:
            raise WorkerFailed("read: worker returned no data")
        return chunks[0]

    def preview(self, path: str, plugin: str = "auto", page: int = 0, offset: int = 0, query: str = "") -> Any:
        """Safe preview blocks (preview.validate.Preview); decoding only in the worker (T-044)."""
        from analizator.preview.validate import Collector, PreviewInvalid

        col, bad = Collector(), list[str]()

        def part(a: Artifact) -> None:
            if not bad:
                try:
                    col.add(a)
                except PreviewInvalid as exc:
                    bad.append(str(exc))

        self._run({"op": "preview", "path": path, "plugin": plugin, "page": page, "offset": offset,
                   "query": query, "max_size": PREVIEW_MAX_BYTES}, on_artifact=part, limits=PREVIEW_LIMITS)
        try:
            if bad:
                raise PreviewInvalid(bad[0])
            return col.result()
        except PreviewInvalid as exc:
            raise WorkerFailed(f"preview: worker sent an invalid preview ({exc})") from exc
