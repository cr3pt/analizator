# FILE: src/analizator/isolated.py
"""Evidence opened for analysis without decoding hostile containers in this process (T-037c).

open_evidence() returns a RawImage for RAW files and devices (no parsing: plain pread) and an
IsolatedImage for every container: E01/Ex01 (libewf runs in the worker, T-037d),
DMG, VMDK, qcow2, VHD, VHDX, .sparseimage and sparsebundle. An IsolatedImage only opens
the container's files read-only; decoding, partition scanning and hashing run in workers.
"""
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from analizator.contracts.types import Artifact, ImageInfo, Partition
from analizator.hashing import MAX_UPDATES, Digests, hash_image
from analizator.imageio import open_image, sniff
from analizator.partitions import PartitionTable, scan
from analizator.worker.evidence import DIR_KINDS, SEGMENT_KINDS, SINGLE_FILE_KINDS, FileSetHandler
from analizator.worker.gate import require_worker_sandbox
from analizator.worker.limits import Limits

TASK = "analizator.worker.tasks.image"
IMAGE_LIMITS = Limits(memory_bytes=2 << 30, cpu_seconds=86_400, wall_seconds=86_400.0, max_artifacts=4)
MAX_SIZE = 1 << 60
_HEX = re.compile(r"[0-9a-f]+")


class IsolatedImageError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class _Probe:
    info: ImageInfo
    table: PartitionTable
    stored: dict[str, str]
    acquired: str = ""


def _int(v: Any, lo: int = 0, hi: int = MAX_SIZE) -> int:
    if type(v) is not int or not lo <= v <= hi:
        raise IsolatedImageError("worker sent an invalid number")
    return v


def _text(v: Any, limit: int = 256) -> str:
    if type(v) is not str:
        raise IsolatedImageError("worker sent an invalid string")
    return v[:limit]


def _partition(raw: Any, size: int) -> Partition:
    if not isinstance(raw, dict):
        raise IsolatedImageError("worker sent an invalid partition")
    off, length = _int(raw.get("offset")), _int(raw.get("length"))
    if off + length > size:
        raise IsolatedImageError("partition outside the image")
    label = raw.get("label")
    return Partition(_int(raw.get("index"), 0, 1 << 20), off, length, _text(raw.get("scheme"), 16),
                     _text(raw.get("type_id"), 64), None if label is None else _text(label))


def _run(handler: Any, params: dict[str, Any], sandbox: bool, limits: Limits,
         secret: str | None = None, progress: Callable[[int], None] | None = None,
         total: int = 0) -> dict[str, Any]:
    from analizator.worker.supervisor import run_worker

    results: list[Artifact] = []
    previous = 0
    invalid = False

    def receive(a: Artifact) -> None:
        nonlocal previous, invalid
        if a.module == "worker.image" and a.kind == "hash_progress":
            done = a.data.get("done")
            if type(done) is int and previous < done <= total and progress is not None:
                previous = done
                progress(done)
        elif a.module == "worker.image" and a.kind == "image_digests" and not results:
            results.append(a)
        else:
            invalid = True

    if progress is None:
        res = run_worker(TASK, limits, handler, params=params, sandbox=sandbox, secret=secret)
        results.extend(res.artifacts)
    else:
        limits = replace(limits, max_artifacts=limits.max_artifacts + MAX_UPDATES + 1)
        res = run_worker(TASK, limits, handler, params={**params, "progress": True}, sandbox=sandbox,
                         secret=secret, on_artifact=receive)
    if res.status == "failed":
        raise IsolatedImageError(f"{params['container']}: {'; '.join(res.errors[-3:])}"[:500])
    if res.status != "ok" or len(results) != 1 or invalid:
        last = res.stderr_tail.strip().splitlines()[-1:] or [res.detail]
        kind = params["container"]
        raise IsolatedImageError(f"{kind} worker {res.status}: {'; '.join([*res.errors[-3:], *last])}"[:500])
    return results[0].data


def _parse_info(d: dict[str, Any], path: str, fmt: str) -> _Probe:
    """Validate the worker's image_info: every number and string is hostile."""
    size = _int(d.get("size"))
    sector = _int(d.get("sector_size"), 512, 1 << 16)
    parts, warns, scheme = d.get("partitions"), d.get("warnings"), d.get("scheme")
    stored = d.get("stored_hashes", {})
    if type(parts) is not list or type(warns) is not list or len(parts) > 1024:
        raise IsolatedImageError("worker sent an invalid partition table")
    if not isinstance(stored, dict) or set(stored) - {"md5", "sha1"} or any(
            type(v) is not str or not _HEX.fullmatch(v) or len(v) != (32 if k == "md5" else 40)
            for k, v in stored.items()):
        raise IsolatedImageError("worker sent invalid stored hashes")
    return _Probe(ImageInfo(path, size, fmt, sector), PartitionTable(
        None if scheme is None else _text(scheme, 16), tuple(_partition(p, size) for p in parts),
        tuple(_text(w, 500) for w in warns[:64])), dict(stored), _text(d.get("acquired") or "", 64))


class IsolatedImage:
    """Container evidence decoded only inside sandboxed workers."""

    def __init__(self, path: str, kind: str, sandbox: bool = True, limits: Limits = IMAGE_LIMITS,
                 secret: str | None = None) -> None:
        self.path, self.kind, self.sandbox, self._limits = path, kind, sandbox, limits
        self._secret = secret  # encrypted DMG password: only ever handed to workers (env)
        self._handler = FileSetHandler(kind, path)
        self._probe: _Probe | None = None

    def handler(self) -> FileSetHandler:
        return self._handler

    def _run(self, op: str) -> dict[str, Any]:
        return _run(self._handler, {"op": op, "container": self.kind}, self.sandbox, self._limits, self._secret)

    def _probed(self) -> _Probe:
        if self._probe is None:
            self._probe = _parse_info(self._run("info"), self.path, self.kind)
        return self._probe

    def info(self) -> ImageInfo:
        return self._probed().info

    def partition_table(self) -> PartitionTable:
        return self._probed().table

    def stored_hashes(self) -> dict[str, str]:
        """Acquisition hashes stored in an E01 (read by the worker); empty for other containers."""
        return dict(self._probed().stored)

    def acquired(self) -> str:
        """E01 header acquisition date (text from the worker, not parsed here); "" when absent."""
        return self._probed().acquired

    def digests(self, progress: Callable[[int], None] | None = None) -> Digests:
        if progress is None:
            d = self._run("hash")
        else:
            d = _run(self._handler, {"op": "hash", "container": self.kind}, self.sandbox, self._limits,
                     self._secret, progress, self.info().size)
        size = _int(d.get("size"))
        hexes: list[str] = []
        for k, n in (("md5", 32), ("sha1", 40), ("sha256", 64)):
            h = d.get(k)
            if type(h) is not str or len(h) != n or not _HEX.fullmatch(h):
                raise IsolatedImageError("worker sent invalid digests")
            hexes.append(h)
        if size != self.info().size:
            raise IsolatedImageError("worker hashed a different number of bytes than the image holds")
        return Digests(size, *hexes)

    def close(self) -> None:
        self._handler.close()

    def __enter__(self) -> IsolatedImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def open_evidence(path: str, sandbox: bool = True, secret: str | None = None) -> Any:
    """secret: password of an encrypted DMG (decrypted only in the workers, T-008b3)."""
    require_worker_sandbox()  # before sniff(): nothing is read on a host without a worker sandbox
    kind = sniff(path)
    if kind in SINGLE_FILE_KINDS | DIR_KINDS | SEGMENT_KINDS:
        return IsolatedImage(path, kind, sandbox, secret=secret)
    return open_image(path)


def partition_table(img: Any, sandbox: bool = True) -> PartitionTable:
    """GPT/APM/MBR parsed in a worker for every image (T-039): for RAW the parent serves the bytes."""
    if isinstance(img, IsolatedImage):
        return img.partition_table()
    from analizator.worker.evidence import image_handler

    info = img.info()
    if info.size <= 0:
        return scan(img)  # nothing to parse; avoids a worker for empty inputs
    d = _run(image_handler(img), {"op": "info", "container": "raw", "size": info.size,
                                  "sector": info.sector_size}, sandbox, IMAGE_LIMITS)
    probe = _parse_info(d, info.path, info.format)
    if probe.info.size != info.size:
        raise IsolatedImageError("worker saw a different image size")
    return probe.table


def media_digests(img: Any, progress: Callable[[int], None] | None = None) -> Digests:
    if progress is not None:
        return img.digests(progress) if isinstance(img, IsolatedImage) else hash_image(img, progress=progress)
    return img.digests() if isinstance(img, IsolatedImage) else hash_image(img)
