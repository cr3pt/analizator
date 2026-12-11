# FILE: src/analizator/isolated.py
"""Evidence opened for analysis without decoding hostile containers in this process (T-037c).

open_evidence() returns a RawImage for RAW files and devices (no parsing: plain pread) and an
IsolatedImage for every container: E01/Ex01 (libewf runs in the worker, T-037d),
DMG, VMDK, qcow2, VHD, VHDX, .sparseimage and sparsebundle. An IsolatedImage only opens
the container's files read-only; decoding, partition scanning and hashing run in workers.
"""
import re
from dataclasses import dataclass
from typing import Any

from analizator.contracts.types import ImageInfo, Partition
from analizator.hashing import Digests, hash_image
from analizator.imageio import open_image, sniff
from analizator.partitions import PartitionTable, scan
from analizator.worker.evidence import DIR_KINDS, SEGMENT_KINDS, SINGLE_FILE_KINDS, FileSetHandler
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


class IsolatedImage:
    """Container evidence decoded only inside sandboxed workers."""

    def __init__(self, path: str, kind: str, sandbox: bool = True, limits: Limits = IMAGE_LIMITS) -> None:
        self.path, self.kind, self.sandbox, self._limits = path, kind, sandbox, limits
        self._handler = FileSetHandler(kind, path)
        self._probe: _Probe | None = None

    def handler(self) -> FileSetHandler:
        return self._handler

    def _run(self, op: str) -> dict[str, Any]:
        from analizator.worker.supervisor import run_worker

        res = run_worker(TASK, self._limits, self._handler, params={"op": op, "container": self.kind},
                         sandbox=self.sandbox)
        if res.status != "ok" or len(res.artifacts) != 1:
            last = res.stderr_tail.strip().splitlines()[-1:] or [res.detail]
            raise IsolatedImageError(f"{self.kind} worker {res.status}: {'; '.join([*res.errors[-3:], *last])}"[:500])
        return res.artifacts[0].data

    def _probed(self) -> _Probe:
        if self._probe is None:
            d = self._run("info")
            size = _int(d.get("size"))
            sector = _int(d.get("sector_size"), 512, 1 << 16)
            parts = d.get("partitions")
            warns = d.get("warnings")
            scheme = d.get("scheme")
            stored = d.get("stored_hashes", {})
            if type(parts) is not list or type(warns) is not list or len(parts) > 1024:
                raise IsolatedImageError("worker sent an invalid partition table")
            if not isinstance(stored, dict) or set(stored) - {"md5", "sha1"} or any(
                    type(v) is not str or not _HEX.fullmatch(v) or len(v) != (32 if k == "md5" else 40)
                    for k, v in stored.items()):
                raise IsolatedImageError("worker sent invalid stored hashes")
            self._probe = _Probe(ImageInfo(self.path, size, self.kind, sector), PartitionTable(
                None if scheme is None else _text(scheme, 16), tuple(_partition(p, size) for p in parts),
                tuple(_text(w, 500) for w in warns[:64])), dict(stored))
        return self._probe

    def info(self) -> ImageInfo:
        return self._probed().info

    def partition_table(self) -> PartitionTable:
        return self._probed().table

    def stored_hashes(self) -> dict[str, str]:
        """Acquisition hashes stored in an E01 (read by the worker); empty for other containers."""
        return dict(self._probed().stored)

    def digests(self) -> Digests:
        d = self._run("hash")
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


def open_evidence(path: str, sandbox: bool = True) -> Any:
    kind = sniff(path)
    if kind in SINGLE_FILE_KINDS | DIR_KINDS | SEGMENT_KINDS:
        return IsolatedImage(path, kind, sandbox)
    return open_image(path)


def partition_table(img: Any) -> PartitionTable:
    return img.partition_table() if isinstance(img, IsolatedImage) else scan(img)


def media_digests(img: Any) -> Digests:
    return img.digests() if isinstance(img, IsolatedImage) else hash_image(img)
