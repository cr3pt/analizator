# FILE: src/analizator/worker/tasks/memory.py
"""Worker task "memory" (T-059): parse a memory dump served by the parent, byte for byte.

params: {"op": "info"|"scan", "size": <dump bytes>[, "patterns": [...], "yara": bool, "banners": bool,
"max_hits": int, "carve": bool, "stripe": [lane, lanes, mapped_start]]}. info sends one `memory_info` artifact (format, runs, header metadata); scan streams
memory_hit / kernel_banner / yara_match artifacts and `scan_progress` meta artifacts. YARA rules
compiled by the parent arrive in the per-run directory (detect.yara_scan.RULES_FILE).
"""
import json
import os
import time
from itertools import batched
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.client import Channel, RemoteImage

META_MODULE = "worker.memory"
OPS = frozenset({"info", "scan"})
MAX_HITS = 1_000_000
PROGRESS_EVERY = 256 << 20
SAVE_SECONDS = 30
_KEYS = {"op", "size", "patterns", "yara", "banners", "max_hits", "carve", "resume", "stripe"}


def validate(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or set(params) - _KEYS or not {"op", "size"} <= set(params):
        raise ValueError("params must be {op, size[, patterns, yara, banners, max_hits]}")
    p = {"patterns": None, "yara": False, "banners": True, "max_hits": 10_000, "carve": False, **params}
    if p["op"] not in OPS or type(p["size"]) is not int or p["size"] <= 0:
        raise ValueError("bad op or size")
    if any(type(p[k]) is not bool for k in ("yara", "banners", "carve")):
        raise ValueError("yara, banners and carve must be bools")
    if type(p["max_hits"]) is not int or not 0 < p["max_hits"] <= MAX_HITS:
        raise ValueError(f"max_hits must be 1..{MAX_HITS}")
    if "stripe" in p:
        stripe = p["stripe"]
        if (type(stripe) is not list or len(stripe) != 3 or any(type(i) is not int for i in stripe)
                or not 0 <= stripe[0] < stripe[1] or stripe[2] < 0 or p.get("resume") or p["op"] != "scan"):
            raise ValueError("invalid memory stripe")
    if type(p.get("resume", False)) is not bool:
        raise ValueError("resume must be a bool")
    if p["patterns"] is not None:
        from analizator.detect.search import validate as validate_patterns

        p["patterns"] = validate_patterns(p["patterns"])
    return p


def _rules() -> bytes:
    from analizator.worker.tasks.fs_scan import _worker_rules

    return _worker_rules()


def run(ch: Channel, p: dict[str, Any]) -> None:
    from analizator.memory.dump import open_dump

    img = RemoteImage(ch, p["size"])
    dump = open_dump(img.read_at, p["size"])
    ch.artifact(Artifact(META_MODULE, "memory_info", "", None, dump.summary()))
    if p["op"] != "scan":
        return
    if "stripe" in p:
        _stripe(ch, dump, p, img)
        return
    from analizator.memory.carve_strings import Tally
    from analizator.memory.scan import Options, scan_dump
    from analizator.worker.bootstrap import TMP_ENV

    errors: list[str] = []
    tally = Tally()
    state: dict[str, Any] = {}
    if p.get("resume"):
        filename = os.path.join(os.environ[TMP_ENV], "resume.jsonl")
        with open(filename, "rb") as stream:
            state = json.loads(next(stream))
            for line in stream:
                k, v, n, phys = json.loads(line)
                tally.values[k, v] = [n, phys]
    mark = state.get("done", 0)
    saved = time.monotonic()
    total = dump.layer.mapped

    def save(done: int, hits: int, seen: set[bytes], current: Tally) -> None:
        nonlocal mark, saved
        now = time.monotonic()
        if done - mark < PROGRESS_EVERY and done != total and now - saved < SAVE_SECONDS:
            return
        mark, saved = done, now
        for keys in batched(current.dirty, 128, strict=False):
            rows = [[*key, *current.values[key]] for key in keys]
            ch.artifact(Artifact(META_MODULE, "tally", "", None, {"rows": rows}))
        current.dirty.clear()
        ch.artifact(Artifact(META_MODULE, "scan_progress", "", None,
                             {"done": done, "total": total, "hits": hits, "dropped": current.dropped,
                              "seen": sorted(b.decode("ascii") for b in seen)}))

    opts = Options(p["patterns"] or [], _rules() if p["yara"] else None, p["banners"], p["max_hits"], p["carve"])
    for art in scan_dump(dump, opts, errors, resume=state, tally=tally, save=save):
        ch.artifact(art)
    for e in dict.fromkeys(errors):
        ch.error(e)


def _stripe(ch: Channel, dump: Any, p: dict[str, Any], img: RemoteImage) -> None:
    """Each worker handles every Nth chunk, including the usual overlap, in physical order."""
    from analizator.detect.search import compile_patterns
    from analizator.memory.carve_strings import Tally
    from analizator.memory.scan import CHUNK, OVERLAP, Options, _scanner, scan_chunk

    class Batch(Tally):
        def add(self, kind: str, value: str, phys: int) -> None:
            super().add(kind, value, phys)
            if len(self.values) >= 128:
                self.flush()

        def flush(self) -> None:
            if self.values:
                rows = [[*key, *v] for key, v in self.values.items()]
                ch.artifact(Artifact(META_MODULE, "batch", "", None, {"rows": rows}))
                self.values.clear()
                self.dirty.clear()

    lane, lanes, done = p["stripe"]
    opts = Options(p["patterns"] or [], _rules() if p["yara"] else None, p["banners"], p["max_hits"], p["carve"])
    pats, scanner, tally = compile_patterns(opts.patterns), _scanner(opts.yara), Batch()
    for i, (phys, fo, length, last) in enumerate(dump.layer.ranges(CHUNK, OVERLAP, done)):
        start = done
        done += length - (0 if last else OVERLAP)
        if i % lanes != lane:
            continue
        buf = img.read_at(fo, length)
        if len(buf) != length:
            raise OSError("short memory read")
        for art in scan_chunk(opts, pats, scanner, set(), tally, phys, buf, last, fo):
            ch.artifact(art)
        tally.flush()
        ch.artifact(Artifact(META_MODULE, "chunk_end", "", None, {"start": start, "done": done}))


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.memory", __version__)
    try:
        run(ch, p)
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        ch.error(f"memory task failed: {type(exc).__name__}: {exc}")
        ch.done()
        return 1
    ch.done()
    return 0
