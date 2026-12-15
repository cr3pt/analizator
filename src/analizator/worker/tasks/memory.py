# FILE: src/analizator/worker/tasks/memory.py
"""Worker task "memory" (T-059): parse a memory dump served by the parent, byte for byte.

params: {"op": "info"|"scan", "size": <dump bytes>[, "patterns": [...], "yara": bool, "banners": bool,
"max_hits": int, "carve": bool]}. info sends one `memory_info` artifact (format, runs, header metadata); scan streams
memory_hit / kernel_banner / yara_match artifacts and `scan_progress` meta artifacts. YARA rules
compiled by the parent arrive in the per-run directory (detect.yara_scan.RULES_FILE).
"""
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.client import Channel, RemoteImage

META_MODULE = "worker.memory"
OPS = frozenset({"info", "scan"})
MAX_HITS = 1_000_000
PROGRESS_EVERY = 256 << 20
_KEYS = {"op", "size", "patterns", "yara", "banners", "max_hits", "carve"}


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
    from analizator.memory.scan import Options, scan_dump

    errors: list[str] = []
    mark = [0]

    def progress(done: int) -> None:
        if done - mark[0] >= PROGRESS_EVERY:
            mark[0] = done
            ch.artifact(Artifact(META_MODULE, "scan_progress", "", None,
                                 {"done": done, "total": dump.layer.mapped}))

    opts = Options(p["patterns"] or [], _rules() if p["yara"] else None, p["banners"], p["max_hits"], p["carve"])
    for art in scan_dump(dump, opts, errors, progress):
        ch.artifact(art)
    for e in dict.fromkeys(errors):
        ch.error(e)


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
