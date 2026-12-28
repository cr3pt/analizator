# FILE: src/analizator/memory/run.py
"""Parent side of memory dump analysis (T-059): serve the dump to the "memory" worker, check what
comes back. The dump is only pread here (like a RAW image); every header is parsed in the worker."""
import json
import os
import re
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from analizator.contracts.types import Artifact
from analizator.imageio.raw import RawImage
from analizator.memory.formats import KINDS
from analizator.scan_resume import Checkpoint
from analizator.worker.evidence import image_handler
from analizator.worker.limits import Limits

TASK = "analizator.worker.tasks.memory"
META_MODULE = "worker.memory"
LIMITS = Limits(memory_bytes=1 << 30, cpu_seconds=7 * 86_400, wall_seconds=7 * 86_400.0, max_artifacts=2_000_000)
ALLOWED = {("memory", k) for k in ("memory_hit", "kernel_banner", "memory_url", "memory_email", "memory_endpoint",
                                   "memory_cmdline", "memory_shell_history", "memory_image", "memory_hive")} \
    | {("memory.yara", "yara_match")}
_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
MAX_DEPTH, MAX_ITEMS, MAX_STR = 4, 64, 512


class MemoryDumpError(RuntimeError):
    pass


def clean(v: Any, depth: int = 0) -> Any:
    """JSON-like value from the worker, bounded in depth, length and size."""
    if v is None or type(v) in (bool, int, float):
        return v
    if type(v) is str:
        return v[:MAX_STR]
    if depth >= MAX_DEPTH:
        return None
    if type(v) is list:
        return [clean(x, depth + 1) for x in v[:MAX_ITEMS]]
    if type(v) is dict:
        return {str(k)[:64]: clean(x, depth + 1) for k, x in list(v.items())[:MAX_ITEMS]}
    return None


def _info(d: dict[str, Any]) -> dict[str, Any]:
    out = clean(d)
    if out.get("format") not in KINDS or any(type(out.get(k)) is not int or out[k] < 0
                                             for k in ("file_size", "runs", "mapped_bytes", "max_address")):
        raise MemoryDumpError("worker sent an invalid memory_info")
    return out


def run_memory(path: str, params: dict[str, Any], sink: Callable[[Artifact], None] | None = None,
               progress: Callable[[int, int], None] | None = None, sandbox: bool = True,
               yara_rules: bytes | None = None, *, job: Checkpoint | None = None,
               counts: dict[str, int] | None = None, events: Callable[[Artifact], None] | None = None,
               memory_bytes: int = LIMITS.memory_bytes) -> tuple[dict[str, Any], list[str]]:
    """(memory_info, worker errors). Hits go to sink with source_path = the dump's absolute path."""
    from analizator.plugins.standard.yara_scan import RULES_FILE
    from analizator.worker.supervisor import run_worker

    path = os.path.abspath(path)
    info: list[dict[str, Any]] = []

    cursor = job.state.get("done", 0) if job else 0

    def on_artifact(a: Artifact) -> None:
        nonlocal cursor
        if a.module == META_MODULE:
            if a.kind == "memory_info" and not info:
                info.append(_info(dict(a.data)))
                if events is not None:
                    events(replace(a, data=info[0]))
            elif events is not None:
                if not info or a.kind not in ("batch", "chunk_end"):
                    raise MemoryDumpError("invalid stripe message")
                events(a)
            elif a.kind == "tally" and job is not None:
                job.update_tally(a.data.get("rows"))
            elif a.kind == "scan_progress":
                done, total = a.data.get("done"), a.data.get("total")
                if type(done) is not int or type(total) is not int:
                    raise MemoryDumpError("invalid memory progress")
                if job is not None:
                    hits, dropped, seen = a.data.get("hits"), a.data.get("dropped"), a.data.get("seen")
                    if (not info or total != info[0]["mapped_bytes"] or not cursor < done <= total
                            or type(hits) is not int or not 0 <= hits <= params["max_hits"]
                            or type(dropped) is not int or not 0 <= dropped < 2**63
                            or type(seen) is not list or len(seen) > 64
                            or any(type(b) is not str or len(b) > 512 or not b.isascii() for b in seen)):
                        raise MemoryDumpError("invalid memory checkpoint")
                    cursor = done
                    job.publish({"done": done, "hits": hits, "dropped": dropped, "seen": seen, "counts": counts})
                if progress is not None:
                    progress(done, total)
            return
        if (a.module, a.kind) not in ALLOWED or sink is None:
            raise MemoryDumpError(f"worker sent an unexpected artifact {a.module}/{a.kind}")
        ts = a.timestamp_ns if type(a.timestamp_ns) is int and abs(a.timestamp_ns) < 1 << 62 else None
        attack = tuple(t for t in a.attack[:8] if type(t) is str and _TECHNIQUE.fullmatch(t))
        sink(replace(a, source_path=path, timestamp_ns=ts, data=clean(dict(a.data)), attack=attack))

    img = RawImage(path)
    try:
        size = img.info().size
        if size <= 0:
            raise MemoryDumpError(f"{path}: the dump is empty")
        files = {RULES_FILE: yara_rules} if yara_rules is not None else {}
        if job is not None and job.state:
            params = {**params, "resume": True}
            files["resume.jsonl"] = json.dumps(job.state).encode() + b"\n" + job.memory_input()
        limits = replace(LIMITS, memory_bytes=memory_bytes)
        res = run_worker(TASK, limits, image_handler(img),
                         params={**params, "size": size, "yara": yara_rules is not None},
                         on_artifact=on_artifact, files=files, sandbox=sandbox)
    finally:
        img.close()
    errors = list(res.errors)
    if res.status == "failed" or (res.status == "ok" and not info):
        raise MemoryDumpError("; ".join(errors[-3:]) or "the worker sent no memory_info")
    if res.status != "ok":
        last = res.stderr_tail.strip().splitlines()[-1:] or [res.detail]
        raise MemoryDumpError(f"memory worker {res.status}: {'; '.join([*errors[-3:], *last])}"[:500])
    return info[0], errors
