# FILE: src/analizator/rules/yara_build.py
"""Parent side of the YARA compile worker: send sources, reassemble and check the result."""
import base64
import binascii
import hashlib
from dataclasses import dataclass
from pathlib import Path

from analizator.contracts.types import Artifact
from analizator.worker.limits import Limits

TASK = "analizator.worker.tasks.yara_compile"
MAX_SOURCES = 5000
MAX_SOURCE_BYTES = 256 << 20
LIMITS = Limits(memory_bytes=4 << 30, cpu_seconds=600, wall_seconds=900.0, max_artifacts=10_000)


@dataclass(frozen=True, slots=True)
class Built:
    data: bytes
    sha256: str
    rules: int
    files_ok: int
    errors: tuple[tuple[str, str], ...]  # (source file, first line of the compile error)


def _no_reads(req: object) -> bytes:
    raise ValueError("the YARA compile worker reads no evidence")


def compile_in_worker(sources: list[Path], base: Path, sandbox: bool = True) -> Built:
    from analizator.worker.supervisor import run_worker

    if not sources or len(sources) > MAX_SOURCES:
        raise ValueError(f"need 1..{MAX_SOURCES} YARA source files, got {len(sources)}")
    files = {f"src-{i:04d}.yar": p.read_bytes() for i, p in enumerate(sources)}
    if sum(map(len, files.values())) > MAX_SOURCE_BYTES:
        raise ValueError("YARA sources too large")
    res = run_worker(TASK, LIMITS, _no_reads, files=files, sandbox=sandbox)  # type: ignore[arg-type]
    if res.status != "ok":
        last = res.stderr_tail.strip().splitlines()[-1:] or [res.detail]
        raise RuntimeError(f"YARA compile worker {res.status}: {'; '.join([*res.errors[-3:], *last])}"[:600])
    return _assemble(res.artifacts, sources, base)


def _assemble(arts: tuple[Artifact, ...], sources: list[Path], base: Path) -> Built:
    """Every field is hostile: the worker compiled untrusted input."""
    chunks: dict[int, bytes] = {}
    errors: list[tuple[str, str]] = []
    summary: dict[str, object] | None = None
    for a in arts:
        d = a.data
        seq, b64, idx = d.get("seq"), d.get("b64"), d.get("file")
        if a.kind == "yarc_chunk" and isinstance(seq, int) and isinstance(b64, str):
            if seq in chunks:
                raise RuntimeError("duplicate chunk from the YARA worker")
            try:
                chunks[seq] = base64.b64decode(b64, validate=True)
            except binascii.Error as exc:
                raise RuntimeError("bad chunk from the YARA worker") from exc
        elif a.kind == "yara_error" and isinstance(idx, int) and 0 <= idx < len(sources):
            errors.append((sources[idx].relative_to(base).as_posix(), str(d.get("error", ""))[:500]))
        elif a.kind == "yara_built":
            summary = d
    if summary is None or set(chunks) != set(range(len(chunks))) or summary.get("chunks") != len(chunks):
        raise RuntimeError("incomplete result from the YARA worker")
    data = b"".join(chunks[i] for i in range(len(chunks)))
    digest = hashlib.sha256(data).hexdigest()
    if summary.get("sha256") != digest or summary.get("size") != len(data):
        raise RuntimeError("YARA worker result does not match its own checksum")
    rules, ok = summary.get("rules"), summary.get("files_ok")
    if type(rules) is not int or type(ok) is not int:
        raise RuntimeError("bad summary from the YARA worker")
    return Built(data, digest, rules, ok, tuple(errors))
