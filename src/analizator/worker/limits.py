"""Resource limits for parser workers (SPEC 4.5, T-012c). POSIX only; Windows = T-012e3.

Platform facts that shape this module:
- Linux: RLIMIT_AS is enforced (hard memory cap).
- macOS: setrlimit(RLIMIT_AS/RLIMIT_DATA) is accepted but NOT enforced by the kernel, so the
  memory cap there is only the supervisor's RSS polling (best effort, can overshoot between polls).
- RLIMIT_NPROC=0 blocks fork()/threads for non-root users (Linux); root is exempt.
- RLIMIT_FSIZE=0 makes writes of data to regular files fail, but creating an EMPTY file still
  works. Preventing file creation is the job of the OS sandbox (T-012e), not of rlimits.
"""
import json
import sys
from dataclasses import asdict, dataclass, fields


class UnsupportedPlatform(RuntimeError):
    """No resource-limit mechanism implemented for this platform (hard error, SPEC 4.6)."""


@dataclass(frozen=True, slots=True)
class Limits:
    memory_bytes: int = 1 << 30
    cpu_seconds: int | None = 60
    wall_seconds: float | None = 120.0
    max_open_files: int = 64
    max_artifacts: int | None = 100_000
    max_stderr: int = 64 * 1024
    address_space_limit: bool = True
    rss_poll_seconds: float = 0.1
    max_file_bytes: int = 0  # RLIMIT_FSIZE; >0 only for tasks whose library needs temp files (ClamAV)

    # For long FS scans memory_bytes is a scheduling budget, not a kill threshold.
    enforce_memory: bool = True
    stream_results: bool = False

    def __post_init__(self) -> None:
        for f in fields(self):
            v = getattr(self, f.name)
            if v is None and f.name in ("cpu_seconds", "wall_seconds", "max_artifacts"):
                continue
            if f.name in ("address_space_limit", "enforce_memory", "stream_results"):
                ok = type(v) is bool
            elif f.name == "max_file_bytes":
                ok = type(v) is int and v >= 0
            elif f.name in ("wall_seconds", "rss_poll_seconds"):
                ok = type(v) in (int, float) and v > 0
            else:
                ok = type(v) is int and v > 0
            if not ok:
                raise ValueError(f"invalid limit {f.name}={v!r}")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"))

    @staticmethod
    def from_json(text: str) -> Limits:
        data = json.loads(text)
        names = {f.name for f in fields(Limits)}
        if not isinstance(data, dict) or set(data) - names:
            raise ValueError("invalid limits JSON")
        return Limits(**data)


def rlimit_plan(limits: Limits, platform: str = sys.platform) -> list[tuple[str, int, int]]:
    """(resource name, soft, hard) to apply in the worker. Pure function, testable anywhere."""
    if platform == "win32":
        raise UnsupportedPlatform("worker resource limits are not implemented on Windows (T-012e3)")
    plan = [
        ("RLIMIT_CORE", 0, 0),
        ("RLIMIT_FSIZE", limits.max_file_bytes, limits.max_file_bytes),
        ("RLIMIT_NOFILE", limits.max_open_files, limits.max_open_files),
        ("RLIMIT_NPROC", 0, 0),
    ]
    if limits.cpu_seconds is not None:
        plan.append(("RLIMIT_CPU", limits.cpu_seconds, limits.cpu_seconds + 1))
    if platform.startswith("linux") and limits.enforce_memory and limits.address_space_limit:
        plan.append(("RLIMIT_AS", limits.memory_bytes, limits.memory_bytes))
    return plan


def apply_rlimits(limits: Limits) -> list[str]:
    """Apply the plan to the CURRENT process; returns the names applied. Raises on failure."""
    import resource

    applied: list[str] = []
    for name, soft, hard in rlimit_plan(limits):
        res = getattr(resource, name, None)
        if res is None:
            continue
        resource.setrlimit(res, (soft, hard))
        applied.append(name)
    return applied
