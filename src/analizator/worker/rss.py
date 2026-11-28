"""Resident-set-size probe for the memory watchdog (needed because macOS ignores RLIMIT_AS)."""
import os
import subprocess
import sys


def _rss_linux(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/statm", encoding="ascii") as fh:
            return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def rss_from_ps(pid: int, ps: str = "/bin/ps") -> int | None:
    """BSD/macOS and procps `ps -o rss= -p PID` (value in KiB)."""
    try:
        out = subprocess.run([ps, "-o", "rss=", "-p", str(pid)], capture_output=True, text=True,
                             timeout=2, check=False).stdout.strip()
        return int(out) * 1024 if out else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def rss_bytes(pid: int) -> int | None:
    """Resident memory of one process in bytes, or None if it is gone or unreadable."""
    return _rss_linux(pid) if sys.platform.startswith("linux") else rss_from_ps(pid)
