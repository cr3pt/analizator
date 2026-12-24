# FILE: src/analizator/worker/sandbox_macos.py
"""macOS isolation for the parser worker (T-038): Seatbelt applied to the worker itself.

sandbox_init_with_parameters() (libsystem_sandbox, the API behind sandbox-exec; deprecated but
used by browsers) puts the CALLING process under an SBPL profile for good; there is no call to
lift it. The profile denies by default and allows only:
- reading (and mapping executable code from) the Python runtime, sys.path and system libraries;
- reading and writing inside the per-run tmpdir;
- /dev/null, /dev/urandom, sysctl reads and metadata of explicitly permitted paths.
No network, no process creation (fork/exec), no IPC services beyond what is inherited (the pipes).
Paths reach the profile as parameters, never by string formatting into SBPL.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
from collections.abc import Iterable
from pathlib import Path

from analizator.worker.sandbox_linux import LandlockError, python_read_paths

SYSTEM_READ_PATHS = ("/usr/lib", "/usr/share/zoneinfo", "/System/Library", "/private/var/db/timezone",
                     "/private/var/db/dyld", "/Library/Apple/System/Library")
MAX_READ_PARAMS = 64


def profile(n_read: int, *, homebrew: bool = False, n_meta: int = 0) -> str:
    """SBPL text for n_read read-only roots named READ0..READ{n-1} and the writable TMP."""
    # An empty set would emit an unfiltered file-read* / file-map-executable rule.
    if n_read == 0:
        raise LandlockError("Seatbelt requires at least one read directory")
    if not 0 <= n_read <= MAX_READ_PARAMS or not 0 <= n_meta <= MAX_READ_PARAMS:
        raise LandlockError("too many read paths for the Seatbelt profile")
    reads = " ".join(f'(subpath (param "READ{i}"))' for i in range(n_read))
    # The ClamAV verifier resolves /opt/homebrew/etc/clamav/certs one component at a time.
    opt = '(allow file-read-metadata (literal "/opt"))' if homebrew else ""
    meta = "\n".join(f'(allow file-read-metadata (literal (param "META{i}")))' for i in range(n_meta))
    return f"""(version 1)
(deny default)
(allow file-read-metadata (literal "/"))
{opt}
{meta}
(allow file-read* file-map-executable {reads})
(allow file-read* file-write* (subpath (param "TMP")))
(allow file-read* (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random"))
(allow file-write-data (literal "/dev/null"))
(allow sysctl-read)
(allow process-info* (target self))
(allow signal (target self))
"""


def _restricted_path(path: str) -> str:
    resolved = os.path.realpath(path)
    if resolved == "/":
        raise LandlockError("Seatbelt directory cannot be the filesystem root")
    return resolved


def _real_dirs(paths: Iterable[str]) -> list[str]:
    """Seatbelt matches resolved paths (/var -> /private/var, /tmp -> /private/tmp)."""
    out: list[str] = []
    for p in paths:
        if os.path.isabs(p) and os.path.isdir(p):
            r = _restricted_path(p)
            if r not in out:
                out.append(r)
    return out


def _metadata_parents(extras: list[str], reads: list[str], lookup_dir: str | None) -> list[str]:
    lookup = _real_dirs((lookup_dir,)) if lookup_dir is not None else []
    # ClamAV canonicalizes the database and CA paths before opening the files.
    # Exact parent metadata lets it traverse them without listing any parent.
    roots = [path for path in extras if path in lookup or os.path.isfile(os.path.join(path, "clamav.crt"))]
    return sorted({str(parent) for path in roots for parent in Path(path).parents
                   if str(parent) != "/" and str(parent) not in reads})


def apply_sandbox(tmpdir: str, extra_read: Iterable[str] = (), *, lookup_dir: str | None = None) -> str:
    """Seatbelt (required on macOS, SPEC 4.6). Returns a description for the audit log."""
    if not os.path.isdir(tmpdir):
        raise LandlockError(f"tmpdir does not exist: {tmpdir}")
    # Resolve Apple's zoneinfo symlink before Seatbelt restricts metadata lookups.
    # This changes only the worker's lookup path, not its allowed read roots.
    import zoneinfo

    scratch = _restricted_path(tmpdir)
    extras = _real_dirs(extra_read)
    reads = _real_dirs((*SYSTEM_READ_PATHS, *python_read_paths(), *extras))
    zoneinfo.reset_tzpath(_real_dirs(("/usr/share/zoneinfo",)))
    parents = _metadata_parents(extras, reads, lookup_dir)
    params: list[bytes | None] = [b"TMP", scratch.encode()]
    for i, p in enumerate(reads):
        params += [f"READ{i}".encode(), p.encode()]
    for i, parent in enumerate(parents):
        params += [f"META{i}".encode(), parent.encode()]
    params.append(None)
    lib = ctypes.CDLL(ctypes.util.find_library("sandbox") or "libsandbox.1.dylib", use_errno=True)
    fn = lib.sandbox_init_with_parameters
    fn.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p),
                   ctypes.POINTER(ctypes.c_char_p)]
    fn.restype = ctypes.c_int
    argv = (ctypes.c_char_p * len(params))(*params)
    err = ctypes.c_char_p()
    policy = profile(len(reads), homebrew="/opt/homebrew" in reads, n_meta=len(parents))
    if fn(policy.encode(), 0, argv, ctypes.byref(err)) != 0:
        msg = (err.value or b"unknown error").decode("utf-8", "replace")
        raise LandlockError(f"sandbox_init failed: {msg}")
    return "seatbelt"
