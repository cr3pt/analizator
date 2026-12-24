# FILE: src/analizator/detect/clamav_lib.py
"""libclamav through ctypes (T-046a). No Python binding has wheels for 3.15; the C ABI is stable.

The library is the signed vendor macOS runtime or host ClamAV, never anything from the
evidence. Engine is used only inside the sandboxed worker: signatures are loaded from a directory
the sandbox may read, temporary files go to the worker's per-run directory, bytecode signatures
run in the interpreter (no JIT: no executable memory), and every buffer is passed as an fmap.
"""
import ctypes
import ctypes.util
import os
import sys
from pathlib import Path

LIB_ENV = "ANALIZATOR_LIBCLAMAV"
CL_SUCCESS, CL_VIRUS = 0, 1
CL_INIT_DEFAULT = 0
CL_DB_PHISHING, CL_DB_PHISHING_URLS, CL_DB_BYTECODE = 0x2, 0x8, 0x2000
CL_DB_STDOPT = CL_DB_PHISHING | CL_DB_PHISHING_URLS | CL_DB_BYTECODE
# enum cl_engine_field (clamav.h, unchanged since 0.101)
F_MAX_SCANSIZE, F_MAX_FILESIZE, F_MAX_RECURSION, F_MAX_FILES = 0, 1, 2, 3
F_TMPDIR, F_KEEPTMP, F_BYTECODE_MODE, F_MAX_SCANTIME, F_CVDCERTSDIR = 13, 14, 17, 31, 37
BYTECODE_MODE_INTERPRETER = 2
PARSE_ALL = 0xFFFFFFFF
GENERAL_HEURISTICS = 0x4
DB_SUFFIXES = (".cvd", ".cld", ".cud", ".hdb", ".hsb", ".mdb", ".msb", ".ndb", ".ldb", ".cdb", ".idb",
               ".ign", ".ign2", ".fp", ".sfp", ".pdb", ".gdb", ".wdb", ".ftm", ".cfg", ".crb", ".cat",
               ".yar", ".yara", ".hdu", ".hsu", ".mdu", ".msu", ".ndu", ".ldu", ".pwdb", ".info")

_CERTS = ("/etc/clamav/certs", "/opt/homebrew/etc/clamav/certs", "/usr/local/etc/clamav/certs",
          r"C:\Program Files\ClamAV\certs")
_CANDIDATES = {
    "win32": (r"C:\Program Files\ClamAV\libclamav.dll", r"C:\Program Files (x86)\ClamAV\libclamav.dll"),
    "linux": ("/usr/lib/x86_64-linux-gnu/libclamav.so.12", "/usr/lib/aarch64-linux-gnu/libclamav.so.12",
              "/usr/lib64/libclamav.so.12", "/usr/lib/libclamav.so.12", "/usr/local/lib/libclamav.so.12"),
}


class ClamAVUnavailable(RuntimeError):
    """libclamav not found or unusable on this host."""


class ScanOptions(ctypes.Structure):
    _fields_ = [("general", ctypes.c_uint32), ("parse", ctypes.c_uint32), ("heuristic", ctypes.c_uint32),
                ("mail", ctypes.c_uint32), ("dev", ctypes.c_uint32)]


def find_library() -> str:
    """Signed Cisco engine on macOS, or the host library on other platforms."""
    if sys.platform == "darwin":
        from analizator.rules.clamav_runtime import locate, root

        try:
            return str(locate(root()).lib)
        except RuntimeError as exc:
            raise ClamAVUnavailable(str(exc)) from exc
    if env := os.environ.get(LIB_ENV):
        if not os.path.isfile(env):
            raise ClamAVUnavailable(f"{LIB_ENV}={env} does not exist")
        return os.path.abspath(env)
    key = "linux" if sys.platform.startswith("linux") else sys.platform
    for cand in _CANDIDATES.get(key, ()):
        if os.path.isfile(cand):
            return cand
    found = ctypes.util.find_library("clamav")
    if found and os.path.isabs(found) and os.path.isfile(found):
        return found
    raise ClamAVUnavailable("ClamAV (libclamav) is not installed on this host; install it "
                            "(macOS: brew install clamav; Debian/Ubuntu: apt install clamav; "
                            "Windows: ClamAV MSI) or set " + LIB_ENV)


def certs_dir() -> str | None:
    """Use the same CA directory as the selected updater."""
    if sys.platform == "darwin":
        from analizator.rules.clamav_runtime import locate, root

        return str(locate(root()).certs)
    for cand in (os.environ.get("CVD_CERTS_DIR", ""), *_CERTS):
        if cand and os.path.isdir(cand):
            return os.path.abspath(cand)
    return None


def library_dirs(lib: str) -> list[str]:
    """Directories the worker must read to load lib and its dependencies (sandbox read list).
    Homebrew links every dependency from its own keg: the whole prefix is needed."""
    real = Path(lib).resolve()
    dirs = [str(Path(lib).parent), str(real.parent)]
    if sys.platform == "darwin" and real.parent == Path("/usr/local/clamav/lib"):
        return list(dict.fromkeys(dirs))
    for prefix in ("/opt/homebrew", "/usr/local", "/opt/local"):
        if sys.platform == "darwin" and str(real).startswith(prefix + "/"):
            dirs.append(prefix)
    return list(dict.fromkeys(dirs))


def db_files(db_dir: str) -> list[Path]:
    d = Path(db_dir)
    if not d.is_dir():
        raise ValueError(f"ClamAV database directory not found: {db_dir}")
    files = sorted(p for p in d.iterdir() if p.is_file() and p.suffix.lower() in DB_SUFFIXES)
    if not files:
        raise ValueError(f"no ClamAV signature files (.cvd, .cld, .hdb, .ndb, ...) in {db_dir}")
    return files


def _bind(lib: ctypes.CDLL) -> ctypes.CDLL:
    vp, cp, u, ui = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)
    sig = {"cl_init": ([u], ctypes.c_int), "cl_engine_new": ([], vp), "cl_engine_free": ([vp], ctypes.c_int),
           "cl_engine_set_num": ([vp, ctypes.c_int, ctypes.c_longlong], ctypes.c_int),
           "cl_engine_set_str": ([vp, ctypes.c_int, cp], ctypes.c_int),
           "cl_load": ([cp, vp, ui, u], ctypes.c_int), "cl_engine_compile": ([vp], ctypes.c_int),
           "cl_retver": ([], cp), "cl_strerror": ([ctypes.c_int], cp),
           "cl_fmap_open_memory": ([vp, ctypes.c_size_t], vp), "cl_fmap_close": ([vp], None),
           "cl_scanmap_callback": ([vp, cp, ctypes.POINTER(cp), ctypes.POINTER(ctypes.c_ulong), vp,
                                    ctypes.POINTER(ScanOptions), vp], ctypes.c_int)}
    for name, (args, res) in sig.items():
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, res
    return lib


class Engine:
    """One loaded and compiled signature set. Not thread-safe (the worker is single-threaded)."""

    def __init__(self, lib_path: str, db_dir: str, tmpdir: str, limits: dict[str, int] | None = None,
                 certs: str | None = None) -> None:
        try:
            self._lib = _bind(ctypes.CDLL(lib_path))
        except (OSError, AttributeError) as exc:
            raise ClamAVUnavailable(f"cannot load {lib_path}: {exc}") from exc
        self._check(self._lib.cl_init(CL_INIT_DEFAULT), "cl_init")
        self._engine = self._lib.cl_engine_new()
        if not self._engine:
            raise ClamAVUnavailable("cl_engine_new failed")
        self.version = (self._lib.cl_retver() or b"?").decode("ascii", "replace")
        self._check(self._lib.cl_engine_set_str(self._engine, F_TMPDIR, tmpdir.encode()), "tmpdir")
        self._check(self._lib.cl_engine_set_num(self._engine, F_BYTECODE_MODE, BYTECODE_MODE_INTERPRETER),
                    "bytecode mode")
        if certs:  # detached .cvd.sign check (ClamAV 1.5+); without it: the CVD's legacy RSA signature
            self._check(self._lib.cl_engine_set_str(self._engine, F_CVDCERTSDIR, certs.encode()), "certs dir")
        for field, value in (limits or {}).items():
            self._check(self._lib.cl_engine_set_num(self._engine, _LIMIT_FIELDS[field], value), field)
        sigs = ctypes.c_uint(0)
        self._check(self._lib.cl_load(db_dir.encode(), self._engine, ctypes.byref(sigs), CL_DB_STDOPT), "cl_load")
        self._check(self._lib.cl_engine_compile(self._engine), "cl_engine_compile")
        self.signatures = sigs.value
        self._opts = ScanOptions(general=GENERAL_HEURISTICS, parse=PARSE_ALL)

    def _check(self, rc: int, what: str) -> None:
        if rc != CL_SUCCESS:
            raise ClamAVUnavailable(f"{what}: {self._lib.cl_strerror(rc).decode('utf-8', 'replace')}")

    def scan(self, data: bytes, name: str) -> str | None:
        """Signature name when the buffer is detected, else None. ValueError on a scan error."""
        buf = ctypes.create_string_buffer(data, len(data))
        fmap = self._lib.cl_fmap_open_memory(buf, len(data))
        if not fmap:
            raise ValueError("cl_fmap_open_memory failed")
        virname, scanned = ctypes.c_char_p(), ctypes.c_ulong(0)
        try:
            rc = self._lib.cl_scanmap_callback(fmap, name.encode("utf-8", "replace")[:255], ctypes.byref(virname),
                                               ctypes.byref(scanned), self._engine, ctypes.byref(self._opts), None)
        finally:
            self._lib.cl_fmap_close(fmap)
        if rc == CL_VIRUS:
            return (virname.value or b"?").decode("utf-8", "replace")[:256]
        if rc != CL_SUCCESS:
            raise ValueError(self._lib.cl_strerror(rc).decode("utf-8", "replace"))
        return None

    def close(self) -> None:
        if self._engine:
            self._lib.cl_engine_free(self._engine)
            self._engine = None


_LIMIT_FIELDS = {"max_scansize": F_MAX_SCANSIZE, "max_filesize": F_MAX_FILESIZE,
                 "max_recursion": F_MAX_RECURSION, "max_files": F_MAX_FILES, "max_scantime": F_MAX_SCANTIME}
