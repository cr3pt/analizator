"""Load only supported native kernels. Older releases retain their EVTX scalar support."""
import sys
from importlib import import_module

# PyO3 class construction is not ABI-safe on the current CPython 3.15 build
# used for local validation (it can terminate the interpreter before raising a
# Python exception). Keep class-based kernels on their proven Python fallback;
# this list also protects future interpreters until the ABI is validated.
_CLASS_KERNELS = frozenset({
    "AuthRules", "Condition", "Correlation", "DirectoryWalk", "FieldRefs",
    "FileBlocks", "HeaderRules", "Literals", "ReadQueue", "RansomSignals",
    "RuleIndex", "ScanPlan", "ScanQueue", "SigmaGlob", "SharedRanges",
    "Signatures", "TemplatePlan", "TskWalk",
})

# CPython 3.15 currently mis-handles several PyO3 tuple/tuple-vector return
# conversions (the second item can become a NULL object). Returning to Python
# for these paths is safer than risking an interpreter crash on untrusted data.
_TUPLE_KERNELS = frozenset({
    "bad_clusters", "file_attributes", "fixup", "index_ranges", "ntfs_filename",
    "ntfs_page", "ntfs_times", "reg_index", "stream_attributes", "usn",
})

try:
    _core = import_module("analizator_evtx")
except (ImportError, OSError):
    _core = None

# The current CPython 3.15 build has an incompatible PyO3 tuple conversion
# (malformed NULL items can crash the interpreter). Do not expose any native
# kernel until a compatible wheel is built; Python fallbacks remain complete.
if sys.implementation.name == "cpython" and sys.version_info.minor == 15:
    _core = None


def kernel(name):
    if name in _CLASS_KERNELS or name in _TUPLE_KERNELS:
        return None
    if getattr(_core, "API_VERSION", None) == 1:
        fn = getattr(_core, name, None)
        if callable(fn):
            return fn
    return None
