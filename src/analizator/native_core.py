"""Load only supported native kernels. Older releases retain their EVTX scalar support."""
import sys
import sysconfig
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

# 0.16 marks the actual PyO3 target. An untagged .so can be built with
# a different interpreter than the one loading it. Never probe by calling it.
_RESULTS = frozenset({
    "macb_rows", "publish_lane", "publish_unique_lane", "Correlation",
    "merge_evidence_v2", "file_links", "security_parents", "process_cycles",
})


def _results_compatible(module):
    return (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 15)
            and not sysconfig.get_config_var("Py_GIL_DISABLED")
            and getattr(module, "RESULTS_ABI", None) == "CPython-3.15-false")


_results_enabled = _results_compatible(_core)


def kernel(name):
    if sys.implementation.name == "cpython" and sys.version_info >= (3, 15):
        if not _results_enabled or name not in _RESULTS:
            return None
    elif name in _CLASS_KERNELS or name in _TUPLE_KERNELS:
        return None
    if getattr(_core, "API_VERSION", None) == 1:
        fn = getattr(_core, name, None)
        if callable(fn):
            return fn
    return None
