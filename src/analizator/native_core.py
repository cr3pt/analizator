"""Select the engine once, before dispatching any work."""
import sys
import sysconfig
from importlib import import_module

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


def engine_compatible(module):
    return (_results_compatible(module)
            and getattr(module, "API_VERSION", None) == 1
            and getattr(module, "ENGINE_ABI", None) == module.RESULTS_ABI
            and all(callable(getattr(module, name, None)) for name in (
                "hash_prefix", "Signatures", "typed_substitutions", "macb_rows",
            )))


def _select(module):
    if engine_compatible(module):
        return "Rust"
    if (_results_compatible(module) and getattr(module, "API_VERSION", None) == 1
            and any(callable(getattr(module, name, None)) for name in _RESULTS)):
        return "hybrid"
    return "Python"


_ENGINE = _select(_core)


def engine_status():
    if _core is None:
        return "Python (brak dostępnego rozszerzenia)"
    if _ENGINE == "Python":
        return "Python (niezgodne API, ABI lub niepełne rozszerzenie)"
    if _ENGINE == "Rust":
        return f"Rust {getattr(_core, 'ENGINE_VERSION', '?')} ({_core.ENGINE_ABI})"
    return "Python + Rust (wyniki i korelacje)"


def kernel(name):
    if _ENGINE == "Python" or (_ENGINE != "Rust" and name not in _RESULTS):
        return None
    fn = getattr(_core, name, None)
    return fn if callable(fn) else None
