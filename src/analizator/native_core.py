"""Load only supported native kernels. Older releases retain their EVTX scalar support."""
from importlib import import_module

try:
    _core = import_module("analizator_evtx")
except (ImportError, OSError):
    _core = None


def kernel(name):
    if getattr(_core, "API_VERSION", None) == 1:
        fn = getattr(_core, name, None)
        if callable(fn):
            return fn
    return None
