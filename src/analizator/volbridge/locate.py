# FILE: src/analizator/volbridge/locate.py
# SPDX-License-Identifier: LicenseRef-VSL-1.0 (see LICENSE in this directory)
"""Find a separately installed Volatility 3 (T-059e) WITHOUT running it: the bridge only needs the
directory that holds the `volatility3` package (and its pure-Python dependencies, e.g. pefile), which
the sandboxed worker may then read and import. Order: --vol-path, ANALIZATOR_VOLATILITY_PATH, this
interpreter's own environment, the `vol` / `vol.py` script on PATH (pipx, a venv, a git checkout)."""
import glob
import importlib.util
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

PATH_ENV = "ANALIZATOR_VOLATILITY_PATH"
SYMBOLS_DIRNAME = "volatility-symbols"
_VERSION = re.compile(r"^VERSION_(MAJOR|MINOR|PATCH)\s*=\s*(\d+)", re.M)


class VolatilityNotFound(RuntimeError):
    pass


@dataclass(frozen=True)
class VolInstall:
    root: str  # directory containing volatility3/ (appended to the worker's sys.path)
    version: str
    found_by: str


def _is_root(d: str) -> bool:
    return os.path.isfile(os.path.join(d, "volatility3", "__init__.py"))


def _site_dirs(prefix: str) -> list[str]:
    pats = ("lib/python3*/site-packages", "lib64/python3*/site-packages", "Lib/site-packages")
    return sorted({p for pat in pats for p in glob.glob(os.path.join(prefix, pat))}, reverse=True)


def root_of(path: str) -> str | None:
    """`path` may be the directory holding volatility3/, the volatility3/ package itself, a venv or
    pipx prefix, or a git checkout of volatility3 (vol.py next to volatility3/)."""
    d = os.path.realpath(os.path.expanduser(path))
    if os.path.isfile(d):
        d = os.path.dirname(d)
    for cand in (d, os.path.dirname(d) if os.path.basename(d) == "volatility3" else None, *_site_dirs(d)):
        if cand and _is_root(cand):
            return cand
    return None


def _from_script(name: str) -> str | None:
    exe = shutil.which(name)
    if not exe:
        return None
    real = os.path.realpath(exe)
    bindir = os.path.dirname(real)
    # checkout: vol.py beside volatility3/; venv/pipx: bin/vol -> ../lib/python3.X/site-packages
    return root_of(bindir) or root_of(os.path.dirname(bindir))


def version_of(root: str) -> str:
    try:
        text = Path(root, "volatility3", "framework", "constants", "_version.py").read_text("utf-8")
    except OSError:
        return "unknown"
    parts = dict(_VERSION.findall(text))
    return ".".join(parts.get(k, "?") for k in ("MAJOR", "MINOR", "PATCH")) if parts else "unknown"


def find(explicit: str | None = None) -> VolInstall:
    if explicit:
        root = root_of(explicit)
        if root is None:
            raise VolatilityNotFound(f"{explicit}: no volatility3 package there (give the directory "
                                     "that holds volatility3/, a venv or a git checkout)")
        return VolInstall(root, version_of(root), "--vol-path")
    if env := os.environ.get(PATH_ENV):
        if (root := root_of(env)) is None:
            raise VolatilityNotFound(f"{PATH_ENV}={env}: no volatility3 package there")
        return VolInstall(root, version_of(root), PATH_ENV)
    spec = importlib.util.find_spec("volatility3")
    if spec is not None and spec.origin:
        root = os.path.dirname(os.path.dirname(os.path.realpath(spec.origin)))
        return VolInstall(root, version_of(root), "python environment")
    for name in ("vol", "vol.py"):
        if root := _from_script(name):
            return VolInstall(root, version_of(root), f"{name} on PATH")
    raise VolatilityNotFound("Volatility 3 not found: install it separately (e.g. `pipx install volatility3`) "
                             f"and/or point --vol-path or {PATH_ENV} at it")


def default_symbol_dirs() -> list[str]:
    """<data dir>/volatility-symbols when it exists (ISF packs: windows/, linux/, mac/ or their zips)."""
    from analizator.rules.store import data_dir

    d = data_dir() / SYMBOLS_DIRNAME
    return [str(d)] if d.is_dir() else []
