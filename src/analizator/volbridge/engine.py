# FILE: src/analizator/volbridge/engine.py
# SPDX-License-Identifier: LicenseRef-VSL-1.0 (see LICENSE in this directory)
"""Run Volatility 3 plugins in the sandboxed worker (T-059e). Imported only AFTER the sandbox is up.

The dump is never opened by path: Volatility reads `analizator:///dump`, a URL scheme served by
RemoteImage (the parent preads the file, like every other evidence read). The scheme is a
VolatilityHandler, so ResourceAccessor never copies the dump into its cache. Volatility's cache goes
to the per-run directory (XDG_CACHE_HOME / APPDATA), it runs OFFLINE (no symbol downloads, the
sandbox denies network anyway), single-threaded (PARALLELISM off: the worker may not clone), and
plugins cannot write files (dumps are discarded and counted)."""
import email.message
import io
import logging
import os
import sys
import urllib.response
from collections.abc import Callable, Iterable
from typing import Any

URL = "analizator:///dump"
ReadAt = Callable[[int, int], bytes]


class RemoteRaw(io.RawIOBase):
    def __init__(self, read_at: ReadAt, size: int) -> None:
        self._read_at, self._size, self._pos = read_at, size, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, off: int, whence: int = 0) -> int:
        base = {0: 0, 1: self._pos, 2: self._size}[whence]
        self._pos = max(0, base + off)
        return self._pos

    def tell(self) -> int:
        return self._pos

    def readinto(self, buf: Any) -> int:
        n = min(len(buf), max(0, self._size - self._pos))
        if n <= 0:
            return 0
        data = self._read_at(self._pos, n)
        buf[: len(data)] = data
        self._pos += len(data)
        return len(data)


def setup(vol_root: str, tmpdir: str, symbol_dirs: Iterable[str]) -> Any:
    """Import Volatility from vol_root (appended: the analizator environment's packages win)."""
    for k in ("XDG_CACHE_HOME", "APPDATA"):
        os.environ[k] = tmpdir
    if vol_root not in sys.path:
        sys.path.append(vol_root)
    logging.getLogger("volatility3").setLevel(logging.ERROR)
    import mimetypes  # urllib's file: handler guesses types; /etc/mime.types is outside the sandbox

    mimetypes.knownfiles = []
    mimetypes.init()
    import volatility3.symbols
    from volatility3.framework import constants

    constants.OFFLINE = True
    constants.REMOTE_ISF_URL = None
    constants.PARALLELISM = constants.Parallelism.Off
    volatility3.symbols.__path__ = [*symbol_dirs, *constants.SYMBOL_BASEPATHS]
    return constants


def _handler(read_at: ReadAt, size: int) -> None:
    """Define the URL handler; Volatility finds it through class_subclasses(VolatilityHandler)."""
    from volatility3.framework.layers.resources import VolatilityHandler

    class AnalizatorHandler(VolatilityHandler):
        @classmethod
        def non_cached_schemes(cls) -> list[str]:
            return ["analizator"]

        @staticmethod
        def analizator_open(req: Any) -> Any:
            fp = io.BufferedReader(RemoteRaw(read_at, size), 1 << 20)
            return urllib.response.addinfourl(fp, email.message.Message(), req.full_url)

    globals()["_AnalizatorHandler"] = AnalizatorHandler  # keep a strong reference


def _no_files(counter: list[int]) -> type:
    from volatility3.framework.interfaces.plugins import FileHandlerInterface

    class NoFiles(io.BytesIO, FileHandlerInterface):
        def __init__(self, filename: str) -> None:
            io.BytesIO.__init__(self)
            FileHandlerInterface.__init__(self, filename)

        def write(self, b: Any) -> int:  # discarded: plugin output files are not written
            counter[0] += len(b)
            return len(b)

    return NoFiles


def resolve(name: str, available: dict[str, Any]) -> str:
    """Full plugin key for `name`: exact, or a unique match on dotted prefix (windows.pslist)."""
    if name in available:
        return name
    low = name.lower()
    hits = [k for k in available if k.lower().startswith(low + ".")]
    if len(hits) != 1:
        raise LookupError(f"plugin {name!r}: " + (f"ambiguous ({', '.join(sorted(hits)[:5])})" if hits
                                                   else "not found in this Volatility installation"))
    return hits[0]


class Runner:
    def __init__(self, read_at: ReadAt, size: int) -> None:
        import volatility3.plugins
        from volatility3 import framework
        from volatility3.framework import automagic, contexts

        framework.require_interface_version(2, 0, 0)
        _handler(read_at, size)
        self.failed_imports = sorted(framework.import_files(volatility3.plugins, True))
        self.plugins = framework.list_plugins()
        self._automagic, self._contexts = automagic, contexts
        self.discarded = [0]

    def run(self, name: str, row: Callable[[str, int, list[Any], list[str]], bool]) -> tuple[str, list[str], int]:
        """Run one plugin; row(plugin, depth, values, columns) -> False stops. (key, columns, rows)."""
        from volatility3.framework import exceptions, plugins
        from volatility3.framework.automagic import stacker

        key = resolve(name, self.plugins)
        cls = self.plugins[key]
        ctx = self._contexts.Context()
        magics = self._automagic.choose_automagic(self._automagic.available(ctx), cls)
        ctx.config["automagic.LayerStacker.single_location"] = URL
        ctx.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(cls)
        try:
            plugin = plugins.construct_plugin(ctx, magics, cls, "plugins", None, _no_files(self.discarded))
        except exceptions.UnsatisfiedException as exc:
            missing = ", ".join(sorted(exc.unsatisfied)[:6])
            raise RuntimeError(f"{key}: requirements not met ({missing}); for kernel/symbol_table "
                               "requirements add the matching ISF symbols with --symbols") from None
        grid = plugin.run()
        columns = [c.name for c in grid.columns]
        count = [0]

        def visit(node: Any, acc: Any) -> Any:
            count[0] += 1
            if not row(key, node.path_depth, list(node.values), columns):
                raise _Stop
            return acc

        try:
            grid.populate(visit, None)
        except _Stop:
            pass
        return key, columns, count[0]


class _Stop(Exception):
    pass
