# FILE: src/analizator/volbridge/task.py
# SPDX-License-Identifier: LicenseRef-VSL-1.0 (see LICENSE in this directory)
"""Worker task "volatility" (T-059e): run Volatility 3 plugins on a dump served by the parent.

params: {"size": int, "vol_root": abs dir, "symbol_dirs": [abs dirs], "plugins": [names], "max_rows": int}.
Sends one `vol_info` meta artifact, then per plugin its rows (`vol_row`) and a `vol_plugin` summary
(columns, row count, error). A failing plugin is reported and the next one runs."""
import os
import re
import sys
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.client import Channel, RemoteImage

META_MODULE = "worker.volatility"
MODULE = "volatility"
MAX_PLUGINS = 32
MAX_ROWS = 1_000_000
_PLUGIN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,5}")
_KEYS = {"size", "vol_root", "symbol_dirs", "plugins", "max_rows"}


def validate(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or set(params) != _KEYS:
        raise ValueError(f"params must be {sorted(_KEYS)}")
    p = dict(params)
    if type(p["size"]) is not int or p["size"] <= 0:
        raise ValueError("bad size")
    if type(p["vol_root"]) is not str or not os.path.isabs(p["vol_root"]):
        raise ValueError("vol_root must be an absolute path")
    dirs, names = p["symbol_dirs"], p["plugins"]
    if type(dirs) is not list or any(type(d) is not str or not os.path.isabs(d) for d in dirs):
        raise ValueError("symbol_dirs must be absolute paths")
    if type(names) is not list or not 0 < len(names) <= MAX_PLUGINS or \
            any(type(n) is not str or not _PLUGIN.fullmatch(n) for n in names):
        raise ValueError(f"plugins: 1..{MAX_PLUGINS} dotted plugin names")
    if type(p["max_rows"]) is not int or not 0 < p["max_rows"] <= MAX_ROWS:
        raise ValueError(f"max_rows must be 1..{MAX_ROWS}")
    return p


def _plugin(ch: Channel, runner: Any, name: str, max_rows: int) -> None:
    from analizator.volbridge.values import convert, first_time_ns

    rows = [0]

    def row(key: str, depth: int, values: list[Any], columns: list[str]) -> bool:
        if rows[0] >= max_rows:
            return False
        rows[0] += 1
        data = {"plugin": key, "depth": depth,
                "row": {c: convert(v) for c, v in zip(columns, values, strict=False)}}
        ch.artifact(Artifact(MODULE, "vol_row", "", first_time_ns(values), data))
        return True

    try:
        key, columns, total = runner.run(name, row)
    except Exception as exc:  # noqa: BLE001 - one plugin's failure does not stop the others
        ch.artifact(Artifact(MODULE, "vol_plugin", "", None, {
            "plugin": name, "requested": name, "columns": [], "rows": rows[0], "truncated": False,
            "error": f"{type(exc).__name__}: {exc}"[:500]}))
        return
    ch.artifact(Artifact(MODULE, "vol_plugin", "", None, {
        "plugin": key, "requested": name, "columns": columns, "rows": rows[0],
        "truncated": total > rows[0], "error": None}))


def run(ch: Channel, p: dict[str, Any]) -> None:
    from analizator.volbridge import engine
    from analizator.worker.bootstrap import TMP_ENV

    constants = engine.setup(p["vol_root"], os.environ[TMP_ENV], p["symbol_dirs"])
    img = RemoteImage(ch, p["size"])
    runner = engine.Runner(img.read_at, p["size"])
    ch.artifact(Artifact(META_MODULE, "vol_info", "", None, {
        "version": f"{constants.VERSION_MAJOR}.{constants.VERSION_MINOR}.{constants.VERSION_PATCH}",
        "plugins_available": len(runner.plugins), "failed_imports": runner.failed_imports[:32]}))
    for name in p["plugins"]:
        _plugin(ch, runner, name, p["max_rows"])
    if runner.discarded[0]:
        ch.error(f"plugin output files were discarded ({runner.discarded[0]} bytes): the bridge writes no files")


def _exit(out: BinaryIO, code: int) -> int:
    """Leave without interpreter teardown: freeing Volatility's object graph can outlast the
    supervisor's exit grace period. Nothing is left to clean up (the parent removes the run dir)."""
    out.flush()
    sys.stderr.flush()
    os._exit(code)


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    p = validate(params)
    ch = Channel(inp, out)
    ch.hello("analizator.volbridge.task", __version__)
    try:
        run(ch, p)
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        ch.error(f"volatility task failed: {type(exc).__name__}: {exc}")
        ch.done()
        return _exit(out, 1)
    ch.done()
    return _exit(out, 0)
