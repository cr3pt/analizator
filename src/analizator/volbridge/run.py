# FILE: src/analizator/volbridge/run.py
# SPDX-License-Identifier: LicenseRef-VSL-1.0 (see LICENSE in this directory)
"""Parent side of the Volatility 3 bridge (T-059e): serve the dump to the sandboxed worker, check and
bound what comes back, add severity / ATT&CK for injection-type plugins."""
import os
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from analizator.contracts.types import Artifact
from analizator.imageio.raw import RawImage
from analizator.memory.run import clean
from analizator.volbridge.locate import VolInstall
from analizator.worker.evidence import image_handler
from analizator.worker.limits import Limits

TASK = "analizator.volbridge.task"
META_MODULE = "worker.volatility"
MODULE = "volatility"
# Volatility keeps symbol tables and layers in memory: more headroom than the own parsers
# max_file_bytes: Volatility keeps its symbol identifier cache (SQLite) in the per-run directory
LIMITS = Limits(memory_bytes=6 << 30, cpu_seconds=7 * 86_400, wall_seconds=7 * 86_400.0, max_artifacts=5_000_000,
                max_open_files=256, max_file_bytes=1 << 30)
MAX_COLUMNS = 64
MAX_CELL = 4096
DEFAULT_PLUGINS = {
    "windows": ["windows.info", "windows.pslist", "windows.pstree", "windows.cmdline", "windows.netscan",
                "windows.malfind"],
    "linux": ["linux.pslist", "linux.pstree", "linux.psaux", "linux.sockstat", "linux.malfind"],
    "mac": ["mac.pslist", "mac.pstree", "mac.psaux", "mac.netstat", "mac.malfind"],
}
# leaf plugin name -> (severity, ATT&CK) of each row: candidates, the examiner confirms
FINDINGS = {"malfind": ("medium", ("T1055",)), "hollowprocesses": ("medium", ("T1055.012",)),
            "ldrmodules": ("low", ("T1055.001",)), "check_syscall": ("medium", ("T1014",)),
            "check_modules": ("medium", ("T1014", "T1547.006")), "hidden_modules": ("medium", ("T1014",))}


class VolatilityError(RuntimeError):
    pass


@dataclass
class VolResult:
    info: dict[str, Any] = field(default_factory=dict)
    plugins: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def finding(plugin: str) -> tuple[str, tuple[str, ...]]:
    parts = plugin.lower().split(".")
    for leaf in parts[1:] or parts:
        if leaf in FINDINGS:
            return FINDINGS[leaf]
    return "info", ()


def _cell(v: Any) -> Any:
    if v is None or type(v) in (bool, int, float):
        return v
    return v[:MAX_CELL] if type(v) is str else None


def _row(a: Artifact, path: str) -> Artifact:
    d = a.data
    plugin, row, depth = d.get("plugin"), d.get("row"), d.get("depth")
    if type(plugin) is not str or type(depth) is not int or type(row) is not dict or len(row) > MAX_COLUMNS:
        raise VolatilityError("worker sent an invalid vol_row")
    sev, attack = finding(plugin)
    ts = a.timestamp_ns if type(a.timestamp_ns) is int and abs(a.timestamp_ns) < 1 << 62 else None
    data = {"plugin": plugin[:128], "depth": max(0, min(depth, 1024)), "severity": sev,
            "row": {str(k)[:64]: _cell(v) for k, v in row.items()}}
    return replace(a, source_path=path, timestamp_ns=ts, data=data, attack=attack)


def _summary(d: dict[str, Any]) -> dict[str, Any]:
    out = clean(d)
    if type(out.get("plugin")) is not str or type(out.get("rows")) is not int:
        raise VolatilityError("worker sent an invalid vol_plugin")
    return out


def run_volatility(path: str, vol: VolInstall, plugins: list[str], symbol_dirs: list[str],
                   sink: Callable[[Artifact], None], max_rows: int = 100_000, sandbox: bool = True) -> VolResult:
    """Rows and summaries go to sink (source_path = the dump's absolute path); returns info + summaries."""
    from analizator.worker.supervisor import run_worker

    path = os.path.abspath(path)
    dirs = [os.path.realpath(d) for d in symbol_dirs]
    res = VolResult()

    def on_artifact(a: Artifact) -> None:
        if a.module == META_MODULE and a.kind == "vol_info" and not res.info:
            res.info = clean(dict(a.data))
        elif (a.module, a.kind) == (MODULE, "vol_row"):
            sink(_row(a, path))
        elif (a.module, a.kind) == (MODULE, "vol_plugin"):
            s = _summary(dict(a.data))
            res.plugins.append(s)
            sink(Artifact(MODULE, "vol_plugin", path, None, s))
        else:
            raise VolatilityError(f"worker sent an unexpected artifact {a.module}/{a.kind}")

    img = RawImage(path)
    try:
        size = img.info().size
        if size <= 0:
            raise VolatilityError(f"{path}: the dump is empty")
        params = {"size": size, "vol_root": vol.root, "symbol_dirs": dirs, "plugins": plugins, "max_rows": max_rows}
        out = run_worker(TASK, LIMITS, image_handler(img), params=params, on_artifact=on_artifact,
                         sandbox=sandbox, read_dirs=[vol.root, *dirs])
    finally:
        img.close()
    res.errors = list(out.errors)
    if out.status != "ok":
        last = out.stderr_tail.strip().splitlines()[-1:] or [out.detail]
        raise VolatilityError(f"volatility worker {out.status}: {'; '.join([*res.errors[-3:], *last])}"[:500])
    return res
