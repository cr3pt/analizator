# FILE: scripts/bench.py
"""T-022 benchmark: throughput of hashing, acquisition (RAW/E01) and worker parsing on synthetic data.

Usage: python scripts/bench.py WORKDIR [--raw-gib 2] [--files 20000]
Needs e2fsprogs (mke2fs) and pytsk3. Writes WORKDIR/bench.json and prints a Markdown table.
All data is synthetic; nothing here touches real evidence.
"""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any

from analizator.acquire import acquire
from analizator.contracts.types import Partition
from analizator.fs.tsk import TskFileSystem
from analizator.fsbackend import InProcessFs, WorkerFs
from analizator.hashing import hash_image
from analizator.imageio import RawImage

ALL_DETECTORS = ["signatures", "launchd", "quarantine", "tcc", "dsstore", "macho", "profiles", "btm", "system",
                 "fsevents", "knowledgec", "biome", "unifiedlog", "browsers", "messages",
                 "notes", "keychain", "spotlight", "authlog", "journal", "shellhistory", "cron", "trash"]


def timed(fn: Callable[..., Any], *args: Any, **kw: Any) -> tuple[float, Any]:
    t = time.perf_counter()
    out = fn(*args, **kw)
    return time.perf_counter() - t, out


def make_raw(path: str, gib: float) -> int:
    block = os.urandom(32 << 20)
    size = int(gib * (1 << 30)) // len(block) * len(block)
    with open(path, "wb") as fh:
        for i in range(size // len(block)):
            fh.write(block if i % 2 else bytes(len(block)))  # half incompressible, half zeros
    return size


def make_ext4(workdir: str, files: int) -> str:
    src = os.path.join(workdir, "tree")
    for i in range(files):
        d = os.path.join(src, f"d{i // 500:03d}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"f{i:06d}.{'plist' if i % 7 == 0 else 'bin'}"), "wb") as fh:
            fh.write(os.urandom(512 + (i % 16) * 1024))
    with open(os.path.join(src, "big.bin"), "wb") as fh:
        fh.write(os.urandom(256 << 20))
    img = os.path.join(workdir, "tree.ext4")
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", src, img, "1G"], check=True)
    return img


def per_algo(path: str) -> dict[str, float]:
    out = {}
    with open(path, "rb") as fh:
        data = fh.read(512 << 20)
    for name in ("md5", "sha1", "sha256"):
        dt, _ = timed(hashlib.new, name, data)
        out[name] = len(data) / dt / 1e6
    return out


def run(workdir: str, raw_gib: float, files: int) -> dict[str, Any]:
    res: dict[str, Any] = {"host": f"{platform.system()} {platform.machine()} cpus={os.cpu_count()}",
                           "python": sys.version.split()[0]}
    raw = os.path.join(workdir, "src.raw")
    size = make_raw(raw, raw_gib)
    res["raw_bytes"] = size
    res["hash_MBps_by_algo_512MiB"] = per_algo(raw)
    with RawImage(raw) as img:
        dt, _ = timed(lambda: hash_image(img))
    res["hash_image_MBps"] = size / dt / 1e6
    for fmt, out in (("raw", "out.dd"), ("e01", "out.E01")):
        dt, r = timed(acquire, raw, os.path.join(workdir, out), fmt=fmt, verify=False)
        res[f"acquire_{fmt}_MBps"] = size / dt / 1e6
    os.remove(raw)
    img_path = make_ext4(workdir, files)
    with RawImage(img_path) as img:
        part = Partition(0, 0, img.info().size, "none", "")
        backends: dict[str, Any] = {"worker": WorkerFs(img, part), "in_process": InProcessFs(TskFileSystem(img, part))}
        for name, fs in backends.items():
            n = [0]
            dt, _ = timed(fs.walk, "/", True, lambda e, c=n: c.__setitem__(0, c[0] + 1))
            res[f"walk_{name}_entries_per_s"] = n[0] / dt
            dt, _ = timed(fs.scan, ALL_DETECTORS, lambda a: None)
            res[f"scan_all_{name}_files_per_s"] = files / dt
            dt, _ = timed(fs.digests, 1 << 30, lambda a: None)
            res[f"digests_{name}_MBps"] = (sum(512 + (i % 16) * 1024 for i in range(files)) + (256 << 20)) / dt / 1e6
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("workdir")
    ap.add_argument("--raw-gib", type=float, default=2.0)
    ap.add_argument("--files", type=int, default=20_000)
    a = ap.parse_args()
    os.makedirs(a.workdir, exist_ok=True)
    res = run(a.workdir, a.raw_gib, a.files)
    with open(os.path.join(a.workdir, "bench.json"), "w") as fh:
        json.dump(res, fh, indent=2)
    for k, v in res.items():
        print(f"| {k} | {v:.1f} |" if isinstance(v, float) else f"| {k} | {v} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
