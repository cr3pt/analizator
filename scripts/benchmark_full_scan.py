"""R7.4: compare isolated full CLI scans of pinned public ext4 or synthetic FAT16.

Use two editable installations from this checkout, with the same dependencies.
Only the second environment should contain the release extension. No case input.
"""
import argparse
import gzip
import hashlib
import json
import platform
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path

import psutil

from analizator import case_scans
from analizator.detect.hashlist import HashDB
from scripts.scan_fixture import ExpectedFile, synthetic

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / "tests/data/ext4.raw.gz"
IMAGE_SHA = "d88dd5f6774526a94ad74e061c6a4245fef302e03c917277fb4043e30ed8b434"
KNOWN = "4a49638d0e1055fd9e4c17fef7fdf4d6ccf892b6d9c2f64164203c4bfb0ec92d"
IOC = "02a2a6af2f1ecf4720d7d49d640f0d0a269a7ec733e41973bdd34f09dad0e252"
PUBLIC = {
    "/a_directory/a_file": ExpectedFile(53, KNOWN, disposition="good"),
    "/a_directory/another_file": ExpectedFile(22, None),
    "/passwords.txt": ExpectedFile(116, IOC, disposition="bad"),
}
FAT_SHA = "272d8791c7315a8ced779e94ba4cb18e216c5ad81899f0d819e1a417e0f764c5"

# Workers start a fresh interpreter. Patching the parent would not switch them.
CHECK = """
import analizator, importlib.util, json, platform, pytsk3
from importlib.metadata import version
from pathlib import Path
from analizator.scan_classification import _file_hashes
from analizator.detect.hashlist import _reference_keys
from analizator.plugins.standard.signatures import _native_rules
print(json.dumps([str(Path(analizator.__file__).resolve()), platform.python_version(),
                  importlib.util.find_spec("analizator_evtx") is not None,
                  callable(_file_hashes), callable(_reference_keys), callable(getattr(_native_rules, "matches", None)),
                  [version(name) for name in ("pytsk3", "apsw", "psutil")]]))
"""


def check(python: Path, native: bool) -> list[str]:
    result = json.loads(subprocess.check_output([python, "-I", "-c", CHECK]))
    versions = result.pop()
    if result != [str(ROOT / "src/analizator/__init__.py"), platform.python_version(), *([native] * 4)]:
        raise ValueError(f"wrong checkout, Python or extension in {python}")
    return versions


def prepare(directory: Path, fixture: str) -> tuple[Path, Path, dict[str, ExpectedFile], str]:
    if fixture == "fat16":
        raw, expected = synthetic()
        digest = FAT_SHA
    elif fixture == "ext4":
        raw, expected = gzip.decompress(IMAGE.read_bytes()), PUBLIC
        digest = IMAGE_SHA
    else:
        raise ValueError("unknown fixture")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("unexpected image digest")
    image, database = directory / f"{fixture}.raw", directory / "hashes.db"
    image.write_bytes(raw)
    with closing(HashDB(str(database))) as db:
        for name, disposition in (("nsrl", "good"), ("ioc", "bad")):
            db.import_lines(name, disposition, [f.sha256 for f in expected.values()
                                                if f.disposition == disposition and f.sha256])
    return image, database, expected, digest


def snapshot(case: Path) -> dict:
    runs, verified = case_scans.read(case)
    if not verified or len(runs) != 1 or runs[0].mode != "full" or runs[0].status != "complete":
        raise ValueError("missing verified full scan")
    with closing(sqlite3.connect((case / "case.db").as_uri() + "?mode=ro", uri=True)) as db:
        files = db.execute("""SELECT path, inode, size, allocated, file_type, sha256
            FROM file_history_files JOIN file_history_runs USING(run_id)
            LEFT JOIN file_history_hashes USING(run_id, identity) WHERE status = 'complete'
            ORDER BY 1,2,3,4,5,6""").fetchall()
        routes = db.execute("""SELECT path, inode, detector, state, reason FROM file_history_files
            JOIN file_history_runs USING(run_id) JOIN file_history_routes USING(run_id, identity)
            WHERE status = 'complete' ORDER BY 1,2,3,4,5""").fetchall()
        known = db.execute("SELECT path, sha256, lists FROM known_files ORDER BY 1,2,3").fetchall()
        artifacts = db.execute("""SELECT module, kind, source_path, timestamp_ns, data, attack
            FROM artifacts ORDER BY 1,2,3,4,5,6""").fetchall()
    return dict(detectors=runs[0].detectors, files=files, routes=routes, known=known, artifacts=artifacts)


def validate(summary: dict, result: dict, expected: dict[str, ExpectedFile]) -> None:
    if summary.get("status") != "complete" or summary.get("errors") != 0:
        raise ValueError("partial or failed scan")
    if not {"hashes", "signatures"}.issubset(result["detectors"]):
        raise ValueError("missing detectors")
    routes = set(result["routes"])
    if len({row[:3] for row in routes}) != len(result["routes"]):
        raise ValueError("duplicate detector routing")
    known = {(path, sha) for path, sha, lists in result["known"] if json.loads(lists) == ["nsrl"]}
    alerts = []
    mismatches = []
    for module, kind, path, _, payload, _ in result["artifacts"]:
        if kind == "ioc_hash_match":
            data = json.loads(payload)
            alerts.append((module, path, data.get("sha256"), data.get("severity")))
        elif kind == "extension_mismatch":
            data = json.loads(payload)
            mismatches.append((module, path, data.get("extension"), data.get("detected"), data.get("severity")))
    seen = set()
    for path, inode, size, allocated, kind, sha in result["files"]:
        name = path.decode("utf-8", "surrogateescape")
        if name not in expected or not allocated:
            continue
        spec = expected[name]
        if (name in seen or size != spec.size or not kind or kind == "unavailable"
                or (spec.kind and kind != spec.kind) or not isinstance(sha, str)
                or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha)
                or (spec.sha256 and sha != spec.sha256)):
            raise ValueError(f"invalid classification or digest for {name}")
        reason = "reference_known" if spec.disposition == "good" else "digest_saved"
        if ((path, inode, "hashes", "checked", reason) not in routes
                or (path, inode, "signatures", "checked", None) not in routes):
            raise ValueError(f"incomplete routing for {name}")
        seen.add(name)
    if seen != expected.keys():
        raise ValueError("missing allocated files")
    if (known != {(p, f.sha256) for p, f in expected.items() if f.disposition == "good"}
            or len(result["known"]) != len(known) or summary.get("known_files") != len(known)):
        raise ValueError("incorrect NSRL results")
    wanted = [("detect.hashlist", p, f.sha256, "high") for p, f in expected.items() if f.disposition == "bad"]
    if alerts != wanted:
        raise ValueError("incorrect IOC alerts")
    signatures = [("detect.signature", p, f.mismatch, f.kind, "medium") for p, f in expected.items() if f.mismatch]
    if mismatches != signatures:
        raise ValueError("incorrect extension mismatch alerts")
    counts = summary.get("artifacts", {})
    if (counts.get("hashes", 0) != len(wanted) or counts.get("signatures", 0) != len(signatures)
            or sum(counts.values()) != len(result["artifacts"])):
        raise ValueError("inconsistent artifact counts")


class Samples:
    """Sampled lower bounds. Keep the last CPU total for workers that already exited."""

    def __init__(self):
        self.cpu: dict[tuple[int, float], float] = {}
        self.peak = 0

    def observe(self, workers):
        rss = 0
        for proc in workers:
            try:
                with proc.oneshot():
                    key = proc.pid, proc.create_time()
                    times = proc.cpu_times()
                    self.cpu[key] = times.user + times.system
                    rss += proc.memory_info().rss
            except psutil.NoSuchProcess:
                continue
        self.peak = max(self.peak, rss)


def measure(command: list) -> tuple[dict, dict]:
    samples = Samples()
    start = time.monotonic()
    with tempfile.TemporaryFile() as output, subprocess.Popen(command, stdout=output) as child:
        root = psutil.Process(child.pid)
        while child.poll() is None:
            try:
                samples.observe(root.children(recursive=True))
            except psutil.NoSuchProcess:
                break
            time.sleep(.02)
        if child.wait():
            raise RuntimeError("isolated scan failed")
        elapsed = time.monotonic() - start
        if not samples.peak:
            raise RuntimeError("no worker samples")
        output.seek(0)
        return json.load(output), dict(wall_s=elapsed, sampled_worker_cpu_s=sum(samples.cpu.values()),
                                       sampled_workers_peak_rss_bytes=samples.peak, workers_seen=len(samples.cpu))


def compare(python: Path, rust: Path, fixture: str = "ext4") -> dict:
    if check(python, False) != check(rust, True):
        raise ValueError("different pytsk3, APSW or psutil versions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        image, db, expected, digest = prepare(root, fixture)
        report = {"system": platform.system(), "fixture": fixture, "image_sha256": digest}
        reference = None
        for label, executable in (("python", python), ("rust", rust)):
            case = root / (label + ".noindex")
            summary, metrics = measure([executable, "-I", "-m", "analizator", "scan", image,
                                        "--case", case, "--hashdb", db, "--json", "--fail-on-partial"])
            if hashlib.sha256(image.read_bytes()).hexdigest() != digest:
                raise ValueError("image changed")
            result = snapshot(case)
            validate(summary, result, expected)
            if reference is not None:
                previous, saved = reference
                if previous != summary:
                    raise ValueError("scan summaries differ")
                for key in saved:
                    if saved[key] != result[key]:
                        raise ValueError(f"scan results differ in {key}")
            reference = summary, result
            report[label] = metrics
        report["counts"] = {key: len(rows) for key, rows in result.items()}
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, required=True)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--fixture", choices=("ext4", "fat16"), default="ext4")
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.python, args.rust, args.fixture), indent=2))
    except (ValueError, RuntimeError, subprocess.CalledProcessError, OSError, psutil.Error) as exc:
        parser.exit(1, f"Benchmark failed: {exc}\n")
