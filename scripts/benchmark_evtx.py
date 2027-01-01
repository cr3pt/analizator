"""Reproducible EVTX baseline on the repository's public fixture only."""

import argparse
import gc
import gzip
import hashlib
import json
import platform
import statistics
import subprocess
import sys
import time
import tracemalloc
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from unittest.mock import patch

from analizator.artifacts import evtx_binxml
from analizator.artifacts.evtx_file import iter_file
from analizator.detect import (
    evtx_rules,
    sigma_match,
    sigma_rule,
    windows_correlation,
    windows_sigma,
)
from analizator.detect.evtx_rules import Pack
from scripts.check_evtx_public import selections

SAMPLE = Path(__file__).resolve().parents[1] / "tests/data/evtx/security.evtx.gz"
INPUT_SHA = "5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d"
# Includes timestamp_basis. Removing that field reproduces the original fixture digest.
EVENTS_SHA = "78efa97a3e092ba83fffd81f2722e1aaa98248f0ef17868aacaa02dcfdf4a7b7"
EVENT_COUNT = 2286
Row = dict[str, Any]


def decode(data: bytes) -> list[Row]:
    errors: list[str] = []
    events = list(iter_file(lambda pos, n: data[pos : pos + n], len(data), errors, "security.evtx"))
    if errors:
        raise ValueError(f"EVTX decoder reported {len(errors)} errors")
    return events


def verify_events(events: list[Row]) -> None:
    encoded = json.dumps(events, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(events) != EVENT_COUNT or hashlib.sha256(encoded).hexdigest() != EVENTS_SHA:
        raise ValueError(
            "EVTX output differs from the reference, including order and recovered records"
        )


def measure[T](
    operation: Callable[[], T], verify: Callable[[T], None], runs: int, *, event_count: int = EVENT_COUNT
) -> dict[str, Any]:
    """Warm up first. Keep verification and allocation tracing outside timed intervals."""
    if runs < 1:
        raise ValueError("runs must be positive")
    verify(operation())
    elapsed, cpu = [], []
    for _ in range(runs):
        gc.collect()
        start_cpu = time.process_time_ns()
        start = time.perf_counter_ns()
        result = operation()
        elapsed.append(time.perf_counter_ns() - start)
        cpu.append(time.process_time_ns() - start_cpu)
        verify(result)
        del result
    gc.collect()
    if tracemalloc.is_tracing():
        raise RuntimeError("run the benchmark without external tracemalloc tracing")
    tracemalloc.start()
    try:
        result = operation()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    verify(result)
    median = max(1, statistics.median(elapsed))
    return {
        "wall_ms": [round(n / 1e6, 3) for n in elapsed],
        "median_ms": round(median / 1e6, 3),
        "median_cpu_ms": round(statistics.median(cpu) / 1e6, 3),
        "events_per_second": round(event_count * 1e9 / median),
        "python_peak_bytes": peak,
    }


def _native_decisions(module: Any, attr: str, replay: Callable[[], None]) -> int:
    """Count boolean answers in a separate replay, never in the timed matcher."""
    factory = getattr(module, attr)
    if factory is None or (attr == "_literals" and not hasattr(factory, "keywords")):
        return 0
    decisions = 0

    class Probe:
        def __init__(self, *args: Any):
            self.matcher = factory(*args)

        def __call__(self, event: Row) -> bool | None:
            nonlocal decisions
            result = self.matcher(event)
            decisions += isinstance(result, bool)
            return result

        def evaluate(self, tests: tuple, event: Row) -> bool:
            nonlocal decisions
            result = self.matcher.evaluate(tests, event)
            decisions += isinstance(result, bool)
            return result

        def keywords(self, values: list[str]) -> bool | None:
            nonlocal decisions
            result = self.matcher.keywords(values)
            decisions += isinstance(result, bool)
            return result

    with patch.object(module, attr, Probe):
        replay()
    return decisions


def field_comparisons(events: list[Row], runs: int) -> dict[str, Any]:
    fields = [e["fields"] for e in events]

    def compile_rules() -> tuple[Callable[[Row], bool], ...]:
        return (
            windows_sigma._field("SubjectUserSid|fieldref", "TargetUserSid"),
            windows_sigma._field("SubjectUserName|fieldref|endswith", "TargetUserName", native=True),
            windows_sigma._field("SubjectDomainName|fieldref", "TargetDomainName"),
            windows_sigma._field("SubjectLogonId|fieldref|all", ["TargetLogonId", "SubjectLogonId"]),
        )

    def evaluate(rules: tuple[Callable[[Row], bool], ...]) -> list[list[bool]]:
        return [[rule(row) for row in fields] for rule in rules]

    with patch.object(windows_sigma, "_field_refs", None):
        expected = evaluate(compile_rules())
    if [sum(row) for row in expected] != [337, 1, 7, 337]:
        raise ValueError("unexpected field reference counts")

    def verify(actual: list[list[bool]]) -> None:
        if actual != expected:
            raise ValueError("field comparison differs from the reference")

    compiled = compile_rules()
    stats = measure(lambda: evaluate(compiled), verify, runs)
    decisions = _native_decisions(windows_sigma, "_field_refs", lambda: verify(evaluate(compile_rules())))
    stats["native_decisions"] = decisions
    stats["native_field_refs"] = decisions > 0
    return stats


def keyword_comparisons(events: list[Row], runs: int) -> dict[str, Any]:
    fields = [evtx_rules._event_fields(event)[2] for event in events]
    words = ["powershell.exe", "cmd.exe", "lsass.exe", "services.exe", "svchost.exe",
             "winlogon.exe", "explorer.exe", "rundll32.exe"]
    with patch.object(sigma_rule, "_literals", None):
        reference = sigma_rule.selection(words)
        expected = [reference(row) for row in fields]
    if sum(expected) != 547:
        raise ValueError("unexpected keyword reference count")

    def verify(actual: list[bool]) -> None:
        if actual != expected:
            raise ValueError("keyword decisions differ from the reference")

    match = sigma_rule.selection(words)
    stats = measure(lambda: [match(row) for row in fields], verify, runs)

    def replay() -> None:
        probe = sigma_rule.selection(words)
        verify([probe(row) for row in fields])

    decisions = _native_decisions(sigma_rule, "_literals", replay)
    stats["native_decisions"] = decisions
    stats["native_keywords"] = decisions > 0
    return stats


def compound_condition(events: list[Row], runs: int) -> dict[str, Any]:
    fields = [evtx_rules._event_fields(event)[2] for event in events]
    definitions = {
        "logon": {"EventID": 4624}, "privileged": {"EventID": 4672},
        "type_service": {"LogonType": "5"}, "type_network": {"LogonType": "3"},
        "system": {"TargetUserName": "SYSTEM"}, "service": {"SubjectUserName": "SYSTEM"},
        "exclude_anon": {"TargetUserName": "ANONYMOUS LOGON"}, "exclude_local": {"IpAddress": "127.0.0.1"},
    }
    expr = "((logon and 1 of type_* and system) or (privileged and service)) and not 1 of exclude_*"
    # Keep the leaf implementation identical so this measures only the change in control flow.
    with patch.object(sigma_rule, "_literals", None):
        selectors = {k: sigma_rule.selection(v) for k, v in definitions.items()}
    with patch.object(sigma_rule, "_logic", None):
        reference = sigma_rule.condition(expr, selectors)
        expected = [reference(row) for row in fields]
    if sum(expected) != 674:
        raise ValueError("unexpected compound condition count")

    def verify(actual: list[bool]) -> None:
        if actual != expected:
            raise ValueError("compound condition differs from the reference")

    match = sigma_rule.condition(expr, selectors)
    stats = measure(lambda: [match(row) for row in fields], verify, runs)

    def replay() -> None:
        probe = sigma_rule.condition(expr, selectors)
        verify([probe(row) for row in fields])

    decisions = _native_decisions(sigma_rule, "_logic", replay)
    stats["native_decisions"] = decisions
    stats["native_condition"] = decisions > 0
    return stats


def _window_calls(replay: Callable[[], None], *, nested: bool) -> tuple[int, int]:
    """Count only completed operations. Conversion failures can trigger Python recovery."""
    factory = windows_correlation._native
    merge = windows_correlation._merge_evidence
    updates = merges = 0

    class Window:
        def __init__(self):
            self.inner = factory()

        def __getattr__(self, name: str) -> Any:
            return getattr(self.inner, name)

        def count_id(self, *args: Any) -> Any:
            nonlocal updates
            result = self.inner.count_id(*args)
            updates += 1
            return result

        def count(self, *args: Any) -> Any:
            nonlocal updates
            result = self.inner.count(*args)
            updates += 1
            return result

    def combine(parts: tuple) -> Any:
        nonlocal merges
        result = merge(parts)
        merges += 1
        return result

    with ExitStack() as stack:
        if hasattr(factory, "count" if nested else "count_id"):
            stack.enter_context(patch.object(windows_correlation, "_native", Window))
        if nested and merge is not None:
            stack.enter_context(patch.object(windows_correlation, "_merge_evidence", combine))
        if factory is not None or (nested and merge is not None):
            replay()
    return updates, merges


def count_window(events: list[Row], runs: int, *, nested: bool = False) -> dict[str, Any]:
    ordered = sorted((e["time_ns"], i, e["fields"]["SubjectUserSid"])
                     for i, e in enumerate(events, 1)
                     if type(e["time_ns"]) is int and isinstance(e["fields"].get("SubjectUserSid"), str))
    inputs = [({"timestamp_ns": ts}, {"sid": sid}, {0: windows_correlation.Evidence((i,))})
              for ts, i, sid in ordered]
    plan = windows_correlation.Plan("value_count", (), 3600_000_000_000, threshold=2, distinct="sid")
    if nested:
        # Forward the same ordered child reports to both implementations.
        # Exclude constructing them from the timing of the parent window.
        with patch.object(windows_correlation, "_native", None):
            child = windows_correlation.Scan(plan)
            forwarded = []
            for row, event, matches in inputs:
                report = child.add(row, event, matches)
                if report:
                    evidence = windows_correlation.Evidence(tuple(report["artifact_ids"]),
                                                            bool(report.get("omitted_artifact_ids")))
                    forwarded.append((row, event, {0: evidence}))
        inputs = forwarded
        plan = windows_correlation.Plan("event_count", (), plan.span, threshold=2)

    def run() -> list[Row | None]:
        scan = windows_correlation.Scan(plan, nested=nested)
        return [scan.add(row, event, matches) for row, event, matches in inputs]

    with patch.multiple(windows_correlation, _native=None, _merge_evidence=None):
        expected = run()
    counts = len(inputs), sum(v is not None for v in expected)
    if counts != ((1912, 1900) if nested else (2089, 1912)):
        raise ValueError("unexpected correlation fixture")
    if nested and sum(bool(v and v.get("evidence_truncated")) for v in expected) != 1008:
        raise ValueError("unexpected nested evidence truncation")

    def verify(actual: list[Row | None]) -> None:
        if actual != expected:
            raise ValueError("counts, timestamps or reported evidence differ from the reference")

    stats = measure(run, verify, runs, event_count=len(inputs))
    updates, merges = _window_calls(lambda: verify(run()), nested=nested)
    stats["native_updates"] = updates
    stats["native_window"] = updates > 0
    if nested:
        stats["native_merges"] = merges
        stats["native_merge"] = merges > 0
    return stats


def benchmark(runs: int) -> dict[str, Any]:
    with gzip.open(SAMPLE, "rb") as stream:
        data = stream.read(2166784 + 1)
    if hashlib.sha256(data).hexdigest() != INPUT_SHA:
        raise ValueError("unexpected public EVTX fixture")
    stages = {"decode": measure(lambda: decode(data), verify_events, runs)}
    events = decode(data)
    verify_events(events)
    rows = [
        {"id": i, "data": e, "timestamp_ns": e["time_ns"], "source_path": "security.evtx"}
        for i, e in enumerate(events, 1)
    ]
    expected = [
        (i, e["record_id"], e["recovered"])
        for i, e in enumerate(events, 1)
        if e["event_id"] == 4624
        and e["fields"].get("TargetUserName") == "SYSTEM"
        and e["fields"].get("LogonType") == "5"
    ]
    if len(expected) != 337:
        raise ValueError("unexpected logon reference")

    def verify_hits(hits: list[Any]) -> None:
        actual = [(h.data["artifact_id"], h.data["record_id"], h.data["recovered"]) for h in hits]
        if sorted(actual) != expected:
            raise ValueError("detection output differs from the reference")

    for name, spec in selections(5).items():
        pack = Pack()
        pack.add({"title": name, **spec}, name)

        def detect(active: Pack = pack) -> list[Any]:
            return list(active.match(rows))

        stages[name] = measure(detect, verify_hits, runs)
        if pack.skipped or pack.incomplete:
            raise ValueError(f"incomplete {name} scan")
    stages["fieldref"] = field_comparisons(events, runs)
    stages["keywords"] = keyword_comparisons(events, runs)
    stages["compound"] = compound_condition(events, runs)
    stages["count_window"] = count_window(events, runs)
    stages["nested_window"] = count_window(events, runs, nested=True)
    return {
        "binxml_scalars": "rust" if evtx_binxml._NATIVE is not None else "python",
        "python": platform.python_version(),
        "system": platform.system(),
        "machine": platform.machine(),
        "input_sha256": INPUT_SHA,
        "events_sha256": EVENTS_SHA,
        "records": len(events),
        "recovered": sum(e["recovered"] for e in events),
        "hits_per_engine": len(expected),
        "stages": stages,
    }


def process_peak() -> int | None:
    """Whole-process high-water mark including warmup, verification and tracing."""
    if sys.platform in ("linux", "darwin"):
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak if sys.platform == "darwin" else peak * 1024
    if sys.platform == "win32":
        import psutil

        return int(psutil.Process().memory_info().peak_wset)
    return None


def run_backend(backend: str, runs: int) -> dict[str, Any]:
    native = evtx_binxml._NATIVE
    if backend == "rust" and not callable(getattr(native, "utf16", None)):
        raise RuntimeError("comparison requires analizator-evtx 0.2 or newer")
    with ExitStack() as stack:
        if backend == "python":
            for module, name in ((evtx_binxml, "_NATIVE"), (evtx_rules, "_rule_index"),
                                 (sigma_match, "_rule_index"), (sigma_rule, "_literals"), (sigma_rule, "_logic"),
                                 (windows_correlation, "_native"), (windows_correlation, "_merge_evidence"),
                                 (windows_sigma, "_field_refs")):
                stack.enter_context(patch.object(module, name, None))
        report = benchmark(runs)
    report["extension_loaded"] = sys.modules.get("analizator_evtx") is not None
    report["process_peak_bytes"] = process_peak()
    return report


def _child_command(backend: str, runs: int) -> list[str]:
    # Disable the optional import before loading any application modules.
    # setdefault leaves a startup preload visible, so the comparison rejects it.
    bootstrap = (
        "import sys\n"
        "if sys.argv[2] == 'python':\n"
        "    sys.modules.setdefault('analizator_evtx', None)\n"
        "from scripts.benchmark_evtx import main\n"
        "main()"
    )
    return [sys.executable, "-c", bootstrap, "--backend", backend, "--runs", str(runs)]


def _check_features(report: Row, backend: str) -> None:
    """Check completed operations against the pinned fixture's input and output sizes."""
    stages = report.get("stages")
    for stage, flag, counter, limit in (
        ("fieldref", "native_field_refs", "native_decisions", 4 * EVENT_COUNT),
        ("keywords", "native_keywords", "native_decisions", EVENT_COUNT),
        ("compound", "native_condition", "native_decisions", EVENT_COUNT),
        ("count_window", "native_window", "native_updates", 2089),
        ("nested_window", "native_merge", "native_merges", 1900),
        ("nested_window", "native_window", "native_updates", 1912),
    ):
        stats = stages.get(stage) if isinstance(stages, dict) else None
        if not isinstance(stats, dict) or stats.get(flag) is not (backend == "rust"):
            raise ValueError(f"{backend} comparison requires {stage}.{flag}={backend == 'rust'}")
        count = stats.get(counter)
        if type(count) is not int or not 0 <= count <= limit or (count > 0) != stats[flag]:
            raise ValueError(f"inconsistent {counter} for {stage}")


def compare(runs: int) -> dict[str, Any]:
    """Isolate process peaks. Both backends must pass the same fixture checks."""
    reports = {}
    for backend in ("rust", "python"):
        cmd = _child_command(backend, runs)
        report = json.loads(subprocess.check_output(cmd))
        if report["binxml_scalars"] != backend:
            raise ValueError("unexpected BinXML backend")
        if report.get("extension_loaded") is not (backend == "rust"):
            raise ValueError("unexpected extension load state")
        reports[backend] = report
    for backend, report in reports.items():
        _check_features(report, backend)
    return reports


def update_plan(reports: dict[str, Any], runs: int, path: Path) -> None:
    """Record a successful local comparison only for its actual platform."""
    systems = {"Linux": ("Linux", "R7.1"), "Darwin": ("macOS", "R7.2"), "Windows": ("Windows", "R7.3")}
    if runs < 5 or platform.system() not in systems:
        raise ValueError("plan requires at least five runs on a supported platform")
    name, task = systems[platform.system()]
    medians, peaks = [], []
    for backend in ("python", "rust"):
        report = reports[backend]
        expected = {
            "system": platform.system(), "machine": platform.machine(), "python": platform.python_version(),
            "binxml_scalars": backend, "input_sha256": INPUT_SHA, "events_sha256": EVENTS_SHA,
            "records": EVENT_COUNT, "recovered": 25, "hits_per_engine": 337,
        }
        if report.get("extension_loaded") is not (backend == "rust"):
            raise ValueError("unexpected extension load state")
        if any(report.get(k) != v for k, v in expected.items()):
            raise ValueError("inconsistent benchmark report")
        _check_features(report, backend)
        peak = report["process_peak_bytes"]
        times = report["stages"]["decode"]["wall_ms"]
        if not peak or peak < 0 or len(times) != runs or not all(0 < t < float("inf") for t in times):
            raise ValueError("missing memory or timing measurements")
        medians.append(f"{statistics.median(times):.2f}")
        peaks.append(f"{peak / (1024 ** 2):.2f}")
    lines = path.read_text(encoding="utf-8").splitlines()
    rows = [i for i, line in enumerate(lines) if line.startswith(f"| {name} |")]
    tasks = [i for i, line in enumerate(lines) if line.startswith((f"- [ ] **{task}** ", f"- [x] **{task}** "))]
    if len(rows) != 1 or len(tasks) != 1:
        raise ValueError("missing or duplicate Rust plan entry")
    lines[rows[0]] = "| " + " | ".join([
        name, platform.machine(), platform.python_version(), str(runs), *medians, *peaks,
    ]) + " |"
    lines[tasks[0]] = lines[tasks[0]].replace("- [ ]", "- [x]", 1)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--backend", choices=("auto", "python", "rust", "compare"), default="auto",
                        help="compare runs Rust and Python in separate processes")
    parser.add_argument("--update-plan", action="store_true", help="record this platform in docs/PLAN-RUST.md")
    args = parser.parse_args()
    if args.update_plan and (args.backend != "compare" or args.runs < 5):
        parser.error("--update-plan requires --backend compare and at least five runs")
    if args.runs < 1:
        parser.error("--runs must be positive")
    result = compare(args.runs) if args.backend == "compare" else run_backend(args.backend, args.runs)
    if args.update_plan:
        update_plan(result, args.runs, Path(__file__).resolve().parents[1] / "docs/PLAN-RUST.md")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
