"""Alternate paired rule scans on the public Security fixture, without case data."""
import argparse
import gzip
import hashlib
import json
from contextlib import ExitStack
from statistics import median
from time import perf_counter_ns
from unittest.mock import patch

from analizator.detect import evtx_rules, sigma_rule, windows_sigma
from scripts.benchmark_evtx import INPUT_SHA, SAMPLE, Pack, decode, selections, verify_events


def build(name, spec, size):
    pack = Pack()
    for i in range(size):
        # Same EventID, only the first rule has the right source.
        service = "security" if not i else "sysmon"
        pack.add({"title": f"{name}-{i}", "logsource": {"service": service}, **spec}, f"{name}/{i}")
    if pack.skipped or len(pack.indexed.get("4624", [])) != size:
        raise ValueError("unexpected rule group")
    return pack


def measure(operation, runs):
    times = []
    for _ in range(runs):
        start = perf_counter_ns()
        operation()
        times.append(perf_counter_ns() - start)
    return round(median(times) / 1e6, 3)


def compare(rows, name, spec, size, runs):
    reference = [(row["id"], row["source_path"], row["data"]["record_id"]) for row in rows
                 if row["data"]["event_id"] == 4624
                 and row["data"]["fields"].get("TargetUserName") == "SYSTEM"
                 and row["data"]["fields"].get("LogonType") == "5"]
    expected = None
    times = {"python": [], "rust": []}
    packs = {}
    for i in range(runs + 1):
        for backend in (reversed(times) if i % 2 else times):
            with ExitStack() as stack:
                if backend == "python":
                    for module, key in ((evtx_rules, "_rule_index"), (sigma_rule, "_literals"),
                                        (sigma_rule, "_logic"), (windows_sigma, "_field_refs")):
                        stack.enter_context(patch.object(module, key, None))
                if not i:
                    packs[backend] = build(name, spec, size)
                pack = packs[backend]
                start = perf_counter_ns()
                hits = list(pack.match(rows))
                elapsed = perf_counter_ns() - start
                if pack.incomplete or pack.skipped or pack.malformed or len(hits) != 337:
                    raise ValueError("unexpected coverage")
                if expected is None:
                    actual = [(h.data["artifact_id"], h.source_path, h.data["record_id"]) for h in hits]
                    if actual != reference:
                        raise ValueError("unexpected logon identities")
                    expected = hits
                if hits != expected:
                    raise ValueError("different hits or source order")
                if i:
                    times[backend].append(elapsed)
    result = {k: round(median(v) / 1e6, 3) for k, v in times.items()}
    group = packs["rust"].indexed["4624"]
    # Replay just the predicate on the exact engine-specific projections.
    events = []
    rule = group[0].rule
    with patch.object(rule, "match", side_effect=lambda event: events.append(event) or False):
        list(packs["rust"].match(rows))
    if sum(map(rule.match, events)) != 337:
        raise ValueError("predicate replay mismatch")
    result["predicate"] = measure(lambda: sum(map(rule.match, events)), runs)
    routes = evtx_rules._routes(group)
    if routes is not None:
        services, categories = {"security"}, set()
        empty = evtx_rules._rule_index([])
        if routes.index.candidates("", (), ("security",)) != [0]:
            raise ValueError("unexpected route")

        def select(index):
            for _ in events:
                index.candidates("", tuple(categories), tuple(services))

        def cached():
            for _ in events:
                evtx_rules._eligible(group, routes, services, categories)

        result["empty_index"] = measure(lambda: select(empty), runs)
        result["index"] = measure(lambda: select(routes.index), runs)
        result["cached"] = measure(cached, runs)
    return result


def benchmark(runs):
    if runs < 1 or evtx_rules._rule_index is None:
        raise ValueError("positive runs and a native RuleIndex required")
    data = gzip.decompress(SAMPLE.read_bytes())
    if hashlib.sha256(data).hexdigest() != INPUT_SHA:
        raise ValueError("unexpected fixture")
    events = decode(data)
    verify_events(events)
    rows = [dict(id=i, data=e, timestamp_ns=e["time_ns"], source_path="security.evtx")
            for i, e in enumerate(events, 1)]
    return {f"{name}/{size}": compare(rows, name, spec, size, runs)
            for name, spec in selections(5).items() for size in (1, 128)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=10)
    print(json.dumps(benchmark(parser.parse_args().runs), indent=2))
