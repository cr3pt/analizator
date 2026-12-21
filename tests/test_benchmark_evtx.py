"""Correctness gates for EVTX timings, without hardware-specific thresholds."""

import gzip
import tracemalloc
from unittest import TestCase
from unittest.mock import patch

from scripts import benchmark_evtx as bench


class BenchmarkTests(TestCase):
    def test_reference_covers_all_fields_and_recovery(self):
        events = bench.decode(gzip.decompress(bench.SAMPLE.read_bytes()))
        bench.verify_events(events)
        self.assertEqual(sum(event["recovered"] for event in events), 25)
        events[0]["recovered"] = not events[0]["recovered"]
        with self.assertRaises(ValueError):
            bench.verify_events(events)

    def test_reject_substituted_sample_before_decode(self):
        with patch.object(bench, "INPUT_SHA", "0" * 64), patch.object(bench, "decode") as decoder:
            with self.assertRaises(ValueError):
                bench.benchmark(1)
            decoder.assert_not_called()

    def test_every_iteration_is_verified(self):
        seen = []
        tracing = tracemalloc.is_tracing()
        result = bench.measure(lambda: 42, seen.append, 3)
        self.assertEqual(seen, [42] * 5)
        self.assertEqual(len(result["wall_ms"]), 3)
        self.assertEqual(tracemalloc.is_tracing(), tracing)
        with self.assertRaises(ValueError):
            bench.measure(lambda: 42, seen.append, 0)
