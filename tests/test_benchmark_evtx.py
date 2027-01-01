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

    def test_decision_replay_counts_false_and_delegates_none(self):
        class Matcher:
            def __call__(self, row):
                return row["value"]

            def keywords(self, values):
                return None

        def fields():
            match = bench.windows_sigma._field_refs()
            for value in (False, None, True):
                self.assertIs(match({"value": value}), value)

        def keywords():
            self.assertIsNone(bench.sigma_rule._literals().keywords(["ß"]))

        with patch.object(bench.windows_sigma, "_field_refs", Matcher):
            self.assertEqual(bench._native_decisions(bench.windows_sigma, "_field_refs", fields), 2)
            self.assertIs(bench.windows_sigma._field_refs, Matcher)
        with patch.object(bench.sigma_rule, "_literals", Matcher):
            self.assertEqual(bench._native_decisions(bench.sigma_rule, "_literals", keywords), 0)

    def test_window_replay_counts_successes_only(self):
        correlation = bench.windows_correlation

        class Window:
            def count(self, *args):
                return 0, 1

            def count_id(self, *args):
                raise OverflowError

            def pop_count(self):
                return None

        def reject(parts):
            raise OverflowError

        def replay(nested):
            plan = correlation.Plan("event_count", (), 10, threshold=1)
            scan = correlation.Scan(plan, nested=nested)
            result = scan.add({"timestamp_ns": 1}, {}, {0: correlation.Evidence((7,))})
            self.assertEqual(result["artifact_ids"], [7])

        with patch.multiple(correlation, _native=Window, _merge_evidence=reject):
            self.assertEqual(bench._window_calls(lambda: replay(False), nested=False), (0, 0))
            self.assertEqual(bench._window_calls(lambda: replay(True), nested=True), (1, 0))
            self.assertIs(correlation._native, Window)
            self.assertIs(correlation._merge_evidence, reject)

    def test_window_report_requires_updates_and_merges_separately(self):
        for stage, key, limit in (("count_window", "native_updates", 2089),
                                  ("nested_window", "native_updates", 1912),
                                  ("nested_window", "native_merges", 1900),
                                  ("compound", "native_decisions", bench.EVENT_COUNT)):
            for bad in (None, False, 0, limit + 1):
                stages = feature_stages(True)
                stages[stage][key] = bad
                with self.assertRaisesRegex(ValueError, key):
                    bench._check_features({"stages": stages}, "rust")

    def test_reject_inconsistent_decision_totals(self):
        for native, bad in ((True, 0), (False, 1), (True, True), (True, -1), (True, None),
                            (True, bench.EVENT_COUNT + 1)):
            stages = feature_stages(native)
            stages["keywords"]["native_decisions"] = bad
            with self.assertRaisesRegex(ValueError, "native_decisions"):
                bench._check_features({"stages": stages}, "rust" if native else "python")

    def test_every_iteration_is_verified(self):
        seen = []
        tracing = tracemalloc.is_tracing()
        result = bench.measure(lambda: 42, seen.append, 3)
        self.assertEqual(seen, [42] * 5)
        self.assertEqual(len(result["wall_ms"]), 3)
        self.assertEqual(tracemalloc.is_tracing(), tracing)
        with self.assertRaises(ValueError):
            bench.measure(lambda: 42, seen.append, 0)

    def test_force_python_restores_extension_on_failure(self):
        with patch.object(bench.evtx_binxml, "_NATIVE", object()) as native:
            def fail(runs):
                self.assertIsNone(bench.evtx_binxml._NATIVE)
                raise ValueError("invalid input")

            with patch.object(bench, "benchmark", fail), self.assertRaises(ValueError):
                bench.run_backend("python", 1)
            self.assertIs(bench.evtx_binxml._NATIVE, native)

    def test_rust_requires_utf16(self):
        with patch.object(bench.evtx_binxml, "_NATIVE", None), self.assertRaises(RuntimeError):
            bench.run_backend("rust", 1)

    def test_compare_rejects_silent_fallback(self):
        with patch.object(bench.subprocess, "check_output", return_value=b'{"binxml_scalars":"python"}'):
            with self.assertRaises(ValueError):
                bench.compare(1)


    def test_comparison_blocks_import_before_loading_benchmark(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            root = bench.Path(tmp)
            package = root / "scripts"
            package.mkdir()
            (package / "__init__.py").touch()
            (root / "analizator_evtx.py").write_text("loaded = True", encoding="utf-8")
            (package / "benchmark_evtx.py").write_text(
                "try:\n"
                "    import analizator_evtx\n"
                "except ImportError:\n"
                "    analizator_evtx = None\n"
                "def main():\n"
                "    print(analizator_evtx is not None)\n", encoding="utf-8")
            for backend in ("python", "rust"):
                output = bench.subprocess.check_output(bench._child_command(backend, 1), cwd=tmp)
                self.assertEqual(output.strip(), b"True" if backend == "rust" else b"False")

    def test_compare_rejects_preloaded_extension_in_python(self):
        outputs = [b'{"binxml_scalars":"rust","extension_loaded":true}',
                   b'{"binxml_scalars":"python","extension_loaded":true}']
        with patch.object(bench.subprocess, "check_output", side_effect=outputs):
            with self.assertRaisesRegex(ValueError, "extension load state"):
                bench.compare(1)


def feature_stages(native):
    return {
        "fieldref": {"native_field_refs": native, "native_decisions": int(native)},
        "keywords": {"native_keywords": native, "native_decisions": int(native)},
        "compound": {"native_condition": native, "native_decisions": int(native)},
        "count_window": {"native_window": native, "native_updates": int(native)},
        "nested_window": {"native_merge": native, "native_merges": int(native),
                          "native_window": native, "native_updates": int(native)},
    }


class PlanTests(TestCase):
    def test_comparison_rejects_partial_extension_and_invalid_flags(self):
        import json

        reports = [
            dict(binxml_scalars=key, extension_loaded=native, stages=feature_stages(native))
            for key, native in (("rust", True), ("python", False))
        ]
        for report in reports:
            for stage, stats in list(report["stages"].items()):
                flag = next(iter(stats))
                for bad in ({}, {flag: not stats[flag]}, {flag: int(stats[flag])}, None):
                    with self.subTest(stage=stage, backend=report["binxml_scalars"], bad=bad), patch.dict(
                        report["stages"], {stage: bad}
                    ), patch.object(bench.subprocess, "check_output", side_effect=list(map(json.dumps, reports))):
                        with self.assertRaisesRegex(ValueError, flag):
                            bench.compare(1)

    def test_only_local_platform_after_verified_comparison(self):
        from tempfile import TemporaryDirectory

        reports = {
            backend: {
                "system": "Linux", "machine": bench.platform.machine(), "python": bench.platform.python_version(),
                "extension_loaded": backend == "rust",
                "binxml_scalars": backend, "input_sha256": bench.INPUT_SHA, "events_sha256": bench.EVENTS_SHA,
                "records": bench.EVENT_COUNT, "recovered": 25, "hits_per_engine": 337,
                "process_peak_bytes": 2**20, "stages": {
                    **feature_stages(backend == "rust"), "decode": {"wall_ms": [2, 4, 3, 5, 1]}
                },
            }
            for backend in ("python", "rust")
        }
        original = "- [ ] **R7.1** Linux\n- [ ] **R7.2** macOS\n| Linux | — |\n"
        with TemporaryDirectory() as tmp, patch.object(bench.platform, "system", return_value="Linux"):
            path = bench.Path(tmp) / "plan.md"
            path.write_text(original, encoding="utf-8")
            for key, bad in (("process_peak_bytes", None), ("events_sha256", "bad"), ("system", "Windows"),
                             ("records", 0), ("binxml_scalars", "python"), ("extension_loaded", False)):
                with patch.dict(reports["rust"], {key: bad}), self.assertRaises(ValueError):
                    bench.update_plan(reports, 5, path)
                self.assertEqual(path.read_text(encoding="utf-8"), original)
            with patch.dict(reports["rust"]["stages"]["keywords"], native_keywords=False):
                with self.assertRaisesRegex(ValueError, "native_keywords"):
                    bench.update_plan(reports, 5, path)
                self.assertEqual(path.read_text(encoding="utf-8"), original)
            bench.update_plan(reports, 5, path)
            updated = path.read_text(encoding="utf-8")
            self.assertIn("- [x] **R7.1** Linux\n- [ ] **R7.2** macOS", updated)
            self.assertIn("| 5 | 3.00 | 3.00 | 1.00 | 1.00 |", updated)
            bench.update_plan(reports, 5, path)
            self.assertEqual(path.read_text(encoding="utf-8"), updated)
            path.write_text(original * 2, encoding="utf-8")
            with self.assertRaises(ValueError):
                bench.update_plan(reports, 5, path)
            self.assertEqual(path.read_text(encoding="utf-8"), original * 2)
