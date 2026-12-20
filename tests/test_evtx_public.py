"""Cross-check native selections against the public python-evtx fixture in tests/data."""
import gzip
import hashlib
from pathlib import Path
from typing import Any
from unittest import TestCase

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import Pack
from scripts.check_evtx_public import selections

SAMPLE = Path(__file__).parent / "data" / "evtx" / "security.evtx.gz"
SHA256 = "5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d"


class PublicLogons(TestCase):
    def test_native_formats_preserve_recovered_records(self) -> None:
        data = gzip.decompress(SAMPLE.read_bytes())
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHA256)
        errors: list[str] = []
        events = iter_file(lambda off, n: data[off:off + n], len(data), errors, "security.evtx")
        rows: list[dict[str, Any]] = [
            {"id": i, "data": e, "timestamp_ns": e["time_ns"], "source_path": "security.evtx"}
            for i, e in enumerate(events, 1)
        ]
        self.assertEqual(errors, [])
        self.assertEqual(len(rows), 2286)

        # Record numbers alone cannot distinguish these 11 recovered logons from live ones.
        logons = [(r["id"], r["data"]) for r in rows if r["data"]["event_id"] == 4624]
        live = {e["record_id"] for _, e in logons if not e["recovered"]}
        recovered = {e["record_id"] for _, e in logons if e["recovered"]}
        self.assertEqual((len(live), len(recovered)), (583, 11))
        self.assertLessEqual(recovered, live)

        for kind, count in [(None, 594), (0, 40), (5, 337), (10, 0)]:
            # Direct field comparison, independent of rule compilation and alias expansion.
            expected = [(i, e["record_id"], e["recovered"]) for i, e in logons
                        if kind is None or (e["fields"].get("TargetUserName") == "SYSTEM"
                                            and e["fields"].get("LogonType") == str(kind))]
            self.assertEqual(len(expected), count)
            for name, spec in selections(kind).items():
                with self.subTest(engine=name, logon_type=kind):
                    pack = Pack()
                    pack.add({"title": name, **spec}, name)
                    hits = [h.data for h in pack.match(rows)]
                    self.assertFalse(pack.skipped)
                    self.assertCountEqual(
                        [(h["artifact_id"], h["record_id"], h["recovered"]) for h in hits],
                        expected,
                    )
                    self.assertEqual(len({h["key"] for h in hits}), count)
