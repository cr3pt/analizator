"""Cross-check native selections against the public python-evtx fixture in tests/data."""
import gzip
import hashlib
from importlib.util import find_spec
from pathlib import Path
from typing import Any
from unittest import TestCase, skipUnless
from xml.etree import ElementTree

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import Pack
from scripts.check_evtx_public import selections

SAMPLE = Path(__file__).parent / "data" / "evtx" / "security.evtx.gz"
SHA256 = "5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d"

# SHA-256 of numerically sorted live EventRecordIDs, retaining duplicates.
# Verify with python-evtx==0.8.1 via test_reference_xml below.
LIVE_DIGESTS: dict[int | None, str] = {
    None: "76be2f05185702d76b55454f86aad6fdf15f1123944e7e4abe0721d81f45386e",
    0: "27d4a5327aa834acb109eee78622bb58f213d4fff49c22f0df4d56c50cc57785",
    5: "e4a0d32f66ba02c6343b2ecea7592f26c57ef6d7f8d43477d8c40e7beb2ae048",
    10: hashlib.sha256(b"").hexdigest(),
}


def digest(ids: list[int]) -> str:
    return hashlib.sha256(",".join(map(str, sorted(ids))).encode("ascii")).hexdigest()


class PublicLogons(TestCase):
    @skipUnless(find_spec("Evtx"), "optional reference decoder python-evtx")
    def test_reference_xml(self) -> None:
        from importlib import import_module

        data = gzip.decompress(SAMPLE.read_bytes())
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHA256)
        ids: dict[int | None, list[int]] = {kind: [] for kind in LIVE_DIGESTS}
        for chunk in import_module("Evtx.Evtx").FileHeader(data, 0).chunks():
            for record in chunk.records():
                root = ElementTree.fromstring(record.xml())
                if root.findtext("./{*}System/{*}EventID") != "4624":
                    continue
                rid = int(root.findtext("./{*}System/{*}EventRecordID") or "")
                ids[None].append(rid)
                fields = {d.get("Name"): d.text for d in root.findall("./{*}EventData/{*}Data")}
                if fields["TargetUserName"] == "SYSTEM":
                    for kind in (0, 5, 10):
                        if fields["LogonType"] == str(kind):
                            ids[kind].append(rid)
        self.assertEqual({k: digest(v) for k, v in ids.items()}, LIVE_DIGESTS)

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
                    active = [h["record_id"] for h in hits if not h["recovered"]]
                    self.assertEqual(digest(active), LIVE_DIGESTS[kind])
                    self.assertCountEqual(
                        [(h["artifact_id"], h["record_id"], h["recovered"]) for h in hits],
                        expected,
                    )
                    self.assertEqual(len({h["key"] for h in hits}), count)
