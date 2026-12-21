"""Cross-check native selections and ordered correlations against the public python-evtx fixture in tests/data."""
import gzip
import hashlib
import json
from importlib.util import find_spec
from pathlib import Path
from typing import Any
from unittest import TestCase, skipUnless
from xml.etree import ElementTree

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import Pack
from analizator.detect.logons import correlate
from analizator.gui.logon_model import Paths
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


STATION_LOGONS = [(755, "2", "WIN-03DLIIOFRRA", "fsir"), (756, "2", "WIN-03DLIIOFRRA", "fsir")]

# (count, SHA-256 of sorted login:privilege record pairs), by window in seconds.
PAIR_RESULTS = {
    1: (147, "0333fa32dc4fc42d7681c9eb91b6fb0875e86ce389d07c6e50d0aa2840787f53"),
    5: (253, "97a6152593e7834d0cc9afff300a685e4f05c56a3e0da7edcff06092704a0acd"),
}


def pair_result(pairs: list[tuple[int, int]]) -> tuple[int, str]:
    text = ",".join(f"{a}:{b}" for a, b in sorted(pairs))
    return len(pairs), hashlib.sha256(text.encode("ascii")).hexdigest()


def digest(ids: list[int]) -> str:
    return hashlib.sha256(",".join(map(str, sorted(ids))).encode("ascii")).hexdigest()


class PublicLogons(TestCase):
    @skipUnless(find_spec("Evtx"), "optional reference decoder python-evtx")
    def test_reference_xml(self) -> None:
        from importlib import import_module

        data = gzip.decompress(SAMPLE.read_bytes())
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHA256)
        ids: dict[int | None, list[int]] = {kind: [] for kind in LIVE_DIGESTS}
        filetime = import_module("Evtx.Nodes").FiletimeTypeNode
        events = []
        workstation_only = []
        for chunk in import_module("Evtx.Evtx").FileHeader(data, 0).chunks():
            for record in chunk.records():
                root = ElementTree.fromstring(record.xml())
                eid = root.findtext("./{*}System/{*}EventID")
                if eid not in ("4624", "4672"):
                    continue
                rid = int(root.findtext("./{*}System/{*}EventRecordID") or "")
                fields = {d.get("Name"): d.text for d in root.findall("./{*}EventData/{*}Data")}
                # These templates have one FILETIME. Avoid rounding via datetime or XML.
                stamp, = (v.unpack_qword(0) for v in record.root().substitutions() if isinstance(v, filetime))
                prefix = "Target" if eid == "4624" else "Subject"
                group = (root.findtext("./{*}System/{*}Computer"), fields[prefix + "UserName"],
                         fields[prefix + "LogonId"])
                events.append((stamp, rid, eid, group))
                if eid != "4624":
                    continue
                ids[None].append(rid)
                if fields["IpAddress"] == "-" and fields.get("WorkstationName") not in (None, "", "-"):
                    workstation_only.append((rid, fields["LogonType"], fields["WorkstationName"], fields["TargetUserName"]))
                if fields["TargetUserName"] == "SYSTEM":
                    for kind in (0, 5, 10):
                        if fields["LogonType"] == str(kind):
                            ids[kind].append(rid)
        self.assertEqual({k: digest(v) for k, v in ids.items()}, LIVE_DIGESTS)

        self.assertEqual(workstation_only, STATION_LOGONS)

        # Exhaustive reference join, independent of the scanner's sliding window.
        for seconds, expected in PAIR_RESULTS.items():
            pairs = []
            for ts, end, kind_id, key in events:
                if kind_id != "4672":
                    continue
                earlier = [(t, n) for t, n, k, g in events if k == "4624" and g == key
                           and 0 < ts - t <= seconds * 10_000_000]
                if earlier:
                    pairs.append((max(earlier)[1], end))
            self.assertEqual(pair_result(pairs), expected)

    def native_rows(self) -> list[dict[str, Any]]:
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
        return rows

    def test_live_network_graph_scope(self) -> None:
        # JPCERTCC/LogonTracer 638c1a4, logontracer.py:4440-4510 accepts a
        # workstation instead of an IP. Check this fixture's subset of that path.
        rows = [r for r in self.native_rows() if not r["data"]["recovered"]]
        rows.sort(key=lambda r: r["timestamp_ns"])
        paths = Paths()
        workstation_only = []
        network = []
        for row in rows:
            d = row["data"]
            if d["event_id"] != 4624:
                continue
            fields = d["fields"]
            if fields["LogonType"] in ("3", "10"):
                network.append(fields["IpAddress"])
            station = fields.get("WorkstationName")
            if fields["IpAddress"] == "-" and station not in (None, "", "-"):
                workstation_only.append((d["record_id"], fields["LogonType"], station, fields["TargetUserName"]))
            paths.add({"module": "windows.evtx", "kind": "evtx_event",
                       "ts_ns": row["timestamp_ns"], "detail": json.dumps(d)})
        self.assertEqual(workstation_only, STATION_LOGONS)
        self.assertEqual(network, ["-"] * 39)
        self.assertEqual(paths.skipped, 583)
        self.assertFalse(paths.routes)
        self.assertFalse(correlate(rows).edges)

    def test_live_ordered_aliases(self) -> None:
        rows = [r for r in self.native_rows() if not r["data"]["recovered"]]
        rows.sort(key=lambda r: (r["timestamp_ns"], r["data"]["record_id"]))
        records = {r["id"]: r["data"]["record_id"] for r in rows}
        for seconds, expected in PAIR_RESULTS.items():
            with self.subTest(seconds=seconds):
                pack = Pack()
                for name, eid in (("login", 4624), ("privileges", 4672)):
                    pack.add({"title": name, "name": name, "detection": {
                        "s": {"EventID": eid}, "condition": "s"}}, name)
                pack.add({"title": "pair", "correlation": {
                    "type": "temporal_ordered", "rules": ["login", "privileges"],
                    "timespan": f"{seconds}s", "group-by": ["Computer", "account", "session"],
                    "aliases": {"account": {"login": "TargetUserName", "privileges": "SubjectUserName"},
                                "session": {"login": "TargetLogonId", "privileges": "SubjectLogonId"}},
                }}, "pair")
                pairs = []
                for hit in pack.match(rows):
                    first, last = hit.data["artifact_ids"]
                    self.assertEqual(last, hit.data["artifact_id"])
                    pairs.append((records[first], records[last]))
                self.assertFalse(pack.skipped)
                self.assertEqual(pair_result(pairs), expected)

    def test_native_formats_preserve_recovered_records(self) -> None:
        rows = self.native_rows()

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
