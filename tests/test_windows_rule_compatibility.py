import base64
import tempfile
from pathlib import Path
from unittest import TestCase

from analizator.detect.evtx_rules import Pack, load


def row(n, eid=4625, ip="client", **fields):
    return {"id": n, "source_path": "Security.evtx", "timestamp_ns": n * 1_000_000_000,
            "data": {"event_id": eid, "channel": "Security", "fields": {"IpAddress": ip, **fields}}}


def sigma(pack, name, selection, condition="s", **extra):
    pack.add({"title": name, "name": name, "tags": None,
              "detection": {"s": selection, "condition": condition, **extra}}, name)


def link(pack, kind, refs, **extra):
    pack.add({"title": kind, "correlation": {"type": kind, "rules": refs, "group-by": ["IpAddress"],
                                            "timespan": "5m", **extra}}, kind)


class Compatibility(TestCase):
    def test_tau_counts_and_grouping(self):
        pack = Pack()
        pack.add({"title": "batch", "kind": "evtx",
                  "filter": {"condition": "all(a) and of(b, 2)",
                             "a": [{"Event.System.EventID": 4625}, {"Event.EventData.N": ">=10"}],
                             "b": [{"Event.EventData.Name": x} for x in ["*x", "a*", "z*"]]},
                  "aggregate": {"fields": ["Event.EventData.IpAddress"], "count": "==2"}}, "tau")
        rows = [row(1, N=9, Name="ax"), row(2, N="10", Name="ax"), row(3, N=10, Name="a"),
                row(4, N=11, Name="ax", ip="other"), row(5, N=12, Name="ax")]
        hit, = pack.match(rows)
        self.assertEqual((hit.data["count"], hit.data["artifact_id"]), (2, 5))
        self.assertFalse(list(pack.match([*rows, row(6, N=15, Name="ax")])))

    def test_legacy_distinct(self):
        pack = Pack()
        sigma(pack, "distinct", {"EventID": 4625}, "s | count(User) by IpAddress > 1", timeframe="1m")
        rows = [row(0, User="a"), row(20, User="a"), row(40, ip="other", User="b"), row(80, User="b"),
                row(141, User="c")]
        hit, = pack.match(rows)
        self.assertEqual(hit.data["artifact_id"], 80)
        self.assertEqual(hit.data["first_artifact_id"], 20)

    def test_correlation_forward_refs(self):
        pack = Pack()
        link(pack, "event_count", ["base"], condition={"gte": 3})
        link(pack, "value_count", ["base"], condition={"field": "User", "gt": 1})
        sigma(pack, "base", {"EventID": 4625})
        rows = [row(1, User="a"), row(2, User="a"), row(3, User="b"), row(310, User="c")]
        for _ in range(2):
            self.assertEqual([(h.data["title"], h.data["count"]) for h in pack.match(rows)],
                             [("event_count", 3), ("value_count", 2)])

    def test_temporal(self):
        pack = Pack()
        link(pack, "temporal", ["failure", "success"])
        link(pack, "temporal_ordered", ["failure", "success"])
        sigma(pack, "failure", {"EventID": 4625})
        sigma(pack, "success", {"EventID": 4624})
        hits = list(pack.match([row(1, 4624), row(2), row(3, 4624, ip="other"), row(4, 4624), row(305)]))
        self.assertEqual([x.data["title"] for x in hits], ["temporal", "temporal", "temporal_ordered"])
        self.assertEqual(hits[-1].data["artifact_ids"], [2, 4])

    def test_invalid_ref(self):
        pack = Pack()
        link(pack, "event_count", ["missing"], condition={"gt": 0})
        pack.resolve()
        self.assertIn("event_count", pack.skipped)
        self.assertFalse(pack.counts)

    def test_field_and_numeric(self):
        pack = Pack()
        sigma(pack, "ref", {"Image|fieldref|endswith": "Name", "N|lt": 3})
        hits = list(pack.match([row(1, Image="a.exe", N=1), row(2, Image="Xa.exe", Name="A.EXE", N="2"),
                                row(3, Image="a.exe", Name="a.exe", N="3")]))
        self.assertEqual([x.data["artifact_id"] for x in hits], [2])

    def test_offsets(self):
        for codec, modifier in (("utf-8", ""), ("utf-16-le", "wide|"), ("utf-16-be", "utf16be|")):
            pack = Pack()
            sigma(pack, "offset", {"Text|" + modifier + "base64offset|contains": "hello"})
            events = [row(n, Text=base64.b64encode(bytes(n) + "hello".encode(codec) + b"ab").decode())
                      for n in range(3)]
            self.assertEqual(len(list(pack.match([*events, row(4, Text="hello")]))), 3)

    def test_expand(self):
        with tempfile.TemporaryDirectory() as root:
            rule = Path(root, "rule.yml")
            rule.write_text("title: sample\ndetection:\n  s:\n    Name|expand: '%hosts%'\n  condition: s\n")
            self.assertIn("hosts.txt", load(root).skipped["rule.yml#1"])
            folder = Path(root, "config", "expand")
            folder.mkdir(parents=True)
            (folder / "hosts.txt").write_text("one\ntwo\n")
            self.assertEqual(len(list(load(root).match([row(1, Name="two"), row(2, Name="three")]))), 1)

    def test_zircolite_predicates(self):
        pack = Pack()
        for name, expr in [("range", "N BETWEEN 2 AND 5 AND Name NOT LIKE '%x' AND Name NOT IN ('z')"),
                           ("regex", "Name REGEXP '^A' AND N >= 3 AND N < 5"),
                           ("fields", "Name = Other"), ("case", "Name = 'a' COLLATE BINARY"),
                           ("null", "Missing NOT IN ('a')")]:
            pack.add({"title": name, "rule": ["SELECT * FROM logs WHERE " + expr]}, name)
        self.assertFalse(pack.skipped)
        hits = list(pack.match([row(1, N="3", Name="A", Other="a")]))
        self.assertEqual([h.data["title"] for h in hits], ["range", "regex", "fields"])
