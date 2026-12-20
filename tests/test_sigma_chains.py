from unittest import TestCase

from analizator.detect.evtx_rules import Pack
from tests.test_windows_rule_compatibility import row, sigma


def add(pack, name, refs, kind="event_count", *, groups=("User",), generate=False, **condition):
    spec = {"rules": refs, "type": kind, "timespan": "10m", "group-by": list(groups), "generate": generate}
    if not kind.startswith("temporal"):
        spec["condition"] = condition or {"gte": 1}
    pack.add({"title": name, "name": name, "id": name + "-id", "correlation": spec}, name)


def logins(generate=False, threshold=2):
    pack = Pack()
    add(pack, "chain", ["burst-id", "ok"], "temporal_ordered", generate=generate)
    add(pack, "burst", ["failed"], generate=generate, gte=threshold)
    sigma(pack, "ok", {"EventID": [528, 4624]})
    sigma(pack, "failed", {"EventID": [529, 4625]})
    return pack


class SigmaChains(TestCase):
    def test_logins_forward_refs_and_generate(self):
        rows = [row(i, User="a") for i in range(1, 11)]
        rows += [row(11, 4624, User="b"), row(610, 4624, User="a"), row(611, 4624, User="a")]
        for generate in (True, False):
            pack = logins(generate, 10)
            for _ in range(2):
                hits = [h.data for h in pack.match(rows)]
                self.assertFalse(pack.skipped)
                self.assertEqual(len(hits), 15 if generate else 1)
                chain, = [h for h in hits if h["title"] == "chain"]
                self.assertEqual(chain["artifact_ids"], [*range(1, 11), 610])
                self.assertEqual(chain["artifact_id"], 610)

    def test_equal_times_do_not_advance_order(self):
        rows = [row(1, User="a"), row(2, User="a"), row(3, 4624, User="a")]
        rows[-1]["timestamp_ns"] = rows[-2]["timestamp_ns"]
        self.assertFalse(list(logins().match(rows)))
        # A newer burst tied with success must not erase the earlier valid burst.
        rows.insert(2, row(4, User="a"))
        rows[-1]["timestamp_ns"] = rows[-2]["timestamp_ns"]
        hit, = logins().match(rows)
        self.assertEqual(hit.data["artifact_ids"], [1, 2, 3])

    def test_overlapping_evidence_and_recursive_identity(self):
        def scan(selection):
            pack = Pack()
            add(pack, "top", ["pair"], gte=2)
            add(pack, "pair", ["burst", "failed"], "temporal")
            add(pack, "burst", ["failed"], gte=2)
            sigma(pack, "failed", selection)
            hit, = pack.match([row(i, User="a") for i in range(1, 4)])
            self.assertEqual(hit.data["count"], 2)
            self.assertEqual(hit.data["artifact_ids"], [1, 2, 3])
            return hit.data["key"]

        self.assertNotEqual(scan({"EventID": 4625}), scan({"EventID": [4625, 529]}))

    def test_shared_child_and_distinct_groups(self):
        pack = Pack()
        add(pack, "different", ["child"], "value_count", groups=(), field="User", gte=2)
        add(pack, "all", ["child"], groups=(), gte=3)
        add(pack, "child", ["base"])
        sigma(pack, "base", {"EventID": 4625})
        hits = list(pack.match([row(1, User="a"), row(2, User="a"), row(3, User="b")]))
        self.assertEqual({h.data["title"]: h.data["count"] for h in hits}, {"different": 2, "all": 3})

    def test_cycles_and_invalid_references_are_isolated(self):
        pack = Pack()
        add(pack, "a", ["b", "base"], "temporal")
        add(pack, "b", ["a"])
        add(pack, "dependent", ["a"])
        add(pack, "self", ["self-id"])
        add(pack, "broken", ["missing"])
        add(pack, "invalid", ["broken"])
        add(pack, "valid", ["base"], generate=True)
        add(pack, "duplicate", ["valid", "valid-id"], "temporal")
        add(pack, "ungrouped", ["valid"], groups=("Computer",))
        sigma(pack, "base", {"EventID": 4625})
        hits = list(pack.match([row(1, User="a")]))
        self.assertEqual([h.data["title"] for h in hits], ["base", "valid"])
        self.assertEqual(set(pack.skipped), {"a", "b", "dependent", "self", "broken", "invalid",
                                             "duplicate", "ungrouped"})

    def test_evidence_limit(self):
        rows = [row(i, User="a") for i in range(1, 131)] + [row(131, 4624, User="a")]
        hit, = logins(threshold=130).match(rows)
        self.assertEqual(hit.data["artifact_ids"], [*range(1, 128), 131])
        self.assertTrue(hit.data["evidence_truncated"])

    def test_depth_limit(self):
        pack = Pack()
        sigma(pack, "base", {"EventID": 4625})
        for i in range(1, 35):
            add(pack, str(i), [str(i - 1) if i > 1 else "base"])
        hit, = pack.match([row(1, User="a")])
        self.assertEqual(hit.data["title"], "32")
        self.assertEqual(set(pack.skipped), {"33", "34"})
