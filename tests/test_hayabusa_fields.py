import base64
import json
import tempfile
from pathlib import Path
from unittest import TestCase

from analizator.artifacts.evtx_binxml import Node
from analizator.artifacts.evtx_file import to_event
from analizator.detect.evtx_rules import Pack, load
from analizator.detect.hayabusa_fields import render
from analizator.gui.logon_model import source_refs, source_rows
from tests.test_windows_rule_compatibility import row, sigma


class HayabusaFields(TestCase):
    def test_windash_option_prefixes(self):
        # Hayabusa matchers/tests.rs and the default windash_characters.txt.
        for mods, pattern, command, expected in [
            ("contains", " /accepteula", "tool /c app -accepteula", True),
            ("contains", "-a -b -c -d -e -f", "tool /a –b —c ―d -e /f", True),
            ("contains", " -param-name", "tool /param-name", True),
            ("contains", " -param-name", "tool /param/name", False),
            ("contains", " -?", "tool /f", False),
            ("startswith", "tool -", "tool /f", False),
            ("endswith", " -f?", "tool /fx", True),
            ("contains|cased", " -Foo", "tool /foo", False),
            ("contains|cased", " -Foo", "tool /Foo", True),
            ("contains|all", ["–addstore", "—test-test"], "tool /test-test -addstore", True),
            ("contains|all", ["–addstore", "—test-test"], "tool /test/test -addstore", False),
            ("", "tool -Ö", "tool /ö", True),
            ("", "tool -Ö", "tool /ö extra", False),
        ]:
            with self.subTest(pattern=pattern, command=command):
                pack = Pack()
                key = "CommandLine|windash" + ("|" + mods if mods else "")
                pack.add({"title": "options", "ruletype": "Hayabusa",
                          "detection": {"s": {key: pattern}}}, "options")
                self.assertFalse(pack.skipped)
                self.assertEqual(len(list(pack.match([row(1, CommandLine=command)]))), int(expected))

    def test_windash_sigma_unchanged(self):
        pack = Pack()
        sigma(pack, "sigma", {"CommandLine|contains|windash": " -flag"})
        self.assertFalse(pack.skipped)
        hits = list(pack.match([row(1, CommandLine="tool /flag"), row(2, CommandLine="tool -flag")]))
        self.assertEqual([h.data["artifact_id"] for h in hits], [2])

    def test_gateway_alias_and_details(self):
        pack = Pack()
        pack.add({"title": "test", "ruletype": "Hayabusa", "details": "%RdsGtwUsername% %RdsGtwErrorCode%",
                  "detection": {"selection": {"RdsGtwErrorCode": 0}}}, "test")
        root = Node("Event", children=[Node("System", children=[Node("EventID", children=[302])]),
                                       Node("UserData", children=[
                                           Node("Other", children=[Node("ErrorCode", children=["8"])]),
                                           Node("EventInfo", children=[Node("ErrorCode", children=["0"]),
                                                                       Node("Username", children=["user"])])])])
        hit, = pack.match([dict(row(1), data=to_event(root))])
        self.assertEqual(hit.data["details"], "user 0")
        root.children[1].children[1].name = "WrongBranch"
        self.assertFalse(list(pack.match([dict(row(1), data=to_event(root))])))

    def test_no_implicit_multi_selection(self):
        pack = Pack()
        pack.add({"title": "test", "ruletype": "Hayabusa",
                  "detection": {"a": {"EventID": 1}, "b": {"EventID": 2}}}, "two")
        pack.add({"title": "test", "detection": {"a": {"EventID": 1}}}, "sigma")
        self.assertEqual(set(pack.skipped), {"two", "sigma"})

    def test_channel(self):
        pack = Pack()
        for kind in ("Hayabusa", "Sigma"):
            pack.add({"title": kind, "ruletype": kind, "logsource": {"service": "security"},
                      "detection": {"s": {"Channel": "OAlerts", "EventID": 300}, "condition": "s"}}, kind)
        event = row(1, 300)
        event["data"]["channel"] = "OAlerts"
        self.assertEqual([a.data["title"] for a in pack.match([event, row(2, 300)])], ["Hayabusa"])

    def test_indexed_details(self):
        self.assertEqual(render("%Data[1]% %Data[3]% %Data[2]%", {"Data": ["%Data[2]%", "text"]}),
                         "%Data[2]% n/a text")

    def test_alias_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "config", "eventkey_alias.txt")
            path.parent.mkdir()
            path.write_text("Alias,EventKey\nMyKey,Event.EventData.Name\n")
            pack = load(temp)
            sigma(pack, "test", {"MyKey": "x"})
            self.assertEqual(len(list(pack.match([row(1, Name="x")]))), 1)
            path.write_text("EventID,Event.EventData.Name\n")
            with self.assertRaises(ValueError):
                load(temp)

    def test_source_rows(self):
        rows = [{"id": n, "module": "windows.evtx", "kind": "evtx_event"} for n in range(1, 5)]
        selected = {"kind": "evtx_rule_match", "detail": json.dumps({"artifact_ids": [2, 1, 2, 3], "artifact_id": 3})}
        self.assertEqual([r["id"] for r in source_rows(source_refs(selected), rows)], [2, 1, 3])
        selected["detail"] = json.dumps({"first_artifact_id": 1, "artifact_id": 3})
        self.assertEqual([r["id"] for r in source_rows(source_refs(selected), rows)], [1, 3])

    def test_bounded_count_sources(self):
        pack = Pack()
        sigma(pack, "burst", {"EventID": 4625}, "s | count() by IpAddress >= 130", timeframe="5m")
        hit, = pack.match([row(n) for n in range(1, 131)])
        self.assertEqual(hit.data["artifact_ids"], [*range(1, 128), 130])
        self.assertEqual(hit.data["omitted_artifact_ids"], 2)
        self.assertEqual(hit.data["count"], 130)


class HayabusaConditions(TestCase):
    def test_encoding_fallback(self):
        # Hayabusa MatchPlan declines these chains. The wildcard path uses the original text.
        rows = [row(1, Payload="prefix Alpha beta"), row(2, Payload="alpha"),
                row(3, Payload="QWxwaGE= YmV0YQ=="), row(4, Payload=["ALPHA", "Beta"])]
        for encoding in ("base64", "base64offset"):
            for mods, value, expected in [
                (f"{encoding}|contains|cased", "Alpha", [1]),
                (f"cased|contains|{encoding}", "Al?ha", [1]),
                (f"contains|{encoding}|all", ["Alpha", "beta"], [1, 4]),
                (f"{encoding}|contains|all|neq", ["Alpha", "beta"], [2, 3]),
            ]:
                with self.subTest(mods=mods):
                    pack = Pack()
                    pack.add({"title": mods, "ruletype": "Hayabusa",
                              "detection": {"s": {"Payload|" + mods: value}}}, mods)
                    self.assertFalse(pack.skipped)
                    self.assertEqual([h.data["artifact_id"] for h in pack.match(rows)], expected)

    def test_negated_lists(self):
        rows = [row(1, Data="curabc"), row(2, Data="curity"), row(3, Data=["cur", "ity"]), row(4)]
        for key, expected in [("Data|neq", [1, 2, 4]), ("Data|contains|neq", [4]),
                              ("Data|contains|all|neq", [1, 4]), ("Data|neq|neq", [1, 2, 4])]:
            with self.subTest(key=key):
                pack = Pack()
                pack.add({"title": key, "ruletype": "Hayabusa",
                          "detection": {"s": {key: ["cur", "ity"]}}}, key)
                self.assertFalse(pack.skipped)
                self.assertEqual([h.data["artifact_id"] for h in pack.match(rows)], expected)

    def test_excess_encoding_modifiers(self):
        pack = Pack()
        pack.add({"title": "bad", "ruletype": "Hayabusa",
                  "detection": {"s": {"Payload|utf16|base64|contains|cased": "Alpha"}}}, "bad")
        self.assertIn("bad", pack.skipped)

    def test_base64_contains(self):
        # Hayabusa matchers/tests.rs uses unpadded payloads, including UTF-16LE with BOM.
        for mods, payload in [
            ("base64|contains", "aHR0cDovLw"),
            ("contains|base64", "aHR0cDovLw"),
            ("utf16|base64|contains", "//5oAHQAdABwADoALwAvAA"),
            ("base64|utf16|contains", "//5oAHQAdABwADoALwAvAA"),
        ]:
            with self.subTest(mods=mods):
                pack = Pack()
                pack.add({"title": mods, "ruletype": "Hayabusa",
                          "detection": {"s": {"Payload|" + mods: ["http://"]}}}, mods)
                self.assertFalse(pack.skipped)
                rows = [row(i, Payload=v) for i, v in enumerate(
                    [payload, "prefix" + payload + "==", payload.swapcase(), payload[:-1], "http://"], 1)]
                self.assertEqual([h.data["artifact_id"] for h in pack.match(rows)], [1, 2, 3])
        pack = Pack()
        sigma(pack, "sigma", {"Payload|base64|contains": "http://"})
        hits = pack.match([row(1, Payload="aHR0cDovLw"), row(2, Payload="aHR0cDovLw==")])
        self.assertEqual([h.data["artifact_id"] for h in hits], [2])

    def test_base64offset_byte_orders(self):
        text = "Łódź📎"
        rows = []
        for codec in ("utf-16-le", "utf-16-be", "utf-8"):
            for n in range(3):
                raw = b"x" * n + text.encode(codec) + b"yz"
                rows.append(row(len(rows) + 1, Payload=base64.b64encode(raw).decode("ascii")))
        for mods, expected in [
            ("utf16|base64offset|contains", [1, 2, 3, 4, 5, 6]),
            ("contains|base64offset|utf16", [1, 2, 3, 4, 5, 6]),
            ("utf16le|base64offset|contains", [1, 2, 3]),
            ("wide|contains|base64offset", [1, 2, 3]),
            ("base64offset|utf16be|contains", [4, 5, 6]),
            ("contains|base64offset", [7, 8, 9]),
        ]:
            with self.subTest(mods=mods):
                pack = Pack()
                pack.add({"title": mods, "ruletype": "Hayabusa",
                          "detection": {"s": {"Payload|" + mods: text}}}, mods)
                self.assertFalse(pack.skipped)
                self.assertEqual([h.data["artifact_id"] for h in pack.match(rows)], expected)

    def test_exists_empty_and_absent(self):
        def event(i, present):
            system = [Node("EventID", children=[1])]
            if present:
                system.extend([Node("Channel"), Node("Computer"), Node("Provider", attrs={"Name": ""})])
            data = [Node("Data", attrs={"Name": "Note"})] if present else []
            root = Node("Event", children=[Node("System", children=system), Node("EventData", children=data)])
            return dict(row(i), data=json.loads(json.dumps(to_event(root))))

        rows = [event(1, True), event(2, False)]
        for field in ("Channel", "ComputerName", "ProviderName", "CustomChannel", "Note", "CustomNote"):
            for suffix, value, expected in [("|exists", True, [1]), ("|exists", "FALSE", [2]),
                                            ("|exists|neq", False, [1]), ("", None, [2]),
                                            ("", [None, "other"], [2]), ("", {"value": None}, [2])]:
                with self.subTest(field=field, suffix=suffix, value=value):
                    pack = Pack()
                    pack.aliases.update(CustomChannel="Event.System.Channel", CustomNote="Event.EventData.Note")
                    pack.add({"title": "presence", "ruletype": "Hayabusa",
                              "detection": {"s": {field + suffix: value}}}, "presence")
                    self.assertFalse(pack.skipped)
                    self.assertEqual([h.data["artifact_id"] for h in pack.match(rows)], expected)

    def test_exists_values_and_sigma_isolation(self):
        pack = Pack()
        pack.add({"title": "native", "ruletype": "Hayabusa",
                  "detection": {"s": {"Note|exists": True}}}, "native")
        sigma(pack, "sigma", {"Note|exists": True})
        rows = [row(i, Note=v) for i, v in enumerate(["", 0, False, None], 1)]
        rows.append(row(5))
        self.assertCountEqual([(h.data["title"], h.data["artifact_id"]) for h in pack.match(rows)],
                              [("native", 1), ("native", 2), ("native", 3), ("sigma", 2), ("sigma", 3)])

    def test_legacy_empty_system_defaults(self):
        pack = Pack()
        pack.add({"title": "absent", "ruletype": "Hayabusa",
                  "detection": {"s": {"Channel|exists": False, "SecurityUserID": None}}}, "absent")
        legacy = row(1)
        legacy["data"].update(channel="", user_sid="")
        self.assertEqual(len(list(pack.match([legacy]))), 1)
        legacy["data"]["tau_system"] = {"Security_attributes.UserID": ""}
        self.assertFalse(list(pack.match([legacy])))

    def test_invalid_exists(self):
        for value in ("yes", 1, None):
            pack = Pack()
            pack.add({"title": "bad", "ruletype": "Hayabusa",
                      "detection": {"s": {"Note|exists": value}}}, "bad")
            self.assertIn("bad", pack.skipped)

    def test_unsigned_comparisons(self):
        # Hayabusa numeric.rs uses usize for both operands on 64-bit targets.
        n = 2**53
        values = [str(n - 1), str(n), str(n + 1), str(2**64 - 1), str(2**64),
                  "-1", "1.5", "+0001", " 1", "０", "9" * 5000, None]
        for op, expected in [("gt", [3, 4]), ("gte", [2, 3, 4]), ("lt", [1, 8]), ("lte", [1, 2, 8])]:
            with self.subTest(op=op):
                pack = Pack()
                pack.add({"title": op, "ruletype": "Hayabusa",
                          "detection": {"s": {"Number|" + op: n}}}, op)
                self.assertFalse(pack.skipped)
                hits = pack.match([row(i, Number=v) for i, v in enumerate(values, 1)])
                self.assertEqual([h.data["artifact_id"] for h in hits], expected)

    def test_invalid_unsigned_thresholds(self):
        for value in [-1, 1.5, True, None, " 1", "1e2", str(2**64), ["1", "-2"]]:
            with self.subTest(value=value):
                pack = Pack()
                pack.add({"title": "test", "ruletype": "Hayabusa",
                          "detection": {"s": {"Number|gte": value}}}, "test")
                self.assertIn("test", pack.skipped)

    def test_numeric_lists_negation_and_sigma(self):
        for key, threshold, expected in [
            ("Number|gt|all", [1, 3], [3]),
            ("Number|gt", [1, 3], [2, 3]),
            ("Number|gt|neq", 1, [1, 4, 5]),
            ("Number|lte", "+0002", [1, 2]),
        ]:
            pack = Pack()
            pack.add({"title": key, "ruletype": "Hayabusa", "detection": {"s": {key: threshold}}}, key)
            self.assertFalse(pack.skipped)
            hits = pack.match([row(1, Number="1"), row(2, Number="2"), row(3, Number=["bad", "4"]),
                               row(4, Number="2.5"), row(5)])
            self.assertEqual([h.data["artifact_id"] for h in hits], expected)
        pack = Pack()
        sigma(pack, "sigma", {"Number|gt": -1.5})
        self.assertEqual(len(list(pack.match([row(1, Number="-1.25")]))), 1)

    def test_negate_after_comparison(self):
        for key, value in [("Channel|neq", "sec*"), ("Channel|re|i|neq", "^SEC"),
                           ("EventID|gt|neq", 4624), ("Channel|contains|neq", "CUR"),
                           ("IpAddress|cidr|neq", "192.0.2.0/24"),
                           ("Channel|fieldref|contains|neq", "Part")]:
            with self.subTest(key=key):
                pack = Pack()
                sigma(pack, "test", {key: value})
                self.assertFalse(pack.skipped)
                self.assertFalse(list(pack.match([row(1, ip="192.0.2.1", Part="cur")])))
                event = row(2, 4624)
                event["data"]["channel"] = "System"
                self.assertEqual(len(list(pack.match([event]))), 1)

    def test_min_length_bytes(self):
        pack = Pack()
        pack.add({"title": "length", "ruletype": "Hayabusa",
                  "detection": {"s": {"CommandLine": {"min_length": 4}}}}, "length")
        hits = list(pack.match([row(1), row(2, CommandLine="aą"), row(3, CommandLine=["x", "łó"])]))
        self.assertEqual([hit.data["artifact_id"] for hit in hits], [3])

    def test_reject_ambiguous_conditions(self):
        for key, value in [("A|neq", ["a", "b"]), ("|neq", "a"), ("A|neq|neq", "a"),
                           ("A", {"min_length": True}), ("A", {"min_length": -1})]:
            pack = Pack()
            sigma(pack, "bad", {key: value})
            self.assertIn("bad", pack.skipped)


class HayabusaPatternFiles(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "config" / "regex"
        self.folder.mkdir(parents=True)
        self.allow = self.folder / "allowed.txt"
        self.allow.write_text("^safe$\n", encoding="utf-8")
        (self.folder / "detect.txt").write_text(".*(?i)agent.*\n^safe$\n", encoding="utf-8")

    def pack(self, field):
        doc = {"title": "test", "ruletype": "Hayabusa",
               "detection": {"s": {"EventID": 4625, "CommandLine": field}}}
        (self.root / "rule.json").write_text(json.dumps(doc))
        return load(str(self.root))

    def test_combined_and_list_digest(self):
        spec = {"regexes": "./rules/config/regex/detect.txt", "allowlist": "config/regex/allowed.txt",
                "min_length": 4}
        pack = self.pack(spec)
        self.assertFalse(pack.skipped)
        events = [row(1, CommandLine="safe"), row(2, CommandLine="aGENT"), row(3), row(4, CommandLine="other")]
        self.assertEqual([x.data["artifact_id"] for x in pack.match(events)], [2])
        self.allow.write_text("^aGENT$\n")
        updated = self.pack(spec)
        self.assertNotEqual(pack.fingerprints, updated.fingerprints)
        self.assertEqual([x.data["artifact_id"] for x in updated.match(events)], [1])
        self.assertEqual([x.data["artifact_id"] for x in pack.match(events)], [2])

    def test_allowlist_missing_and_multiple_values(self):
        pack = self.pack([{"allowlist": "config/regex/allowed.txt"}])
        events = [row(1), row(2, CommandLine=["x", "safe"]), row(3, CommandLine="other")]
        self.assertEqual([x.data["artifact_id"] for x in pack.match(events)], [1, 3])

    def test_skip_invalid_dependencies(self):
        for path in ("../allowed.txt", "/etc/passwd", "config/regex/../allowed.txt", "config/regex/missing.txt"):
            self.assertTrue(self.pack({"allowlist": path}).skipped)
        for text in ("", "[", "x" * 4097):
            self.allow.write_text(text)
            self.assertTrue(self.pack({"regexes": "config/regex/allowed.txt"}).skipped)
        self.allow.unlink()
        self.allow.symlink_to(self.folder / "detect.txt")
        self.assertTrue(self.pack({"allowlist": "config/regex/allowed.txt"}).skipped)


class HayabusaReferences(TestCase):
    def test_exact_and_partial_references(self):
        pack = Pack()
        for mod in ("equalsfield", "fieldref", "fieldref|neq", "endswithfield", "fieldref|contains",
                    "fieldref|startswith", "fieldref|endswith"):
            pack.add({"title": mod, "ruletype": "Hayabusa",
                      "detection": {"s": [{"Channel|" + mod: "ComputerName"}]}}, mod)
        sigma(pack, "sigma", {"Channel|fieldref": "ComputerName"})
        self.assertFalse(pack.skipped)

        def titles(computer, channel="Security"):
            event = row(1)
            event["data"].update(computer=computer, channel=channel)
            return {hit.data["title"] for hit in pack.match([event])}

        partial = {"endswithfield", "fieldref|contains", "fieldref|startswith", "fieldref|endswith"}
        self.assertEqual(titles("Security"), partial | {"fieldref", "equalsfield", "sigma"})
        self.assertEqual(titles("SECURITY"), partial | {"fieldref|neq", "sigma"})
        self.assertEqual(titles(None), {"fieldref|neq"})
        self.assertEqual(titles("SS", "ß"), {"fieldref|neq", "sigma"})

    def test_eventdata_alias_is_native_and_path_specific(self):
        pack = Pack()
        for key in ("EventData", "EventData|neq"):
            pack.add({"title": key, "ruletype": "Hayabusa", "details": "%EventData[2]%",
                      "detection": {"s": {key: "Y"}}}, key)
        sigma(pack, "sigma", {"EventData": "Y"})
        root = Node("Event", children=[Node("System", children=[Node("EventID", children=[4103])]),
                                       Node("EventData", children=[Node("Data", children=["X"]),
                                                                   Node("Data", children=["Y"])])])
        hit, = pack.match([dict(row(1), data=to_event(root))])
        self.assertEqual((hit.data["title"], hit.data["details"]), ("EventData", "Y"))
        root.children[1].name = "UserData"
        other, = pack.match([dict(row(2), data=to_event(root))])
        self.assertEqual((other.data["title"], other.data["details"]), ("EventData|neq", "n/a"))
        self.assertEqual({h.data["title"] for h in pack.match([row(3, EventData="Y")])},
                         {"sigma", "EventData|neq"})
