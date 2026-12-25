"""Network logon detections and supported Sigma transforms."""
from unittest import TestCase

from analizator.casedb import CaseDB
from analizator.commands_correlate import graph
from analizator.contracts.types import Artifact
from analizator.detect.logons import correlate
from analizator.detect.sigma_rule import Unsupported, compile_rule


def event(i, user="alice", host="srv", mode=3, ip="192.0.2.1", eid=4625, recovered=False):
    return {"id": i, "timestamp_ns": i * 10**9, "source_path": "Security.evtx",
            "data": {"event_id": eid, "record_id": i, "channel": "Security", "computer": host,
                     "recovered": recovered, "fields": {"TargetUserName": user, "IpAddress": ip,
                                                        "LogonType": mode, "TargetDomainName": "LAB"}}}


class TestLogons(TestCase):
    def test_order_and_reset(self):
        db = CaseDB(":memory:")
        self.addCleanup(db.close)
        for r in [event(4, eid=4624), event(1), event(3, eid=4624), event(2, ip="::ffff:192.0.2.1")]:
            db.add_artifact(Artifact("windows.evtx", "evtx_event", r["source_path"], r["timestamp_ns"], r["data"]))
        hits = correlate(db.iter_evtx(), 2, 2).alerts
        self.assertEqual([a.data["rule"] for a in hits], ["repeated_failures", "success_after_failures"])
        self.assertEqual(hits[-1].data["artifact_ids"], [2, 4, 3])
        self.assertEqual(hits[-1].data["severity"], "high")

    def test_distinct_accounts(self):
        rows = [event(1), event(2, "ALICE"), event(3, "bob"), event(4, "eve")]
        self.assertEqual(correlate(rows, 2, 3).alerts[0].attack, ("T1110.003",))
        self.assertFalse(correlate(rows, 1, 3).alerts)

    def test_separation_and_duplicates(self):
        rows = [event(1), event(1), event(2, mode=10), event(3, host="srv2"),
                event(4, ip="192.0.2.2"), event(5, recovered=True), event(6, ip="-"),
                event(7, ip="127.0.0.1"), event(8, mode=2), event(9, eid=4624)]
        result = correlate(rows, 30, 2)
        self.assertEqual(result.skipped, 5)
        self.assertFalse(result.alerts)

    def test_graph(self):
        report = graph(correlate([event(1, "<script>")]), False)
        self.assertIn("&lt;script&gt;", report)
        self.assertNotIn("<script>", report)
        self.assertIn("Uszkodzony", report)

    def test_long_series(self):
        rows = [event(i) for i in range(100)] + [event(101, eid=4624), event(500), event(501)]
        self.assertEqual(len(correlate(rows, 10, 2).alerts), 3)
        with self.assertRaises(ValueError):
            correlate([], 0, 1)

    def test_modifiers(self):
        def match(spec, value):
            return compile_rule({"detection": {"s": {spec: value}, "condition": "s"}}).match

        for network, addr in [("192.0.2.0/24", "192.0.2.15"), ("2001:db8::/32", "2001:db8::1")]:
            check = match("ip|cidr", network)
            self.assertTrue(check({"ip": addr}))
            self.assertFalse(check({"ip": "198.51.100.1"}))
            self.assertFalse(check({"ip": "-"}))
        check = match("x|base64|contains", "abc")
        self.assertTrue(check({"x": "prefix YWJj"}))
        self.assertFalse(check({"x": "ywjj"}))
        for spec in ("x|cidr", "x|cidr|contains", "x|base64|re"):
            with self.assertRaises(Unsupported):
                match(spec, "invalid")


def test_correlate_cli(tmp_path, capsys):
    import json

    from analizator.cli import main
    from analizator.commands import Case

    path = tmp_path / "logons.noindex"
    case = Case(str(path), "test", False)
    for i in range(1, 6):
        r = event(i)
        case.db.add_artifact(Artifact("windows.evtx", "evtx_event", r["source_path"], r["timestamp_ns"], r["data"]))
    incomplete = event(6, ip="-")
    case.db.add_artifact(Artifact("windows.evtx", "evtx_event", incomplete["source_path"],
                                  incomplete["timestamp_ns"], incomplete["data"]))
    case.close()
    argv = ["correlate", "--case", str(path), "--json"]
    report = tmp_path / "logons.html"
    assert main([*argv, "--out", str(report)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["stored"] == 1
    assert summary["unavailable_checks"] == {"network_identity_unavailable": 1}
    hit, = summary["findings"]
    assert "failure_threshold" in hit["basis"]["checked"]
    html = report.read_text(encoding="utf-8")
    assert "192.0.2.1" in html and "Liczba odmów osiągnęła próg" in html
    assert "Kompletność dzienników źródłowych" in html and "Dane niedostępne" in html
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["stored"] == 0
    audit = path / "audit.jsonl"
    audit.write_text("broken\n", encoding="utf-8")
    assert main([*argv, "--threshold", "3"]) == 3
    assert json.loads(capsys.readouterr().out)["stored"] == 0
    assert audit.read_text(encoding="utf-8") == "broken\n"
    db = CaseDB(str(path / "case.db"))
    assert len(db.artifacts("logon_alert")) == 1
    db.close()
