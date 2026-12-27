from contextlib import closing
from pathlib import Path

from analizator.casedb import CaseDB
from analizator.interrupted_scan import history, page, remember
from analizator.scan_live import ReviewableHit
from analizator.scan_resume import Checkpoint


def test_interrupted_previews_do_not_duplicate_or_delete_saved_results(tmp_path: Path):
    with closing(CaseDB(str(tmp_path / "case.db"))) as case:
        job = Checkpoint(case._db, "scan:key")
        job.stage(ReviewableHit("module", "hit", "/saved", None, {"severity": "info"}, (), "a" * 32))
        job.publish({"done": ["one"]})

    def hit(path, key, severity):
        return {"severity": severity, "kind": "hit", "path": path, "summary": "",
                "module": "module", "review_key": key * 32, "detail": "{}"}

    assert remember(tmp_path, "one", [hit("/saved", "a", "info"), hit("/new", "b", "info"),
                                      hit("/alert", "c", "critical")]) == 2
    assert remember(tmp_path, "two", [hit("/another", "d", "info")]) == 1
    assert len(history(tmp_path)) == 2
    alert_run, *_ = history(tmp_path, alerts=True)[0]
    assert [r["path"] for r in page(tmp_path, alert_run, alerts=True)] == ["/alert"]
    assert {r["path"] for r in page(tmp_path, alert_run)} == {"/new", "/alert"}
    with closing(CaseDB(str(tmp_path / "case.db"))) as case:
        assert case._db.execute("SELECT source_path FROM artifacts").fetchone()[0] == "/saved"
        assert Checkpoint(case._db, "scan:key").state == {"done": ["one"]}
