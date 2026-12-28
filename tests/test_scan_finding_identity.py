from contextlib import closing

from analizator.casedb import CaseDB
from analizator.contracts.types import Artifact
from analizator.scan_resume import Checkpoint


def test_repeated_finding_is_only_ignored_with_exact_source_attribution(tmp_path):
    file = str(tmp_path / "case.db")

    def hit(offset, scope=None):
        data = {"record_offset": offset, "source_inode": 3}
        if scope:
            data["scan_source"] = scope
        return Artifact("windows.evtx", "evtx_event", "/Security.evtx", 17, data)

    with closing(CaseDB(file)) as case:
        anonymous = case.add_artifact(hit(10))
        original = case.add_artifact(hit(10, "source-A"))
        existing_duplicate = case.add_artifact(hit(10, "source-A"))
        with case._db:
            case._db.execute("INSERT INTO notes(target_type,target,body,author,created_ns) VALUES "
                             "('artifact',?,'do not replace','tester',0)", (str(original),))
    for scope in ("source-A", "source-B", "source-A"):
        with closing(CaseDB(file)) as case:
            job = Checkpoint(case._db, "scan:key")
            job.identify_disk_findings(scope)
            job.stage(hit(10, scope))
            job.stage(hit(12, scope))  # distinguishable record at the same path and timestamp
            job.publish({"done": ["evtx"]})
    with closing(CaseDB(file)) as case:
        rows = list(case._db.execute("SELECT id FROM artifacts ORDER BY id"))
        assert [row[0] for row in rows] == [anonymous, original, existing_duplicate, 4, 5, 6]
        assert case._db.execute("SELECT target,body FROM notes").fetchone()[:] == (str(original), "do not replace")

def test_keep_identical_rows_without_reliable_occurrence_identity(tmp_path):
    with closing(CaseDB(str(tmp_path / "case.db"))) as case:
        source = "scope-1"
        job = Checkpoint(case._db, "scan:key")
        job.identify_disk_findings(source)
        findings = [
            Artifact("some.log", "same_message", "/app.log", 12, {"scan_source": source}),
            Artifact("windows.evtx", "evtx_event", "/a.evtx", 13, {"scan_source": source, "record_id": 1}),
            Artifact("detect.yara", "yara_match", "/a.zip", 14, {"scan_source": source, "rule": "r", "namespace": "n"}),
            Artifact("detect.clamav", "clamav_match", "/malware", 15, {"scan_source": source, "signature": "Eicar"}),
        ]
        for art in findings:
            job.stage(art)
            job.stage(art)
        job.publish({"done": ["scan"]})
        assert [row["kind"] for row in case.artifacts()] == [
            "same_message", "same_message", "evtx_event", "evtx_event", "yara_match", "clamav_match",
        ]


def test_review_on_repeated_preview_remains_draft_without_a_new_artifact(tmp_path, capsys):
    from argparse import Namespace

    from analizator.commands_case import cmd_apply_live_review
    from analizator.live_review import Review, list_reviews, save_review
    from analizator.scan_live import ReviewableHit

    directory = tmp_path / "case.noindex"
    directory.mkdir()
    with closing(CaseDB(str(directory / "case.db"))) as case:
        source = "scope-1"
        job = Checkpoint(case._db, "scan:key")
        job.identify_disk_findings(source)
        previews = [
            ReviewableHit("detect.signature", "disguised_executable_name", "/fake.doc.exe", 12,
                           {"scan_source": source}, (), key * 32)
            for key in ("a", "b")
        ]
        for art in previews:
            job.stage(art)
        job.publish({"done": ["scan"]})
    draft = Review("b" * 32, "/fake.doc.exe", "disguised_executable_name", "keep this", True, False, "tester")
    save_review(directory, draft)
    assert cmd_apply_live_review(Namespace(case=str(directory), examiner="tester", allow_indexing=False)) == 0
    assert "applied=0 waiting=1" in capsys.readouterr().out
    assert list_reviews(directory) == [draft]
    with closing(CaseDB(str(directory / "case.db"))) as case:
        assert len(case.artifacts()) == 1
        assert not case._db.execute("SELECT id FROM notes").fetchall()


def test_deleting_a_finding_invalidates_its_durable_identity(tmp_path):
    file = str(tmp_path / "case.db")
    scope = "scope-1"
    hits = [
        Artifact("detect.signature", "disguised_executable_name", path, 12, {"scan_source": scope})
        for path in ("/deleted.doc.exe", "/kept.doc.exe")
    ]
    for attempt in range(3):
        with closing(CaseDB(file)) as case:
            job = Checkpoint(case._db, "scan:key")
            job.identify_disk_findings(scope)
            for hit in hits:
                job.stage(hit)
            job.publish({"done": ["scan"]})
            assert {row["source_path"] for row in case.artifacts()} == {hit.source_path for hit in hits}
            assert len(case.artifacts()) == 2
            if attempt == 0:
                with case._db:
                    case._db.execute("DELETE FROM artifacts WHERE source_path=?", (hits[0].source_path,))


def test_real_signature_detector_keeps_one_row_after_interrupt_and_fresh_scan(tmp_path, monkeypatch):
    from contextlib import nullcontext

    import pytest

    from analizator import commands_fs
    from analizator.cli import build_parser
    from analizator.contracts.types import FileEntry, Partition
    from analizator.fsbackend import InProcessFs

    disguised = "/Users/demo/Downloads/cv.pdf .cmd"
    history = "/Users/demo/AppData/Local/Google/Chrome/User Data/Default/History"
    content = b"@echo ordinary fixture"
    image = tmp_path / "synthetic.raw"
    image.write_bytes(b"synthetic volume identity")
    folder = tmp_path / "case.noindex"

    class Volume:
        fs_type = "ntfs"

        def walk(self):
            yield FileEntry(disguised, 1, "file", len(content), mtime_ns=123)
            yield FileEntry(history, 2, "file", 4096)

        def read(self, path, offset, length):
            if path == history:
                raise KeyboardInterrupt
            assert path == disguised
            return content[offset:offset + length]

    fs = InProcessFs(Volume())
    part = Partition(0, 0, 16384, "none", "")
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((object(), fs, part)))
    excluded = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name not in {"signatures", "browsers"}]
    args = ["scan", str(image), "--case", str(folder), "--progress", *excluded]
    parser = build_parser()
    with pytest.raises(KeyboardInterrupt):
        commands_fs.cmd_scan(parser.parse_args(args))
    with closing(CaseDB(str(folder / "case.db"), readonly=True)) as case:
        previous, = case.artifacts("disguised_executable_name")

    # Changing the selected detectors starts a different checkpoint for the same evidence.
    assert commands_fs.cmd_scan(parser.parse_args([*args, "--no-browsers"])) == 0
    with closing(CaseDB(str(folder / "case.db"), readonly=True)) as case:
        assert case.artifacts("disguised_executable_name") == [previous]
