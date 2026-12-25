"""One case from binary Windows records and three small, offline detection exports."""
import hashlib
import json
from pathlib import Path

from analizator import commands_fs
from analizator.audit import verify
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.commands import Case
from analizator.detect.external import KIND, LINK_KIND
from tests.test_multihost_case import _fixture_backend, fixture_evtx
from tests.test_zircolite_profiles import FIXTURES as ZIRCOLITE

FIXTURES = Path(__file__).parent / "data" / "import-regression"
TICKS = (17672256001234567, 17672256012345678, 17672256023456789)


def test_scanned_case_explains_every_imported_detection(tmp_path, capsys, monkeypatch):
    folder = tmp_path / "test.noindex"
    Case(str(folder), "fictional examiner", False).close()
    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)

    def cli(*args):
        assert main([*args, "--case", str(folder), "--json"]) == 0
        captured = capsys.readouterr()
        return json.loads(captured.out)

    def import_report(engine, source, *extra):
        data = cli("import-detections", "--engine", engine, "--input", str(source), *extra)
        assert data["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
        assert data["parser_version"] == 1 and data["engine_version"] is None
        return data

    zircon_file = ZIRCOLITE / "detections.json"
    initial = import_report("zircolite", zircon_file)
    assert (initial["stored"], initial["linked"], initial["unlinked"], initial["correlation_summaries"]) == (4, 0, 3, 1)

    sources = {}
    primary = fixture_evtx("LAB-01", "Application", 10, [
        (ticks, 9002 if i == 2 else 9001, {"SyntheticLabel": f"primary-{i}"})
        for i, ticks in enumerate(TICKS)
    ])
    conflicting = fixture_evtx("LAB-01", "Application", 11, [(TICKS[1], 9001, {"SyntheticLabel": "other source"})])
    flags = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "evtx"]
    for directory, fixture, count in (("disk-a", primary, 3), ("disk-b", conflicting, 1)):
        path = tmp_path / directory / "Application.evtx"
        path.parent.mkdir()
        path.write_bytes(fixture)
        sources[path] = hashlib.sha256(fixture).digest()
        result = cli("scan", str(path), *flags)
        assert result["status"] == "complete" and result["artifacts"] == {"evtx": count}

    result = cli("rematch-detections")
    assert result["stored"] == 2 and result["ambiguous"] == result["summaries"] == 1
    assert cli("rematch-detections")["stored"] == 0
    zircon_repeat = import_report("zircolite", zircon_file)
    assert zircon_repeat["stored"] == 0 and zircon_repeat["duplicates_exact"] == 4

    hay = import_report("hayabusa", FIXTURES / "hayabusa.jsonl")
    assert (hay["stored"], hay["linked"], hay["unlinked"], hay["skipped_rows"]) == (2, 1, 1, 1)
    chainsaw_file = tmp_path / "chainsaw.json"
    chainsaw_file.write_bytes((FIXTURES / "chainsaw-initial.json").read_bytes())
    old = import_report("chainsaw", chainsaw_file)
    assert old["stored"] == old["linked"] == 1
    chainsaw_file.write_bytes((FIXTURES / "chainsaw-revised.json").read_bytes())
    protected = {name: (folder / name).read_bytes() for name in ("case.db", "audit.jsonl", "audit.jsonl.head")}
    preview = import_report("chainsaw", chainsaw_file, "--preview")
    assert (preview["stored"], preview["would_store"], preview["unlinked"], preview["duplicates_incremental"]) == (
        0, 2, 1, 1,
    )
    assert all((folder / name).read_bytes() == before for name, before in protected.items())
    update = import_report("chainsaw", chainsaw_file)
    assert update["stored"] == 2 and update["duplicates_incremental"] == 1
    repeat = import_report("chainsaw", chainsaw_file)
    assert repeat["stored"] == 0 and repeat["duplicates_exact"] == 2 and repeat["duplicates_incremental"] == 1

    db = CaseDB(str(folder / "case.db"), readonly=True)
    try:
        evtx = {r["id"]: r for r in db.iter_evtx()}
        assert len(evtx) == 4 and len({r["data"]["scan_source"] for r in evtx.values()}) == 2
        assert {r["data"]["timestamp_basis"] for r in evtx.values()} == {"evtx_record_header"}
        findings = {r["id"]: r for r in db.artifacts(KIND)}
        assert len(findings) == 9
        positions = {}
        for record in findings.values():
            data = record["data"]
            positions.setdefault(data["sha256"], set()).add((data["row"], data["match"], data.get("evidence_index")))
            if "artifact_id" in data:
                assert evtx[data["artifact_id"]]["data"]["record_id"] == data["locator"][3] != 11
        assert positions == {
            initial["sha256"]: {(1, 1, None), (1, 1, 1), (1, 1, 2), (2, 1, None)},
            hay["sha256"]: {(1, 1, None), (2, 1, None)},
            old["sha256"]: {(1, 1, None)},
            update["sha256"]: {(1, 2, None), (1, 3, None)},
        }
        links = db.artifacts(LINK_KIND)
        assert len(links) == 2
        for link in links:
            data = link["data"]
            original = findings[data["detection_artifact_id"]]
            target = evtx[data["artifact_id"]]
            assert original["data"]["engine"] == "zircolite"
            assert original["timestamp_ns"] is None and "artifact_id" not in original["data"]
            assert target["timestamp_ns"] == data["event_timestamp_ns"]
        assert {evtx[r["data"]["artifact_id"]]["data"]["record_id"] for r in links} == {10, 12}
        assert db.pending_import_audit() == []
    finally:
        db.close()

    events = []
    assert verify(str(folder / "audit.jsonl"), on_event=lambda _, event: events.append(event)).ok
    imports = [e for e in events if e.action == "import_detections"]
    assert [e.details["stored"] for e in imports] == [4, 0, 2, 1, 2, 0]
    assert [e.sha256 for e in imports] == [x["sha256"] for x in (initial, zircon_repeat, hay, old, update, repeat)]
    assert len({e.details["import_id"] for e in imports}) == 6
    assert [e.details["stored"] for e in events if e.action == "rematch_detections"] == [2, 0]
    assert all(hashlib.sha256(path.read_bytes()).digest() == digest for path, digest in sources.items())
