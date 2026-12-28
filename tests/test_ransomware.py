from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import ransomware as rw
from analizator.scan_priority import key
from analizator.worker.tasks.fs import validate
from analizator.worker.tasks.fs_progress import Tracker
from analizator.worker.tasks.fs_scan import scan_artifacts

NOTE = b"Your files have been encrypted. Payment is required to decrypt them."
NEARBY = ["/docs/report.pdf.locked", "/docs/photo.JPG.locked", "/docs/budget.xlsx.locked"]


def _scan(paths, data, *, errors=None, skip=(), phase=False):
    entries = [FileEntry(path, index, "file", len(data.get(path, b"x")), mtime_ns=987)
               for index, path in enumerate(paths)]
    entries = [replace(entry, allocated=False) if entry.path in skip else entry for entry in entries]
    read = Mock(side_effect=lambda path, offset, size: data[path][offset:offset + size])
    fs = SimpleNamespace(walk=lambda: iter(entries), read=read)
    reports = []
    params = validate({"op": "scan", "size": 32768, "detectors": ["ransomware"], "progress": True,
                       **({"priority_phase": "unrecognized"} if phase else {"scan_no_precount": True})})
    found = list(scan_artifacts(fs, params, errors if errors is not None else [], tracker=Tracker(reports.append),
                               priority_data=key(paths[0]) if phase else None))
    assert reports[-1]["phase"] == "complete" and reports[-1]["name"] == "ransomware"
    return found, read


@pytest.mark.parametrize("phase", [False, True])
def test_worker_correlates_ransom_note_with_neighbor_filenames_without_reading_them(phase):
    note = "/docs/HOW TO DECRYPT FILES.txt"
    found, read = _scan([note, *NEARBY], {note: NOTE}, phase=phase)
    read.assert_called_once_with(note, 0, len(NOTE))
    hit, = found
    assert (hit.module, hit.kind, hit.source_path) == (rw.MODULE, "possible_ransomware_impact", note)
    assert hit.timestamp_ns == 987 and hit.attack == ("T1486",)
    assert hit.data["severity"] == "high" and hit.data["verified_encryption"] is False
    assert hit.data["nearby_files"] == sorted(NEARBY) and hit.data["added_suffix"] == "locked"
    assert NOTE.decode() not in repr(hit)


@pytest.mark.parametrize(("filename", "data"), [
    ("RESTORE_FILES.txt", "Pliki zostały zaszyfrowane. Żądamy okupu.".encode("utf-16")),
    ("DECRYPT_INSTRUCTIONS.html", b"<p>Your files were <strong>encrypted</strong>.</p><p>Payment is required.</p>"),
])
def test_note_without_correlated_files_is_not_a_confirmed_impact(filename, data):
    note = f"/different/{filename}"
    hit, = _scan([*NEARBY, note], {note: data})[0]
    assert hit.kind == "possible_ransom_note"
    assert hit.data["severity"] == "medium" and not hit.attack
    assert "nearby_files" not in hit.data


@pytest.mark.parametrize("extra", [
    NEARBY,
    ["/docs/x.pdf.bak", "/docs/y.jpg.bak", "/docs/z.docx.bak"],
    ["/other/y.jpg.locked", "/other/z.docx.locked", "/other/x.pdf.locked"],
])
def test_same_suffix_alone_and_benign_readme_do_not_raise_alert(extra):
    note = "/docs/README.txt"
    found, _ = _scan([note, *extra], {note: b"Backup documentation: files can be encrypted."})
    assert not found


def test_generic_note_needs_correlated_live_files():
    note = "/docs/_README.TXT"
    assert not _scan([note, *NEARBY], {note: NOTE}, skip=[NEARBY[-1]])[0]
    assert not _scan([note, *NEARBY], {note: NOTE}, skip=[note])[0]
    assert _scan([note, *NEARBY], {note: NOTE})[0][0].kind == "possible_ransomware_impact"


def test_note_reads_and_candidates_are_bounded(monkeypatch):
    note = "/docs/DECRYPT_FILES.txt"
    second = "/docs/RESTORE_FILES.txt"
    data = NOTE.ljust(rw.NOTE_BYTES + 50, b" ")
    monkeypatch.setattr(rw, "MAX_NOTES", 1)
    monkeypatch.setattr(rw, "MAX_GROUPS", 1)
    errors = []
    found, read = _scan([note, second, *NEARBY, "/other/x.pdf.locked"],
                        {note: data, second: NOTE}, errors=errors)
    read.assert_called_once_with(note, 0, rw.NOTE_BYTES)
    assert len(found) == 1
    assert len(errors) == 1 and "coverage is partial" in errors[0]


def test_note_read_failure_is_reported_without_hiding_other_notes():
    note = FileEntry("/RESTORE_FILES.txt", 1, "file", len(NOTE))
    second = replace(note, path="/DECRYPT_FILES.txt")
    read = Mock(side_effect=[OSError("unreadable"), NOTE])
    errors = []
    hit, = rw.scan_ransomware(SimpleNamespace(read=read), [note, second], errors)
    assert hit.source_path == second.path and errors == [f"{note.path}: ransomware note: unreadable"]
