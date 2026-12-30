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


def test_generic_note_no_longer_needs_correlated_live_files():
    note = "/docs/_README.TXT"
    assert _scan([note, *NEARBY], {note: NOTE}, skip=[NEARBY[-1]])[0][0].kind == "possible_ransom_note"
    assert not _scan([note, *NEARBY], {note: NOTE}, skip=[note])[0]
    assert _scan([note, *NEARBY], {note: NOTE})[0][0].kind == "possible_ransomware_impact"


def test_full_text_in_any_filename_and_beyond_old_limits():
    files = {f"/docs/{n}.txt": b"ordinary text" for n in range(520)}
    path = "/docs/random.Md"
    files[path] = b" " * (rw.BLOCK_BYTES - 4) + b"DECRYPTION ID: 12345\nContact us"
    found, read = _scan(list(files), files)
    hit, = found
    assert hit.source_path == path and hit.kind == "possible_ransom_note"
    assert "decryption_id" in hit.data["matched_signals"] and "12345" not in repr(hit)
    assert read.call_count == 522


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"])
def test_markdown_and_contact_without_payment(encoding):
    path = "/notes/something.TXT"
    data = "**Your data is encrypted**. Personal ID: 123. Email us.".encode(encoding)
    hit, = _scan([path], {path: data})[0]
    assert hit.kind == "possible_ransom_note" and hit.data["severity"] == "medium"


@pytest.mark.parametrize(("text", "kind", "severity"), [
    ("DECRYPTION KEY: contact us for recovery.", "possible_ransom_note", "medium"),
    ("Bitcoin library: decryption example", "decryption_keyword", "low"),
    ("Guide to Python decryption libraries", "decryption_keyword", "low"),
    ("**Decryption ID**: 42", "ransomware_decryption_id", "medium"),
    ("YOUR FILES ARE ENCRYPTED. Decryption ID: 42", "possible_ransom_note", "medium"),
    ("To decrypt your files contact us. Victim ID: 42", "possible_ransom_note", "medium"),
])
def test_evidence_strength(text, kind, severity):
    hit, = _scan(["/z.md"], {"/z.md": text.encode()})[0]
    assert hit.kind == kind and hit.data["severity"] == severity
    assert not hit.attack and not hit.data["verified_encryption"]


def test_short_read_does_not_hide_other_notes():
    errors = []
    first, second = "/bad.md", "/good.txt"
    fs = SimpleNamespace(read=Mock(side_effect=[b"short", NOTE]))
    hit, = rw.scan_ransomware(fs, [FileEntry(p, i, "file", len(NOTE)) for i, p in enumerate((first, second))], errors)
    assert hit.source_path == second and "short read" in errors[0]


def test_note_read_failure_is_reported_without_hiding_other_notes():
    note = FileEntry("/RESTORE_FILES.txt", 1, "file", len(NOTE))
    second = replace(note, path="/DECRYPT_FILES.txt")
    read = Mock(side_effect=[OSError("unreadable"), NOTE])
    errors = []
    hit, = rw.scan_ransomware(SimpleNamespace(read=read), [note, second], errors)
    assert hit.source_path == second.path and errors == [f"{note.path}: ransomware note: unreadable"]


def test_file_history_distinguishes_complete_read_from_failure():
    from analizator.scan_history_trace import Trace, unpack

    entries = [FileEntry(p, i, "file", len(NOTE)) for i, p in enumerate(("/a.md", "/b.txt", "/c.bin"))]
    fs = SimpleNamespace(walk=lambda: iter(entries), read=Mock(side_effect=[b"short", NOTE]))
    reports = []
    params = validate({"op": "scan", "size": 32768, "detectors": ["ransomware"], "progress": True,
                       "scan_no_precount": True})
    errors = []
    list(scan_artifacts(fs, params, errors, tracker=Tracker(lambda _: None), trace=Trace(reports.append)))
    records = [r for batch in reports for r in unpack(batch, frozenset({"ransomware"})) if r.detector]
    assert [(r.entry.path, r.state) for r in records] == [
        ("/a.md", "assigned"), ("/a.md", "failed"), ("/b.txt", "assigned"), ("/b.txt", "checked")]
    assert "short read" in errors[0]
