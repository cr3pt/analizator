from types import SimpleNamespace

import pytest

from analizator.contracts.types import FileEntry
from analizator.detect.disguised_name import extensions
from analizator.plugins.standard.signatures import scan_signatures


@pytest.mark.parametrize("filename", ["CV.pdf.cmd", "CV.pdf .cmd", "CV.pdf/CV.PDF .CMD", r"folder\invoice.docx.lnk"])
def test_name_heuristic_recognizes_document_masquerade(filename):
    assert extensions(filename) in (("pdf", "cmd"), ("docx", "lnk"))


@pytest.mark.parametrize("filename", ["CV.pdf", "dir.pdf/plain.cmd", "CV.pdf.txt", "CV.pdf.cmd.txt", "a.cmd"])
def test_name_heuristic_does_not_flag_unrelated_extensions(filename):
    assert extensions(filename) is None


def test_flat_signature_scan_yields_high_alert_before_reading_contents():
    path = "/CV.pdf .cmd"
    fs = SimpleNamespace(read=lambda *_: pytest.fail("filename alert should not need contents"))
    scanned = scan_signatures(fs, [FileEntry(path, 1, "file", 100, True)])
    hit = next(scanned)
    scanned.close()
    assert hit.kind == "disguised_executable_name" and hit.source_path == path and hit.data["severity"] == "high"


def test_shortcut_named_like_sibling_directory_is_high_priority():
    path = "/Photos.lnk"
    folder = FileEntry("/Photos", 9, "dir", 0)
    opened = []

    def stat(name):
        opened.append(name)
        return folder

    fs = SimpleNamespace(stat=stat, read=lambda *_: pytest.fail("matching folders should not need contents"))
    result, = scan_signatures(fs, [FileEntry(path, 1, "file", 0, True)])
    assert opened == ["/Photos"]
    assert result.kind == "shortcut_named_like_folder"
    assert result.data["severity"] == "high" and result.data["matching_directory"] == "/Photos"
