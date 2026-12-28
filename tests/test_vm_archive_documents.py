import gzip
import io
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest

from analizator.vm import archive_scope, protocol
from analizator.worker.tasks import vm_sample

PS = b"Write-Output 'harmless test'\n# Invoke-WebRequest"
DATA = Path(__file__).parent / "data"


def zipped(entries):
    with io.BytesIO() as data:
        with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, value in entries:
                archive.writestr(name, value)
        return data.getvalue()


def docs(payload):
    return vm_sample.analyse(payload, "static", documents=True)["result"]


@pytest.mark.parametrize(("folder", "extension"), (("word", "docx"), ("xl", "xlsx"), ("ppt", "pptx")))
def test_office_member_is_checked_as_document_not_generic_zip(folder, extension):
    package = zipped([
        ("[Content_Types].xml", b"<Types/>"),
        (f"{folder}/vbaProject.bin", b"marker only"),
        ("_rels/.rels",
         b'<Relationships><Relationship Type="office/test" TargetMode="External"/></Relationships>'),
    ])
    report = docs(zipped([(f"sample.{extension}", package)]))
    assert report["status"] == "complete" and report["checked"] == 2
    findings = "\n".join(report["findings"])
    assert "VBA macro project" in findings
    assert "External Office relationship" in findings


@pytest.mark.parametrize(("name", "indicator"), (("SimpleMacro.doc", "VBA macro"), ("SimpleMacro.xls", "VBA macro")))
def test_legacy_office_has_static_indicators(name, indicator):
    pytest.importorskip("olefile")
    assert indicator in docs(zipped([(name, (DATA / "poi" / name).read_bytes())]))["findings"][0]


def test_archive_targz_rtf_and_powershell():
    with io.BytesIO() as t:
        with tarfile.open(fileobj=t, mode="w") as archive:
            for name, value in (("x.rtf", b"{\\rtf1{\\object\\objupdate}}"), ("Test.PS1", PS)):
                item = tarfile.TarInfo(name)
                item.size = len(value)
                archive.addfile(item, io.BytesIO(value))
        raw_tar = t.getvalue()
    for payload in (raw_tar, gzip.compress(raw_tar)):
        report = docs(payload)
        assert any("RTF object" in row for row in report["findings"])
        assert any("PS1" in row and "download command" in row for row in report["findings"])
    with io.BytesIO() as f:
        with gzip.GzipFile("archive.ps1", "wb", fileobj=f) as g:
            g.write(PS)
        assert "archive.ps1" in docs(f.getvalue())["findings"][0]


def _arj(method=0):
    def header(kind, name, data=b""):
        body = bytearray(30)
        body[0], body[5], body[6] = 30, method, kind
        struct.pack_into("<III", body, 12, len(data), len(data), zlib.crc32(data))
        body += name + b"\0\0"
        return b"\x60\xea" + struct.pack("<H", len(body)) + body + struct.pack("<IH", zlib.crc32(body), 0)

    return header(2, b"archive.arj") + header(0, b"test.ps1", PS) + PS + b"\x60\xea\0\0"


def test_arj_stored_and_unsupported_methods_are_distinguished():
    report = docs(_arj())
    assert report["status"] == "complete" and "PS1" in report["findings"][0]
    report = docs(_arj(method=1))
    assert report["status"] == "partial" and "ARJ member skipped" in report["findings"][0]


def test_bad_office_and_encoded_dtd_are_partial():
    xml = '<?xml version="1.0"?><!DOCTYPE fake [<!ENTITY x "x">]><fake>&x;</fake>'.encode("utf-16")
    package = zipped([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", xml)])
    result = docs(zipped([("malformed.xls", b"not Excel"), ("utf16.docx", package)]))
    assert result["status"] == "partial"
    assert any("XML DTD refused" in row for row in result["findings"])
    assert any("format do not match" in row for row in result["findings"])


def test_archive_only_policy_and_wire():
    for path in ("/a.TAR", "/a.tar.gz", "/a.ZIP", "/a.7z", "/a.RAR", "/a.arj"):
        assert archive_scope.named_archive(path)
    for path in ("/a.docx", "/a.ps1", "/a.pdf", "/a", "/a.zip.exe"):
        assert not archive_scope.named_archive(path)
    assert archive_scope.identify(b"this is not an archive") is None
    wire = protocol.header(b"ADOC", 2) + b"hi"
    assert protocol.read_tagged_frame(io.BytesIO(wire), protocol.SAMPLE_TAGS, 128) == (b"ADOC", b"hi")
    with pytest.raises(ValueError):
        protocol.read_frame(io.BytesIO(wire), b"SAMP", 128)


@pytest.mark.parametrize("filename", ("rar4.rar", "rar5.rar"))
def test_real_rar_members_are_walked(filename):
    from analizator.unpack import libarchive

    try:
        libarchive.load()
    except libarchive.LibarchiveUnavailable as exc:
        pytest.skip(str(exc))
    result = docs((DATA / "unpack" / filename).read_bytes())
    assert result["checked"] > 1
    # The RAR4 fixture also contains a symlink, which is deliberately not opened.
    assert result["status"] == ("partial" if filename == "rar4.rar" else "complete")


def test_vm_readiness_visible_and_checks_runtime(qtbot, monkeypatch):
    from analizator.gui import vm_scan

    messages = []
    monkeypatch.setattr(vm_scan.backend, "current", lambda: ("apple", "arm64"))
    monkeypatch.setattr(vm_scan, "message", lambda parent, value: messages.append(value))
    monkeypatch.setattr(vm_scan.host, "runtime",
                        lambda: (_ for _ in ()).throw(ValueError("VM runtime is not installed; run setup")))
    tab = vm_scan.HistoryTab()
    qtbot.addWidget(tab)
    assert not vm_scan._ready(tab)
    assert "setup-native.sh" in messages[-1] or "install.ps1" in messages[-1]
    before = tab.status_label.text()
    monkeypatch.setattr(vm_scan.host, "runtime", lambda: Path("/test"))
    tab.refresh(None, None)
    assert vm_scan._ready(tab)
    assert tab.status_label.text() != before
    assert "Apple Virtualization" in tab.status_label.text()


def test_real_7z_member_decoded_in_memory(tmp_path):
    py7zr = pytest.importorskip("py7zr")
    from analizator.unpack import libarchive

    try:
        libarchive.load()
    except libarchive.LibarchiveUnavailable as exc:
        pytest.skip(str(exc))
    path = tmp_path / "sample.7z"
    with py7zr.SevenZipFile(path, "w") as archive:
        archive.writestr(PS, "script.ps1")
    result = docs(path.read_bytes())
    assert result["status"] == "complete" and "PS1" in result["findings"][0]


def test_document_archive_context_action_only_for_allocated_archives(qtbot):
    from types import SimpleNamespace

    from PySide6.QtCore import QSignalBlocker, QTimer
    from PySide6.QtWidgets import QApplication, QMenu

    from analizator.gui.app import MainWindow
    from analizator.gui.i18n import tr
    from analizator.gui.model import Row

    win = MainWindow()
    qtbot.addWidget(win)
    win.resize(1400, 800)
    win.central.setCurrentWidget(win.tabs)
    win.tabs.setCurrentWidget(win.files)
    win.show()
    rows = [
        Row("archive.arj", "/archive.arj", "file", 250, "", "", 1),
        Row("d.docx", "/d.docx", "file", 250, "", "", 2),
        Row("script.ps1", "/script.ps1", "file", 250, "", "", 3),
        Row("deleted.zip", "/deleted.zip", "file", 250, "", "deleted", 4),
        Row("folder.rar", "/folder.rar", "dir", 250, "", "", 5),
    ]
    session = SimpleNamespace(partition_index=2, tz=None, fs_type="ntfs", fs=object(), children=lambda _: rows,
                              close=lambda: None)
    win.files.session = session
    win.files.analysis_ready = lambda: True
    win.files._populate(None, "/")
    win.files.archive_documents_requested.disconnect(win.inspect_image_archive_documents)
    seen, menu_states = [], []
    win.files.archive_documents_requested.connect(seen.append)

    def choose():
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        action = next((a for a in menu.actions() if a.text() == tr("Inspect documents in this archive in VM…")), None)
        menu_states.append(action is not None)
        menu.close()
        if action:
            action.trigger()

    for i in range(len(rows)):
        with QSignalBlocker(win.files.tree):
            item = win.files.tree.topLevelItem(i)
            QTimer.singleShot(0, choose)
            win.files._context_menu(win.files.tree.visualItemRect(item).center())
    assert menu_states == [True, False, False, False, False]
    assert seen == ["/archive.arj"]
