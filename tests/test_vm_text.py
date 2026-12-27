import hashlib
import io
import json
import subprocess
import sys
import zipfile

import pytest

from analizator.vm import guest, host
from analizator.vm import text_preview as t
from analizator.worker.tasks import vm_text


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, blob in entries:
            archive.writestr(name, blob)
    return buf.getvalue()


def selection(data, id="1", offset=0):
    return {"id": id, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "offset": offset}


def test_nested_member_is_selected_by_ordinal_and_exact_digest():
    data = b"<a href='https://example.test/'>just text</a>\r\n" + "test\u202e".encode()
    archive = zip_bytes([("a.cmd", b"different contents"), ("inner.zip", zip_bytes([("a.cmd", data)]))])
    request = selection(data, "2.1")
    row = vm_text.preview(archive, request)
    assert row["text"] == "<a href='https://example.test/'>just text</a>\ntest\\u202e"
    assert row["status"] == "text"
    assert t.decode(json.dumps(row).encode(), request) == row
    assert vm_text.preview(archive, {**request, "id": "1"})["status"] == "mismatch"


def test_pages_preserve_text_and_line_numbers():
    raw = ("linia żółć\r\n" * 1700).encode("utf-16")
    archive = zip_bytes([("shell.ps1", raw)])
    request = selection(raw)
    offset = 0
    chunks = []
    while offset is not None:
        row = vm_text.preview(archive, {**request, "offset": offset})
        assert row["encoding"] == "utf-16"
        assert row["line"] == "".join(chunks).count("\n") + 1
        chunks.append(row["text"])
        offset = row["next"]
    assert "".join(chunks) == ("linia żółć\n" * 1700)


@pytest.mark.parametrize(("data", "status"), [
    (b"", "empty"), (b"MZ\0\0cmd /c echo test\0", "strings"), (b"MZ\0\0", "no_text"),
])
def test_binary_and_empty_are_not_presented_as_complete_text(data, status):
    row = vm_text.preview(zip_bytes([("a.bin", data)]), selection(data))
    assert row["status"] == status
    if status == "strings":
        assert row["text"] == "0x00000004  cmd /c echo test"


def test_limit_and_malformed_reply():
    raw = b"x" * (t.MAX_TEXT + 30)
    request = selection(raw)
    row = vm_text.preview(zip_bytes([("a.txt", raw)]), request)
    assert row["limited"] and row["next"] == t.PAGE
    for changes in ({"next": 0}, {"text": "a\x1b"}, {"text": "\u202e"}, {"encoding": "utf-7"},
                    {"request": {**request, "id": "2"}}):
        with pytest.raises(ValueError):
            t.decode(json.dumps({**row, **changes}).encode(), request)


@pytest.mark.parametrize("runner", [host.exchange, host._pipe_exchange])
def test_vm_text_frame_and_reply_over_pipes(runner):
    child = """
import json, sys
from analizator.vm import protocol as p, text_preview as t
from analizator.worker.tasks.vm_text import preview
i, o = sys.stdin.buffer, sys.stdout.buffer
o.write(b'AVM1'); o.flush()
tag, frame = p.read_tagged_frame(i, (b'TEXT',), p.MAX_SAMPLE + t.META + 2)
request, contents = t.split(frame)
raw = json.dumps(preview(contents, request)).encode()
o.write(p.header(b'RSLT', len(raw)) + raw); o.flush()
"""
    data = b"echo synthetic fixture"
    request = selection(data)
    with subprocess.Popen([sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        raw = runner(proc, zip_bytes([("safe.cmd", data)]), timeout=5, preview=request)
        assert t.decode(raw, request)["text"] == data.decode()


def test_guest_passes_preview_only_to_sandbox_worker(monkeypatch):
    from types import SimpleNamespace

    from analizator.contracts.types import Artifact

    data = b"echo text"
    request = selection(data)
    archive = zip_bytes([("sample.cmd", data)])

    def worker(task, limits, rd, *, params, on_artifact, sandbox):
        assert sandbox is True and limits.max_file_bytes == 0
        assert params["preview"] == request
        on_artifact(Artifact(task, "text", "", None, vm_text.preview(archive, request)))
        return SimpleNamespace(status="ok")

    monkeypatch.setattr(guest, "run_worker", worker)
    reply = guest.respond(b"TEXT", t.encode(request) + archive)
    assert t.decode(reply, request)["text"] == "echo text"


def test_text_dialog_uses_private_job_and_literal_qt_text(monkeypatch, qtbot):
    pytest.importorskip("PySide6")
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QPlainTextEdit, QWidget

    from analizator.gui import vm_scan
    from analizator.gui.jobs import Target

    parent = QWidget()
    qtbot.addWidget(parent)
    raw = b"<img src='https://example.test/pixel'>"
    archive = zip_bytes([("test.cmd", raw)])
    expected = hashlib.sha256(archive).hexdigest()
    member = {**selection(raw), "name": "test.cmd"}
    member.pop("offset")
    seen = []

    def fake_job(dialog, job):
        assert "--case" not in job.args and job.args[job.args.index("--expect-sha256") + 1] == expected
        seen.append(job.args)
        QTimer.singleShot(0, inspect)
        return 0, json.dumps(vm_text.preview(archive, selection(raw)))

    def inspect():
        dialog = QApplication.activeModalWidget()
        view = dialog.findChild(QPlainTextEdit)
        seen.append(view.toPlainText())
        dialog.reject()

    monkeypatch.setattr(vm_scan, "_ready", lambda _: True)
    monkeypatch.setattr(vm_scan, "_run_job", fake_job)
    vm_scan._preview_job(parent, Target("fixture.E01", 9), "/test.zip", expected, member)
    assert seen[1] == "     1  " + raw.decode()


def test_history_scope_rejects_another_partition_and_shadow_copy():
    pytest.importorskip("PySide6")
    from analizator.gui.jobs import Target
    from analizator.gui.vm_scan import _matches_scope

    row = {"source": "image.E01", "partition_no": 9, "volume": 2, "snapshot": None, "shadow": 3}
    assert _matches_scope(Target("/test/image.E01", 9, 2, shadow=3), row)
    assert not _matches_scope(Target("/test/image.E01", 7, 2, shadow=3), row)
    assert not _matches_scope(Target("/test/image.E01", 9, 2), row)


def test_installer_smoke_checks_selected_text_entry(monkeypatch, tmp_path):
    import runpy
    from pathlib import Path

    smoke = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/vm/verify-guest.py"))["smoke_text"]

    def analyse(sample, root, *, diagnostics, preview):
        assert diagnostics and root == tmp_path and preview["id"] == "2"
        return vm_text.preview(sample, preview)

    monkeypatch.setattr(host, "analyse", analyse)
    smoke(tmp_path)
    monkeypatch.setattr(host, "analyse", lambda *a, **k: {"status": "empty"})
    with pytest.raises(ValueError, match="text preview"):
        smoke(tmp_path)


def test_preview_does_not_read_unrelated_zip_member(monkeypatch):
    raw = b"echo selected"
    archive = zip_bytes([("other.txt", b"not selected"), ("test.cmd", raw)])
    real_open = zipfile.ZipFile.open

    def open_only_selected(self, member, *args, **kwargs):
        assert member.filename != "other.txt"
        return real_open(self, member, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "open", open_only_selected)
    assert vm_text.preview(archive, selection(raw, "2"))["text"] == raw.decode()


def test_encrypted_member_is_never_opened():
    import pyzipper

    buf = io.BytesIO()
    raw = b"encrypted"
    with pyzipper.AESZipFile(buf, "w", encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(b"test-only")
        archive.writestr("encrypted.txt", raw)
    assert vm_text.preview(buf.getvalue(), selection(raw))["status"] == "encrypted"
    from analizator.worker.tasks.vm_sample import analyse

    assert analyse(buf.getvalue(), "static")["members"][0]["status"] == "skipped_encrypted"
