"""Integration with filesystem worker dispatch, without exporting any evidence."""
import hashlib
import io
import json
import zipfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator import commands_fs
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import WorkerFs
from analizator.imageio.raw import RawImage
from analizator.rules import installed
from analizator.worker.bootstrap import TMP_ENV
from analizator.worker.tasks import fs as task

PDF = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction [ 1 0 R /Fit ] >>\nendobj\n%%EOF\n"
PATH = "/case/archive-renamed.bin"


def _zip() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.data", PDF)
        zf.writestr("not-a-pdf.pdf", b"not a PDF")
    return output.getvalue()


def _fixture(monkeypatch, root: Path, payload: bytes):
    from analizator.worker import supervisor

    image_path = root / "volume.raw"
    image_path.write_bytes(b"\0" * 8192)
    image = RawImage(str(image_path))
    part = Partition(3, 0, 8192, "gpt", "")
    fs = WorkerFs(image, part, volume=2)
    read = []
    invocations = []
    work = root / "worker"
    work.mkdir()

    def opened(args):
        assert args.partition == 3 and args.volume == 2 and args.path == PATH
        return nullcontext((image, fs, part))

    def stat(path):
        assert path == PATH
        return FileEntry(PATH, 114, "file", len(payload), True)

    def file_read(path, offset, length):
        assert path == PATH
        read.append((path, offset, length))
        return payload[offset:offset + length]

    def worker(module, limits, on_read, *, params, on_artifact, sandbox,
               files=None, read_dirs=(), **_):
        from analizator.ipc.messages import ReadRequest

        assert module == "analizator.worker.tasks.fs"
        assert sandbox is True and params["op"] == "archive_pdf" and params["volume"] == 2
        invocations.append((params, limits, read_dirs))
        monkeypatch.setenv(TMP_ENV, str(work))
        for name, value in (files or {}).items():
            (work / name).write_bytes(value)  # only trusted compiled rule data, not evidence
        errs = []
        channel = SimpleNamespace(artifact=on_artifact, error=errs.append,
                                  read=lambda offset, length, file=0: on_read(ReadRequest(1, offset, length, file)))
        image_fs = SimpleNamespace(fs_type="fixture", stat=stat, read=file_read)
        task.run(channel, task.validate(params), fs_factory=lambda *_: image_fs)
        return SimpleNamespace(status="ok", errors=errs)

    monkeypatch.setattr(commands_fs, "opened", opened)
    monkeypatch.setattr(supervisor, "run_worker", worker)
    monkeypatch.setattr(installed, "use_lease", lambda *_: nullcontext())
    return image, image_path, work, read, invocations


def test_cli_image_list_checks_same_archive_and_only_selected_pdf(tmp_path, capsys, monkeypatch):
    payload = _zip()
    image, source, work, reads, calls = _fixture(monkeypatch, tmp_path, payload)
    try:
        args = ["archive-pdf-image", str(source), "--path", PATH, "--partition", "3", "--volume", "2"]
        assert main([*args, "--list"]) == 0
        listed = json.loads(capsys.readouterr().out)
        assert [row["name"] for row in listed["members"]] == ["a.data", "not-a-pdf.pdf"]
        sha = hashlib.sha256(payload).hexdigest()
        assert listed["archive_sha256"] == sha
        assert main([*args, "--member", "1", "--expect-sha256", sha]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["archive_sha256"] == sha
        result, = report["results"]
        assert result["sha256"] == hashlib.sha256(PDF).hexdigest()
        assert any("OpenAction" in item for item in result["indicators"])
        assert [row["status"] for row in report["members"]] == ["analysed", "not_selected"]
        assert len(reads) == len(calls) == 2 and all(call[1].max_file_bytes == 0 for call in calls)
        assert tuple(work.iterdir()) == ()
        assert main([*args, "--member", "1", "--expect-sha256", "0" * 64]) == 1
        assert "SHA-256 changed" in capsys.readouterr().err
    finally:
        image.close()


def test_cli_archive_engines_are_independent(tmp_path, capsys, monkeypatch):
    yara_x = pytest.importorskip("yara_x")
    rules = yara_x.compile('rule harmless_pdf { strings: $text = "Catalog" condition: $text }')
    serialized = io.BytesIO()
    rules.serialize_into(serialized)
    payload = _zip()
    image, path, work, _, calls = _fixture(monkeypatch, tmp_path, payload)
    monkeypatch.setattr(commands_fs, "_yara", lambda spec: (serialized.getvalue(), "test", 1, spec))

    def no_clamav(*args):
        raise ValueError("the engine is not installed")

    monkeypatch.setattr(commands_fs, "_clamav", no_clamav)
    try:
        args = ["archive-pdf-image", str(path), "--path", PATH, "--partition", "3", "--volume", "2",
                "--member", "1", "--expect-sha256", hashlib.sha256(payload).hexdigest(), "--yara", "--clamav"]
        assert main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "partial"
        assert report["engines"] == {"yara": {"status": "complete", "checked": 1},
                                     "clamav": {"status": "unavailable", "checked": 0}}
        assert any(line.startswith("YARA: ") and line.endswith(":harmless_pdf")
                   for line in report["results"][0]["indicators"])
        assert any("OpenAction" in line for line in report["results"][0]["indicators"])
        assert [row[0]["archive_pdf"]["engine"] for row in calls] == [None, "yara"]

        from analizator.detect import clamav_lib
        from analizator.plugins.standard.yara_scan import RULES_FILE

        def scan(data, name):
            assert name == "archive-member.pdf" and data == PDF
            return "Local.Test.Signature"

        monkeypatch.setattr(clamav_lib, "Engine", lambda *args: SimpleNamespace(
            scan=scan, close=lambda: None))
        cfg = {"lib": str(work / "fixture.dylib"), "db": str(work), "max_size": 32 << 20}
        monkeypatch.setattr(commands_fs, "_clamav", lambda *_: (cfg, {}))
        assert main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["engines"]["clamav"] == {"status": "complete", "checked": 1}
        assert "ClamAV: Local.Test.Signature" in report["results"][0]["indicators"]
        assert set(p.name for p in work.iterdir()) == {RULES_FILE}
        assert calls[-1][1].max_file_bytes and str(work) in calls[-1][2]
    finally:
        image.close()


def test_refuse_nonregular_archive_and_do_not_allow_unsafe_mode(monkeypatch):
    from analizator.worker.tasks.archive_pdf_image import run

    def unexpected(*args):
        pytest.fail("unexpected read or report")

    fake = SimpleNamespace(stat=lambda p: FileEntry(p, 1, "file", 100, False), read=unexpected)
    with pytest.raises(ValueError, match="allocated"):
        run(fake, PATH, {"list_only": True, "selected": [], "expected": None, "engine": None}, None, unexpected)
    with pytest.raises(SystemExit) as exc:
        main(["archive-pdf-image", "x", "--path", PATH, "--list", "--unsafe-no-sandbox"])
    assert exc.value.code == 2


def test_cli_image_hash_binds_member_to_archive_without_pdf_parser(tmp_path, capsys, monkeypatch):
    payload = _zip()
    image, source, work, _, calls = _fixture(monkeypatch, tmp_path, payload)
    try:
        args = ["archive-pdf-image", str(source), "--path", PATH, "--partition", "3", "--volume", "2"]
        sha = hashlib.sha256(payload).hexdigest()
        assert main([*args, "--hash-member", "2", "--expect-sha256", sha]) == 0
        result, = json.loads(capsys.readouterr().out)["results"]
        assert result["sha256"] == hashlib.sha256(b"not a PDF").hexdigest()
        assert result["status"] == "hashed" and result["name"] == "not-a-pdf.pdf"
        assert len(calls) == 1 and calls[0][0]["archive_pdf"]["engine"] == "hash"
        assert not list(work.iterdir())
        assert main([*args, "--hash-member", "2", "--expect-sha256", "0" * 64]) == 1
        assert "SHA-256 changed" in capsys.readouterr().err
    finally:
        image.close()
