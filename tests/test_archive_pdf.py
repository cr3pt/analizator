"""Static archive analysis must never extract members, render pages, or bypass isolation."""
import hashlib
import io
import json
import stat
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator import commands_archive_pdf as command
from analizator.cli import main
from analizator.contracts.types import Artifact
from analizator.unpack import pdf_inspect as spec

PDF = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction [ 1 0 R /Fit ] >>\nendobj\n%%EOF\n"


def _archive(path: Path, fmt: str) -> Path:
    entries = [("note.pdf", b"not a PDF"), ("document.data", PDF), ("sub/another.pdf", PDF + b"\n")]
    if fmt == "zip":
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, body in entries:
                zf.writestr(name, body)
            link = zipfile.ZipInfo("link.pdf")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(link, "document.data")
    else:
        with tarfile.open(path, "w") as tf:
            for name, body in entries:
                info = tarfile.TarInfo(name)
                info.size = len(body)
                tf.addfile(info, io.BytesIO(body))
            link = tarfile.TarInfo("link.pdf")
            link.type = tarfile.SYMTYPE
            link.linkname = "document.data"
            tf.addfile(link)
    return path


def _loopback(monkeypatch, path):
    calls = []

    def fixture_worker(module, limits, handler, *, params, on_artifact, sandbox):
        assert module == command.TASK and sandbox is True
        assert limits.max_file_bytes == 0 and limits.wall_seconds <= 90
        assert handler.size == path.stat().st_size
        calls.append(params)
        with path.open("rb") as stream:
            spec.inspect(stream, params["format"], params["list_only"], params["selected"], on_artifact,
                         hash_only=params.get("hash_only", False))
        return SimpleNamespace(status="ok")

    monkeypatch.setattr(command, "run_worker", fixture_worker)
    return calls


@pytest.mark.parametrize("fmt", ["zip", "tar"])
def test_inventory_then_exact_selection_is_text_only(fmt, tmp_path, capsys, monkeypatch):
    from analizator.preview import pdf, pdf_view

    path = _archive(tmp_path / "evidence.bin", fmt)
    before = path.read_bytes()
    calls = _loopback(monkeypatch, path)

    def never(*args, **kwargs):
        pytest.fail("must not render pages or extract attachments")

    monkeypatch.setattr(pdf_view, "page_blocks", never)
    monkeypatch.setattr(pdf, "_extracts", never)
    assert main(["archive-pdf", str(path), "--list"]) == 0
    inventory = json.loads(capsys.readouterr().out)
    sha = hashlib.sha256(before).hexdigest()
    assert inventory["archive_sha256"] == sha and inventory["format"] == fmt
    assert [r["status"] for r in inventory["members"]] == ["ready", "ready", "ready", "skipped"]
    assert inventory["results"] == []
    assert main(["archive-pdf", str(path), "--member", "2", "--expect-sha256", sha]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "complete"
    assert [r["status"] for r in report["members"]] == ["not_selected", "analysed", "not_selected", "skipped"]
    found, = report["results"]
    assert found["name"] == "document.data" and found["sha256"] == hashlib.sha256(PDF).hexdigest()
    assert found["size"] == len(PDF) and found["version"] == "1.7"
    assert any("OpenAction" in indicator for indicator in found["indicators"])
    assert calls[-1]["selected"] == [2]
    assert list(tmp_path.iterdir()) == [path] and path.read_bytes() == before


def test_reject_changed_archive_before_starting_worker(tmp_path, capsys, monkeypatch):
    path = _archive(tmp_path / "x.zip", "zip")
    calls = _loopback(monkeypatch, path)
    assert main(["archive-pdf", str(path), "--member", "2", "--expect-sha256", "0" * 64]) == 1
    assert "SHA-256 changed" in capsys.readouterr().err and not calls
    assert main(["archive-pdf", str(path), "--member", "2"]) == 1
    assert "requires --expect-sha256" in capsys.readouterr().err and not calls


def test_static_only_limits_and_no_nested_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(spec, "MAX_PDF", len(PDF) + 10)
    path = _archive(tmp_path / "x.zip", "zip")
    nested = path.read_bytes()
    with zipfile.ZipFile(path, "a") as zf:
        zf.writestr("nested.zip", nested)
        zf.writestr("disguised.pdf", b"PK" + PDF[:40])
        zf.writestr("oversize.pdf", PDF * 10)
    _loopback(monkeypatch, path)
    report = command.inspect_archive(str(path))
    assert [r["status"] for r in report["members"]][-3:] == ["too_large", "not_pdf", "too_large"]
    assert {r["name"] for r in report["results"]} == {"document.data", "sub/another.pdf"}
    assert report["status"] == "partial"


def test_reject_unconfirmed_or_invalid_worker_reports(tmp_path, monkeypatch):
    path = _archive(tmp_path / "x.zip", "zip")

    def fail(*args, **kwargs):
        return SimpleNamespace(status="sandbox", errors=[], detail="isolation unavailable")

    monkeypatch.setattr(command, "run_worker", fail)
    with pytest.raises(ValueError, match="requires a working worker sandbox"):
        command.inspect_archive(str(path))

    def invalid(*args, **kwargs):
        kwargs["on_artifact"](Artifact(spec.MODULE, "complete", "", None, {"truncated": False}))
        kwargs["on_artifact"](Artifact(spec.MODULE, "complete", "", None, {"truncated": False}))

    monkeypatch.setattr(command, "run_worker", invalid)
    with pytest.raises(ValueError, match="invalid archive PDF worker report"):
        command.inspect_archive(str(path))


def test_inventory_has_explicit_entry_cap(tmp_path, monkeypatch):
    path = _archive(tmp_path / "x.tar", "tar")
    monkeypatch.setattr(spec, "MAX_ENTRIES", 2)
    _loopback(monkeypatch, path)
    report = command.inspect_archive(str(path), list_only=True)
    assert len(report["members"]) == 2 and report["status"] == "partial"
    assert "2 entries" in report["warnings"][0]


def test_real_worker_task_exchanges_artifacts_over_read_only_ipc(tmp_path):
    import socket
    from concurrent.futures import ThreadPoolExecutor

    from analizator.ipc.frames import read_frame, write_frame
    from analizator.ipc.messages import (
        WORKER_TO_PARENT,
        ArtifactMsg,
        Done,
        Hello,
        ReadRequest,
        ReadResult,
        decode,
        encode,
    )
    from analizator.worker.tasks import archive_pdf

    image = _archive(tmp_path / "ipc.zip", "zip").read_bytes()
    params = {"format": "zip", "size": len(image), "list_only": False, "selected": [2]}
    parent, worker = socket.socketpair()
    with parent, worker, ThreadPoolExecutor(max_workers=1) as pool:
        parent.settimeout(4)
        worker.settimeout(4)
        with (parent.makefile("rb") as inp, parent.makefile("wb") as out,
              worker.makefile("rb") as worker_in, worker.makefile("wb") as worker_out):
            result = pool.submit(archive_pdf.main, worker_in, worker_out, params)
            received = []
            while raw := read_frame(inp):
                message = decode(raw, WORKER_TO_PARENT)
                if isinstance(message, ReadRequest):
                    assert message.file == 0 and message.offset + message.length <= len(image)
                    content = image[message.offset:message.offset + message.length]
                    write_frame(out, encode(ReadResult(message.id, content)))
                    out.flush()
                elif isinstance(message, ArtifactMsg):
                    received.append(message.artifact)
                elif isinstance(message, Done):
                    break
                else:
                    assert isinstance(message, Hello)
            assert result.result(timeout=4) == 0
    assert [r.data["index"] for r in received if r.data.get("status") == "analysed"] == [2]
    assert received[-1].kind == "complete"


def test_archive_list_warns_on_disguised_name_and_hashes_only_requested_non_pdf(tmp_path, monkeypatch, capsys):
    path = tmp_path / "misnamed.rar"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("CV.pdf", PDF)
        archive.writestr("CV.pdf/CV.pdf .cmd", b"inert fixture")
        archive.writestr("CV.pdf.txt", b"unremarkable")
    before = path.read_bytes()
    _loopback(monkeypatch, path)
    assert main(["archive-pdf", str(path), "--list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["format"] == "zip"
    assert [r.get("disguised_name") for r in listed["members"]] == [None, ["pdf", "cmd"], None]
    assert listed["results"] == []
    assert main(["archive-pdf", str(path), "--hash-member", "2", "--expect-sha256", listed["archive_sha256"]]) == 0
    result, = json.loads(capsys.readouterr().out)["results"]
    assert result["sha256"] == hashlib.sha256(b"inert fixture").hexdigest()
    assert result["status"] == "hashed" and result["index"] == 2 and "indicators" not in result
    assert path.read_bytes() == before and list(tmp_path.iterdir()) == [path]
    assert main(["archive-pdf", str(path), "--hash-member", "2"]) == 1


@pytest.mark.parametrize("fmt", ["zip", "tar"])
def test_inventory_flags_shortcut_with_explicit_or_implied_sibling_folder(fmt, tmp_path, monkeypatch):
    path = tmp_path / f"archive.{fmt}"
    files = ("a/Photos.LNK", "a/photos/2020/fixture", "a/Empty.lnk", "elsewhere/Photos.lnk", "Elsewhere.lnk")
    if fmt == "zip":
        with zipfile.ZipFile(path, "w") as archive:
            for name in files:
                archive.writestr(name, b"inert")
            archive.writestr("a/EMPTY/", b"")
    else:
        with tarfile.open(path, "w") as archive:
            for name in files:
                info = tarfile.TarInfo(name)
                info.size = 5
                archive.addfile(info, io.BytesIO(b"inert"))
            info = tarfile.TarInfo("a/EMPTY")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
    _loopback(monkeypatch, path)
    result = command.inspect_archive(str(path), list_only=True)
    found = {row["name"] for row in result["members"] if row.get("shortcut_named_like_folder")}
    assert found == {"a/Photos.LNK", "a/Empty.lnk", "Elsewhere.lnk"}
    assert len(result["members"]) == len(files)  # directory metadata does not change member IDs
