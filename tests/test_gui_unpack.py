# FILE: tests/test_gui_unpack.py
"""T-048 in the GUI: archive detection, password prompts, picking the unpacked image."""
import contextlib
import io
import json
import os
import zipfile
from pathlib import Path

import pytest

from analizator import cli
from analizator.gui import dialogs, jobs
from analizator.gui import unpack_model as um
from analizator.private_output import unpack_folder

ZIPCRYPTO = Path(__file__).parent / "data" / "unpack_zipcrypto.zip"


def test_job_keeps_the_password_out_of_argv():
    job = jobs.unpack_job("/ev/a.zip", "sekret")
    assert "sekret" not in job.argv() and job.env == {jobs.SECRET_VAR: "sekret"}
    assert jobs.unpack_job("/ev/a.gz").args == ("unpack", "/ev/a.gz")


def test_archive_kind_and_zip_flag(tmp_path):
    plain = tmp_path / "p.zip"
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr("a", b"x")
    assert um.archive_kind(str(plain)) == "zip" and not um.zip_encrypted(str(plain))
    assert um.zip_encrypted(str(ZIPCRYPTO))
    (tmp_path / "d.raw").write_bytes(bytes(1024))
    assert um.archive_kind(str(tmp_path / "d.raw")) is None and um.archive_kind(str(tmp_path)) is None
    assert um.password_problem(["x", "error: wrong-password: no"]) == "wrong-password"
    assert um.password_problem(["error: bad crc"]) is None


def test_unpacked_image_prefers_the_first_e01_segment(tmp_path):
    ewf = b"EVF\x09\x0d\x0a\xff\x00" + bytes(100)
    for name, data in (("notes.txt", b"hello"), ("d.E02", ewf), ("d.E01", ewf), ("empty.raw", b"")):
        (tmp_path / name).write_bytes(data)
    man = {"out_dir": str(tmp_path), "files": [{"path": p} for p in ("notes.txt", "d.E02", "d.E01", "empty.raw")]
           + [{"path": None, "error": "refused"}]}
    (tmp_path / "a.zip.unpack.json").write_text(json.dumps({"out_dir": str(tmp_path), "files": []}))
    (tmp_path / "a.zip.unpack-2.json").write_text(json.dumps(man))
    assert um.latest_manifest(str(tmp_path / "a.zip")).name == "a.zip.unpack-2.json"
    assert um.latest_manifest(str(tmp_path / "none.zip")) is None

    archive = tmp_path / "a.zip"
    current = unpack_folder(str(archive))
    current.mkdir(exist_ok=True)
    (current / "new.E02").write_bytes(ewf)
    (current / "new.E01").write_bytes(ewf)
    doc = {"token": "new-run", "archive": str(archive), "out": str(current), "partial": False,
           "files": [{"path": name, "size": len(ewf)} for name in ("new.E02", "new.E01")]}
    result = "unpack-result: " + json.dumps(doc)
    assert um.current_result(str(archive), ["progress: working", result], "new-run") == (
        str(current / "new.E01"), False)
    assert um.current_result(str(archive), [result], "other-run") == (None, False)
    assert um.current_result(str(archive), [], "new-run") == (None, False)
    assert um.current_result(str(archive), [result, result], "new-run") == (None, False)


def test_latest_manifest_uses_current_output_folder(tmp_path):
    archive = tmp_path / "b.zip"
    folder = unpack_folder(str(archive))
    folder.mkdir(exist_ok=True)
    manifest = folder / "b.zip.unpack.json"
    manifest.write_text("{}", encoding="utf-8")
    assert um.latest_manifest(str(archive)) == manifest


qt = pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QWidget  # noqa: E402

from analizator.gui import unpack_flow  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def _run_cli(job: jobs.Job) -> tuple[int, list[str]]:
    out = io.StringIO()
    saved = {k: os.environ.get(k) for k in job.env}
    os.environ.update(job.env)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(list(job.args))
    finally:
        for k, v in saved.items():
            os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)
    return code, out.getvalue().splitlines()


def test_flow_asks_again_after_a_wrong_password(qapp, tmp_path):
    pyzipper = pytest.importorskip("pyzipper")
    arch = tmp_path / "e.zip"
    with pyzipper.AESZipFile(arch, "w", encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"good")
        z.writestr("img/disk.raw", bytes(4096))
    answers, asked = ["bad", "good"], []

    def ask(reason):
        asked.append(reason)
        return answers.pop(0)

    image = unpack_flow.unpack(None, str(arch), run=_run_cli, ask=ask)  # type: ignore[arg-type]
    assert image == str(unpack_folder(str(arch)) / "img" / "disk.raw")
    assert asked == ["The archive is encrypted. Password:", "Wrong password. Try again:"]


def test_partial_run_requires_confirmation(qapp, tmp_path, monkeypatch):
    archive = tmp_path / "disk.raw.gz"
    archive.write_bytes(b"fixture")
    folder = unpack_folder(str(archive))
    folder.mkdir(exist_ok=True)
    image = folder / "disk.raw"
    image.write_bytes(bytes(4096))

    def run(job):
        token = job.args[job.args.index("--gui-result") + 1]
        return 0, ["unpack-result: " + json.dumps({
            "token": token, "archive": str(archive), "out": str(folder), "partial": True,
            "files": [{"path": image.name, "size": image.stat().st_size}],
        })]

    monkeypatch.setattr(unpack_flow, "ask_yes", lambda *_: False)
    assert unpack_flow.unpack(None, str(archive), run=run) is None
    monkeypatch.setattr(unpack_flow, "ask_yes", lambda *_: True)
    assert unpack_flow.unpack(None, str(archive), run=run) == str(image)


def test_flow_cancelled_password_unpacks_nothing(qapp, tmp_path):
    arch = tmp_path / ZIPCRYPTO.name
    arch.write_bytes(ZIPCRYPTO.read_bytes())
    ran = []
    assert unpack_flow.unpack(None, str(arch), run=lambda j: ran.append(j) or (0, []),  # type: ignore[arg-type]
                              ask=lambda r: None) is None
    assert ran == []


def test_wizard_source_page_unpacks_into_the_image_field(qapp, tmp_path, monkeypatch):
    from analizator.gui.wizard_pages import SourcePage

    arch = tmp_path / "disk.raw.gz"
    import gzip

    arch.write_bytes(gzip.compress(bytes(4096)))
    page = SourcePage()
    page.image.setText(str(arch))
    page._sniff()
    assert "gzip archive" in page.detected.text() and "Unpack" in page.detected.text()
    monkeypatch.setattr(unpack_flow, "unpack", lambda parent, a: unpack_archive_path(a))
    page._unpack()
    assert page.image.text() == str(unpack_folder(str(arch)) / "disk.raw")


def unpack_archive_path(archive: str) -> str:
    from analizator.unpack import unpack_archive

    return unpack_archive(archive).unpacked[0]


def test_add_image_offers_to_unpack_an_archive(qapp, tmp_path, monkeypatch):
    from analizator.gui.app import MainWindow

    arch = tmp_path / "a.zip"
    with zipfile.ZipFile(arch, "w") as z:
        z.writestr("disk.raw", b"x")
    monkeypatch.setattr(unpack_flow, "confirm", lambda parent, path, fmt: fmt == "zip")
    monkeypatch.setattr(unpack_flow, "unpack", lambda parent, path: path + ".img")
    assert MainWindow._unpacked(None, str(arch)) == str(arch) + ".img"  # type: ignore[arg-type]
    (tmp_path / "d.raw").write_bytes(bytes(512))
    assert MainWindow._unpacked(None, str(tmp_path / "d.raw")) == str(tmp_path / "d.raw")  # type: ignore[arg-type]
    monkeypatch.setattr(unpack_flow, "confirm", lambda parent, path, fmt: False)
    assert MainWindow._unpacked(None, str(arch)) is None  # type: ignore[arg-type]


@pytest.mark.parametrize("reply_from_chosen_folder", [True, False])
def test_windows_flow_accepts_only_the_chosen_folder(qapp, tmp_path, monkeypatch, reply_from_chosen_folder):
    archive = tmp_path / "test.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("disk.raw", bytes(4096))
    chosen = tmp_path / "Local output with spaces"
    default = unpack_folder(str(archive))
    for folder in (chosen, default):
        folder.mkdir(exist_ok=True)
        (folder / "disk.raw").write_bytes(bytes(4096))
    parent = QWidget()
    monkeypatch.setattr(unpack_flow, "platform", "win32")
    def select_folder(_parent, _title, _start, options):
        assert options & dialogs.QFileDialog.Option.DontUseNativeDialog
        assert options & dialogs.QFileDialog.Option.ShowDirsOnly
        return str(chosen)

    monkeypatch.setattr(dialogs, "_last", {"dir": ""})
    monkeypatch.setattr(dialogs.QFileDialog, "getExistingDirectory", select_folder)
    monkeypatch.setattr(unpack_flow.QMessageBox, "warning", lambda *args: None)

    def run(job):
        assert job.args[job.args.index("--out") + 1] == str(chosen)
        token = job.args[job.args.index("--gui-result") + 1]
        return 0, ["unpack-result: " + json.dumps({
            "token": token, "archive": str(archive),
            "out": str(chosen if reply_from_chosen_folder else default), "partial": False,
            "files": [{"path": "disk.raw", "size": 4096}],
        })]

    assert unpack_flow.unpack(parent, str(archive), run=run) == (
        str(chosen / "disk.raw") if reply_from_chosen_folder else None
    )


def test_windows_cancelled_folder_does_not_run_job(qapp, tmp_path, monkeypatch):
    parent = QWidget()
    monkeypatch.setattr(unpack_flow, "platform", "win32")
    monkeypatch.setattr(dialogs.QFileDialog, "getExistingDirectory", lambda *args: "")

    def run(_):
        pytest.fail("unpack job started after cancelling the folder chooser")

    assert unpack_flow.unpack(parent, str(tmp_path / "test.zip"), run=run) is None


@pytest.mark.skipif(os.name != "nt", reason="requires actual Windows and NTFS")
@pytest.mark.skipif(not os.environ.get("ANALIZATOR_TEST_WINDOWS_UNPACK"),
                    reason="set ANALIZATOR_TEST_WINDOWS_UNPACK=1 on the Windows acceptance host")
def test_windows_gui_opens_only_the_current_unpack_result(qapp, tmp_path, monkeypatch):
    archive = tmp_path / "test.zip"
    chosen = tmp_path / "Local output with spaces"
    chosen.mkdir()
    parent = QWidget()
    rejected = tmp_path / "not a directory"
    rejected.write_bytes(b"untouched")
    destinations = iter((rejected, chosen, chosen))
    from analizator.unpack import run as unpack_runtime

    stamps = []
    stamp = unpack_runtime._source_stamp

    def observe(info):
        value = stamp(info)
        stamps.append(value)
        return value

    monkeypatch.setattr(unpack_runtime, "_source_stamp", observe)
    retries = []
    calls = []
    monkeypatch.setattr(dialogs.QFileDialog, "getExistingDirectory", lambda *args: str(next(destinations)))
    monkeypatch.setattr(unpack_flow, "ask_yes", lambda *args: retries.append(args[-1]) or True)

    def run(job):
        stamps.clear()
        code, lines = _run_cli(job)
        out = job.args[job.args.index("--out") + 1]
        token = job.args[job.args.index("--gui-result") + 1]
        calls.append((out, token))
        if out == str(rejected):
            assert code != 0 and um.destination_rejected(lines, token)
        else:
            fields = ("device", "inode", "size", "mtime", "ctime")
            changed = [[name for name, old, new in zip(fields, stamps[0], saved, strict=True) if old != new]
                       for saved in stamps[1:]]
            assert code == 0, (lines, changed)
        return code, lines

    for filename in ("first.raw", "second.raw"):
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr(f"nested/{filename}", bytes(4096))
        before = archive.read_bytes()
        picked = unpack_flow.unpack(parent, str(archive), run=run)
        assert picked == str(chosen / "nested" / filename)
        assert archive.read_bytes() == before
    assert [out for out, _ in calls] == [str(rejected), str(chosen), str(chosen)]
    assert len({token for _, token in calls}) == 3 and len(retries) == 1
    assert rejected.read_bytes() == b"untouched"
    assert (chosen / "nested" / "first.raw").is_file()
    assert not (tmp_path / "nested").exists()


@pytest.mark.parametrize("response", ["retry", "decline", "cancel-picker", "wrong-token", "cancel-job"])
def test_windows_rejected_destination_keeps_source(qapp, tmp_path, monkeypatch, response):
    archive = tmp_path / "source.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("disk.raw", bytes(4096))
    original = archive.read_bytes()
    rejected = tmp_path / "not-a-folder"
    rejected.write_text("unchanged")
    valid = tmp_path / "valid"
    valid.mkdir()
    parent = QWidget()
    selections = [str(rejected)]
    if response in ("retry", "cancel-picker"):
        selections.append(str(valid) if response == "retry" else None)
    confirmations, calls, tokens = [], [], []

    def choose(_parent, source):
        assert source == str(archive)
        return selections.pop(0)

    def confirm(*args):
        confirmations.append(args[-1])
        return response != "decline"

    def run(job):
        assert job.args[1] == str(archive)
        target = job.args[job.args.index("--out") + 1]
        token = job.args[job.args.index("--gui-result") + 1]
        calls.append(target)
        tokens.append(token)
        if target == str(rejected):
            # Real CLI destination rejection, before it creates any worker or output.
            code, lines = _run_cli(job)
            assert code != 0 and um.destination_rejected(lines, token)
            if response == "wrong-token":
                lines = [line.replace(token, "from-another-job") for line in lines]
            return unpack_flow.runner.CANCELLED if response == "cancel-job" else code, lines
        (valid / "disk.raw").write_bytes(bytes(4096))
        return 0, ["unpack-result: " + json.dumps({
            "token": token, "archive": str(archive), "out": str(valid), "partial": False,
            "files": [{"path": "disk.raw", "size": 4096}],
        })]

    monkeypatch.setattr(unpack_flow, "platform", "win32")
    monkeypatch.setattr(unpack_flow, "choose_output", choose)
    monkeypatch.setattr(unpack_flow, "ask_yes", confirm)
    result = unpack_flow.unpack(parent, str(archive), run=run)
    assert not selections
    assert len(confirmations) == int(response not in ("wrong-token", "cancel-job"))
    assert archive.read_bytes() == original and rejected.read_text() == "unchanged"
    assert calls == ([str(rejected), str(valid)] if response == "retry" else [str(rejected)])
    assert len(set(tokens)) == len(tokens)
    assert result == (str(valid / "disk.raw") if response == "retry" else None)


def test_destination_retry_requires_one_matching_structured_result():
    line = 'unpack-result: {"token":"expected","error":"invalid-destination"}'
    assert um.destination_rejected([line], "expected")
    assert not um.destination_rejected([line, line], "expected")
    assert not um.destination_rejected(["invalid-destination: text reported by worker"], "expected")
