import gzip
import hashlib
import io
import json
import subprocess
import sys
import zipfile

import pytest

from analizator.vm import host
from analizator.vm import protocol as p
from analizator.worker.tasks import vm_sample

PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Annot /A << /S /URI /URI (https://example.test/) >> >>\nendobj\n%%EOF\n"


def zipped(entries):
    with io.BytesIO() as data:
        with zipfile.ZipFile(data, "w") as archive:
            for name, value in entries:
                archive.writestr(name, value)
        return data.getvalue()


def report(sample):
    return {"size": len(sample), "sha256": hashlib.sha256(sample).hexdigest(),
            "format": "zip", "engines": {name: {"checked": 1, "findings": [], "status": "complete"}
                                         for name in p.ENGINES}}


def test_static_and_yara_walk_nested_zip_and_gzip_without_execution():
    sample = zipped([("document", gzip.compress(PDF)), ("program.exe", b"MZtest")])
    result = vm_sample.analyse(sample, "static")
    assert result["format"] == "zip"
    assert result["result"]["checked"] == 3
    assert any("URI" in item for item in result["result"]["findings"])
    assert any("not executed" in item for item in result["result"]["findings"])
    seen = []
    result = vm_sample.analyse(sample, "yara", lambda data, _: (seen.append(data) or [], []))
    assert PDF in seen and b"MZtest" in seen and result["result"]["checked"] == 4
    seen.clear()
    vm_sample.analyse(sample, "clamav", lambda data, _: (seen.append(data) or [], []))
    assert seen[0] == sample and gzip.decompress(seen[1]) == PDF and seen[2:] == [PDF, b"MZtest"]


def test_member_limits_and_broken_archive_are_partial(monkeypatch):
    monkeypatch.setattr(vm_sample, "MAX_MEMBER", 5)
    result = vm_sample.analyse(zipped([("long", b"0" * 6)]), "static")
    assert result["result"]["status"] == "partial" and result["result"]["checked"] == 1
    assert vm_sample.analyse(b"PK\x03\x04broken", "static")["result"]["status"] == "partial"


def test_report_mutations_rejected():
    sample = b"abc"
    full = report(sample)
    raw = json.dumps(full).encode()
    assert p.decode_report(raw, sample) == full
    with pytest.raises(ValueError):
        p.decode_report(raw, b"other")
    with pytest.raises(ValueError):
        p.decode_report(raw.replace(b'"size": 3', b'"size": 3, "size": 3'), sample)
    full["engines"]["static"]["findings"] = ["embedded\nnewline"]
    with pytest.raises(ValueError):
        p.decode_report(json.dumps(full).encode(), sample)
    with pytest.raises(ValueError):
        p.read_frame(io.BytesIO(p.header(b"SAMP", p.MAX_SAMPLE + 1)), b"SAMP", p.MAX_SAMPLE)


@pytest.mark.parametrize("good", (True, False))
def test_host_pipe_handshake_and_response(good):
    sample = b"x" * (512 << 10)
    r = json.dumps(report(sample)).encode()
    child = (
        "import sys,struct\n"
        "o=sys.stdout.buffer; i=sys.stdin.buffer\n"
        "o.write(b'AVM1'); o.flush()\n"
        "tag, size = struct.unpack('>4sI', i.read(8))\n"
        "assert tag == b'SAMP' and i.read(size) == b'x'*size\n"
        f"o.write({p.header(b'RSLT',len(r) if good else p.MAX_REPLY + 1)!r}); o.flush()\n"
        f"o.write({r!r}); o.flush()\n"
    )
    with subprocess.Popen([sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        exchange = host._pipe_exchange if sys.platform == "win32" else host.exchange
        if good:
            assert p.decode_report(exchange(child, sample, 5), sample) == report(sample)
        else:
            with pytest.raises(ValueError, match="reply frame"):
                exchange(child, sample, 5)


def test_current_target_only_for_deduplicated_queue():
    pytest.importorskip("PySide6")
    from analizator.gui.jobs import Target
    from analizator.gui.vm_scan import queue_rows

    target = Target("/path/image.E01", 7, 0)
    origin = {"path_key": hashlib.sha256(target.image.encode()).hexdigest(), "partition": 7, "volume": 0}
    matching = {"_vm_candidate": {"origin": origin, "path": "/foo.zip", "sha256": "a" * 64}}
    different = {"_vm_candidate": {**matching["_vm_candidate"], "origin": {**origin, "partition": 9}}}
    assert list(queue_rows([matching, matching, different, {}], target)) == [("/foo.zip", "a" * 64)]


def test_cli_binds_the_exact_sample_and_ever_only_passes_bytes(tmp_path, monkeypatch, capsys):
    from argparse import Namespace
    from contextlib import contextmanager
    from types import SimpleNamespace

    from analizator import commands_fs, commands_vm
    from analizator.fsbackend import WorkerFs

    source = tmp_path / "fixture.raw"
    source.write_bytes(b"synthetic volume")
    fs = object.__new__(WorkerFs)
    content = b"sample bytes only"
    metadata = SimpleNamespace(allocated=True, size=len(content), kind="file")
    monkeypatch.setattr(WorkerFs, "stat", lambda self, path: (metadata, {}))
    monkeypatch.setattr(WorkerFs, "read", lambda self, path, off, count: content[off:off+count])

    @contextmanager
    def opened(args):
        yield None, fs, SimpleNamespace(index=9)

    monkeypatch.setattr(commands_fs, "opened", opened)
    monkeypatch.setattr(host, "runtime", lambda: tmp_path)
    calls = []

    def sent(payload, root):
        calls.append((payload, root))
        return report(payload)

    monkeypatch.setattr(host, "analyse", sent)
    args = Namespace(path="/sample", image=str(source), expect_sha256="0" * 64)
    with pytest.raises(ValueError, match="differs"):
        commands_vm.command(args)
    assert not calls
    args.expect_sha256 = hashlib.sha256(content).hexdigest()
    assert commands_vm.command(args) == 0
    assert calls == [(content, tmp_path)]
    assert json.loads(capsys.readouterr().out)["partition"] == 9


def test_private_history_retains_known_and_unconfirmed_attempts(tmp_path):
    import os

    from analizator.vm import history

    case = tmp_path / "example.noindex"
    case.mkdir()
    (case / "case.db").touch()
    assert history.rows(case) == []
    a, b = "a" * 32, "b" * 32
    args = {"image": "image.E01", "path": "/test.zip", "digest": "1" * 64, "partition": 9,
            "volume": 0, "snapshot": None, "shadow": 2}
    history.start(case, a, **args)
    history.start(case, b, **args)
    assert history.rows(case)[0]["status"] == "pending"
    history.finish(case, a, "complete", report(b"sample"))
    history.finish(case, a, "cancelled")  # late cancel cannot replace a finished report
    history.finish(case, b, "cancelled")
    assert {row["status"] for row in history.rows(case)} == {"complete", "cancelled"}
    assert history.result(case, a) == report(b"sample")
    assert history.result(case, b) is None
    if os.name == "posix":
        assert (case / history.NAME).stat().st_mode & 0o077 == 0


def test_vm_history_tab_loads_result_without_image(tmp_path, qtbot):
    pytest.importorskip("PySide6")
    from analizator.gui.vm_scan import HistoryTab
    from analizator.vm import history

    case = tmp_path / "one.noindex"
    case.mkdir()
    (case / "case.db").touch()
    history.start(case, "a" * 32, image="image.E01", path="/file.pdf", digest="1" * 64,
                  partition=9, volume=0, snapshot=None, shadow=None)
    tab = HistoryTab()
    qtbot.addWidget(tab)
    tab.refresh(case, None)
    assert tab.all_rows[0]["state"] == "Brak potwierdzonego wyniku"
    tab.refresh(None, None)
    assert not tab.all_rows


def test_diagnostics_only_for_built_in_smoke_sample():
    obj = report(p.SMOKE_PDF)
    obj["startup_diagnostics"] = {"clamav": "crashed | signal 31 | runtime error"}
    assert p.decode_report(json.dumps(obj).encode(), p.SMOKE_PDF) == obj
    other = b"some other evidence"
    obj = {**report(other), "startup_diagnostics": obj["startup_diagnostics"]}
    with pytest.raises(ValueError, match="unexpected VM startup diagnostics"):
        p.decode_report(json.dumps(obj).encode(), other)
    obj = {**report(p.SMOKE_PDF), "startup_diagnostics": {"clamav": "bad\nline"}}
    with pytest.raises(ValueError, match="unexpected VM startup diagnostics"):
        p.decode_report(json.dumps(obj).encode(), p.SMOKE_PDF)


def test_guest_reports_individual_archive_hashes_engine_coverage_and_bounds(monkeypatch):
    from types import SimpleNamespace

    from analizator import commands_fs
    from analizator.contracts.types import Artifact
    from analizator.plugins.standard import clamav_scan
    from analizator.vm import guest

    sample = zipped([("nested", zipped([("same.txt", b"one"), ("same2.txt", b"two")])),
                     ("same.txt", b"three"), ("empty", b"")])
    checked = []

    def fixture_worker(_task, _limits, reader, *, params, on_artifact, sandbox, **kwargs):
        assert sandbox is True
        engine = params["engine"]

        def scan(content, label):
            checked.append((engine, content, label))
            if engine == "clamav" and content == b"two":
                return [], ["fixture limit"]
            return [], []

        on_artifact(Artifact(guest.TASK, engine, "", None, vm_sample.analyse(sample, engine, scan)))
        return SimpleNamespace(status="ok")

    monkeypatch.delenv("ANALIZATOR_VM_PACKAGED", raising=False)
    monkeypatch.setattr(guest, "run_worker", fixture_worker)
    monkeypatch.setattr(commands_fs, "_yara", lambda _: (b"rules",))
    monkeypatch.setattr(commands_fs, "_clamav", lambda *_: ({"db": "/private/fixture"},))
    monkeypatch.setattr(clamav_scan, "read_dirs", lambda _: ())
    result = guest.scan(sample)
    assert p.decode_report(json.dumps(result).encode(), sample, require_inventory=True) == result
    assert {row["id"]: row["name"] for row in result["members"]} == {
        "1": "nested", "1.1": "same.txt", "1.2": "same2.txt", "2": "same.txt", "3": "empty",
    }
    by_id = {row["id"]: row for row in result["members"]}
    for ident, contents in (("1.1", b"one"), ("1.2", b"two"), ("2", b"three"), ("3", b"")):
        assert by_id[ident]["sha256"] == hashlib.sha256(contents).hexdigest()
    assert by_id["1.2"]["engines"] == {"static": "read_only", "yara": "complete", "clamav": "partial"}
    assert by_id["3"]["engines"] == {"static": "empty", "yara": "empty", "clamav": "empty"}
    assert [content for engine, content, _ in checked if engine == "clamav"][2:] == [b"one", b"two", b"three"]
    assert result["engines"]["clamav"]["status"] == "partial"


def test_invalid_member_digest_and_ancestry_are_rejected():
    sample = b"outer"
    value = report(sample)
    value["members"] = [{"id": "1", "name": "x", "size": 1, "sha256": "a" * 64,
                         "engines": {engine: "complete" for engine in p.ENGINES}}]
    assert p.decode_report(json.dumps(value).encode(), sample) == value
    row = value["members"][0]
    for key, invalid in (("sha256", None), ("sha256", "z" * 64), ("id", "1.1"), ("name", "\n")):
        altered = {**value, "members": [{**row, key: invalid}]}
        with pytest.raises(ValueError):
            p.decode_report(json.dumps(altered).encode(), sample)


def test_archive_member_table_offers_exact_sha256_under_right_click(qtbot):
    pytest.importorskip("PySide6")
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QMenu, QTableWidget, QWidget

    from analizator.gui.vm_scan import _show_vm_report

    parent = QWidget()
    qtbot.addWidget(parent)
    sample = b"outer"
    value = report(sample)
    digest = hashlib.sha256(b"x").hexdigest()
    value["members"] = [{"id": "1", "name": "file.txt", "size": 1, "sha256": digest,
                         "engines": {engine: "complete" for engine in p.ENGINES}}]
    seen = []

    def inspect():
        dialog = QApplication.activeModalWidget()
        table = dialog.findChild(QTableWidget)
        seen.append((table.item(0, 1).text(), table.item(0, 6).text()))
        def copy():
            menu = QApplication.activePopupWidget()
            assert isinstance(menu, QMenu)
            menu.actions()[0].trigger()
            menu.close()
        QTimer.singleShot(0, copy)
        table.customContextMenuRequested.emit(table.visualItemRect(table.item(0, 3)).center())
        seen.append(QApplication.clipboard().text())
        dialog.reject()

    QTimer.singleShot(0, inspect)
    _show_vm_report(parent, "/outer.zip", value)
    assert seen == [("file.txt", "sprawdzono"), digest]


def test_clamav_continues_to_next_address_after_member_read_failure(monkeypatch):
    from types import SimpleNamespace

    checked = []
    first = zipped([("fixture", b"fixture")])

    def fail():
        raise OSError("fixture damaged member")

    def members(*_):
        yield "unreadable.txt", 5, "ready", fail
        yield "other.txt", 3, "ready", lambda: SimpleNamespace(stream=io.BytesIO(b"abc"))

    monkeypatch.setattr(vm_sample, "_members", members)
    result = vm_sample.analyse(first, "clamav", lambda data, _: (checked.append(data) or [], []))
    assert checked == [first, b"abc"]
    assert result["result"]["status"] == "partial"
    assert result["members"][0]["status"] == "read_error" and result["members"][0]["sha256"] is None
    assert result["members"][1]["sha256"] == hashlib.sha256(b"abc").hexdigest()



def test_live_guest_requires_inventory_revision_but_old_report_remains_viewable():
    sample = b"old"
    old = report(sample)
    raw = json.dumps(old).encode()
    assert p.decode_report(raw, sample) == old
    with pytest.raises(ValueError, match="Outdated VM guest"):
        p.decode_report(raw, sample, require_inventory=True)
    latest = {**old, "inventory_version": p.INVENTORY_VERSION, "members": []}
    assert p.decode_report(json.dumps(latest).encode(), sample, require_inventory=True) == latest


@pytest.mark.parametrize("documents", [False, True])
def test_host_rejects_old_vm_for_both_archive_modes(monkeypatch, tmp_path, documents):
    from types import SimpleNamespace

    monkeypatch.setattr(host, "validate_root", lambda path: path)
    monkeypatch.setattr(host.backend, "current", lambda: ("apple", "arm64"))
    monkeypatch.setattr(host.subprocess, "Popen", lambda *args, **kwargs: SimpleNamespace(
        poll=lambda: 0, wait=lambda timeout: 0, stdin=None, stdout=None))
    sample = zipped([("x.txt", b"fixture")])
    monkeypatch.setattr(host, "exchange", lambda *_args, **_kwargs: json.dumps(report(sample)).encode())
    with pytest.raises(ValueError, match="Outdated VM guest"):
        host.analyse(sample, tmp_path, documents=documents)


def test_archive_coverage_cannot_claim_complete_when_member_was_skipped():
    sample = b"outer"
    value = report(sample)
    value["members"] = [{"id": "1", "name": "x", "size": 1, "sha256": "a" * 64,
                         "engines": {"static": "complete", "yara": "complete", "clamav": "skipped_access"}}]
    with pytest.raises(ValueError, match="inconsistent VM archive coverage"):
        p.decode_report(json.dumps(value).encode(), sample)
    value["engines"]["clamav"]["status"] = "partial"
    assert p.decode_report(json.dumps(value).encode(), sample) == value


def test_vm_archive_shortcut_name_matching_is_local_to_this_archive():
    import io
    import zipfile

    from analizator.worker.tasks.vm_sample import analyse

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("a/Photos.lnk", b"inert")
        archive.writestr("a/photos/", b"")
        archive.writestr("b/Photos.lnk", b"inert")
    report = analyse(stream.getvalue(), "static", documents=True)
    hits = [line for line in report["result"]["findings"] if "sibling folder" in line]
    assert len(hits) == 1 and "a/Photos.lnk" in hits[0]
