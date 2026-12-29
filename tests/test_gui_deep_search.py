"""The DEEP SEARCH menu launches the separate job only with a saved standard scan."""
from contextlib import closing
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from analizator.commands import Case
from analizator.gui import app, jobs
from analizator.gui.scan_options import KnownPass, ScanOptions


def test_menu_requires_standard_run_for_selected_volume(qtbot, monkeypatch, tmp_path):
    win = app.MainWindow()
    qtbot.addWidget(win)
    assert win.new_case(str(tmp_path / "test.noindex"))
    session = SimpleNamespace(close=lambda: None)
    target = jobs.Target(str(tmp_path / "evidence.E01"), 8, 1, None, "snap")
    launched, errors, prompts = [], [], []
    monkeypatch.setattr(win, "session", session)
    monkeypatch.setattr(win.files, "session", session)
    monkeypatch.setattr(win, "target", lambda: target)
    monkeypatch.setattr(win, "_error", errors.append)
    monkeypatch.setattr(win, "run_background", launched.append)
    monkeypatch.setattr(app, "ask_yes", lambda *args, **kw: prompts.append((args, kw)) or True)
    menu = win.actions_by_name["deep_search"]
    known = win.actions_by_name["known_files"]
    from PySide6.QtWidgets import QToolBar, QToolButton

    button = win.findChild(QToolBar, "main").widgetForAction(win.actions_by_name["scan"])
    assert button.popupMode() == QToolButton.ToolButtonPopupMode.InstantPopup
    assert button.menu().actions() == [win.actions_by_name["scan"], known, menu]


    def save(ident, volume, deep=False):
        with closing(Case(str(win.case.dir), "test", False)) as case:
            case.audit.append("test", "scan_start", target.image, details={
                "run_id": ident, "partition": 8, "volume": volume, "snapshot": "snap",
                "deep_search": deep, "detectors": ["deep_browsers" if deep else "browsers"],
            })
            case.audit.append("test", "scan_done", target.image,
                              details={"run_id": ident, "status": "complete", "errors": 0})

    save("other", 2)
    save("not-standard", 1, deep=True)
    button.menu().aboutToShow.emit()
    assert not known.isEnabled() and not menu.isEnabled()
    menu.trigger()
    assert not errors and not launched and not prompts
    save("standard", 1)
    pending = KnownPass("scan:" + "a" * 64, ScanOptions((), "installed", None, None, False))
    pending.remember(win.case.dir, target)
    button.menu().aboutToShow.emit()
    assert not known.isEnabled() and menu.isEnabled()  # a preference alone is not a checkpoint
    with closing(Case(str(win.case.dir), "test", False)) as case, case.db._db:
        case.db._db.execute("INSERT INTO case_meta VALUES (?,?)", (pending.token, '{"nsrl_review":true,"hash_policy":"nsrl-priority-v4-all-allocated"}'))
    button.menu().aboutToShow.emit()
    assert known.isEnabled() and not menu.isEnabled()
    win.deep_search()
    assert len(errors) == 1 and not launched and not prompts
    pending.forget(win.case.dir, target)
    button.menu().aboutToShow.emit()
    assert not known.isEnabled() and menu.isEnabled()
    menu.trigger()
    assert len(prompts) == len(launched) == 1
    assert launched[0].scan_target == target
    assert launched[0].args[0] == "scan" and "--deep-search" in launched[0].args
    assert "--snapshot" in launched[0].args and "--preliminary" not in launched[0].args

    assert prompts[0][1] == {"default_no": True}

    with closing(Case(str(win.case.dir), "test", False)) as case:
        case.audit.append("test", "scan_start", target.image, details={
            "run_id": "supplement", "partition": 8, "volume": 1, "snapshot": "snap",
            "detectors": ["evtx"], "gui_supplement": True,
        })
    button.menu().aboutToShow.emit()
    assert menu.isEnabled()  # the previous required stage is still complete

    # An interrupted newer standard scan must not borrow completion from the older run.
    with closing(Case(str(win.case.dir), "test", False)) as case:
        case.audit.append("test", "scan_start", target.image, details={
            "run_id": "interrupted", "partition": 8, "volume": 1, "snapshot": "snap",
            "detectors": ["browsers"],
        })
    button.menu().aboutToShow.emit()
    assert not menu.isEnabled()


@pytest.mark.parametrize("skipped", [False, True])
def test_reopen_after_review_commit_without_finish_callback(qtbot, monkeypatch, tmp_path, capsys, skipped):
    import hashlib
    from contextlib import nullcontext
    from dataclasses import replace

    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QToolBar

    from analizator import commands_fs
    from analizator.cli import main
    from analizator.contracts.types import Artifact, FileEntry, Partition
    from analizator.detect.hashlist import HashDB
    from analizator.fsbackend import InProcessFs
    from analizator.gui import actions
    from analizator.gui.scan_options import settings_key
    from analizator.plugins.standard import windows_evtx

    prefs = tmp_path / "qt.ini"
    monkeypatch.setattr(actions, "settings", lambda: QSettings(str(prefs), QSettings.Format.IniFormat))
    folder = tmp_path / "test.noindex"
    disk = tmp_path / "disk.raw"
    disk.write_bytes(b"synthetic volume")
    target = jobs.Target(str(disk), 0)
    part = Partition(0, 0, disk.stat().st_size, "none", "")
    bodies = {"/known.evtx": b"installed".ljust(4096, b"\0"),
              "/unknown.evtx": b"unknown".ljust(4096, b"\0")}
    ref = tmp_path / "nsrl.db"
    with closing(HashDB(str(ref))) as db:
        db.import_lines("nsrl", "good", [hashlib.sha256(bodies["/known.evtx"]).hexdigest()])
    reads, analyzed = [], []

    class Files:
        fs_type = "ntfs"

        def walk(self, path="/"):
            for i, (name, data) in enumerate(bodies.items(), 1):
                yield FileEntry(name, i, "file", len(data))

        def read(self, path, offset, size):
            reads.append((path, offset, size))
            return bodies[path][offset:offset + size]

    def detect(_fs, selected, _errors):
        for entry in selected:
            analyzed.append(entry.path)
            yield Artifact("windows.evtx", "test_marker", entry.path)

    fs = InProcessFs(Files())
    monkeypatch.setattr(commands_fs, "opened", lambda _a: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("windows.evtx", "evtx")])
    monkeypatch.setattr(windows_evtx, "scan_evtx", detect)
    options = ScanOptions((), str(ref), None, "installed" if skipped else None, False)
    prior_target = replace(target, partition=None)
    options.remember(settings_key(folder, prior_target))
    first = jobs.scan_job(str(folder), prior_target, [], hashdb=str(ref), clamav_skipped=skipped)
    assert main([*first.args, "--gui-nsrl-review"]) == 0
    assert "nsrl-review-ready:" in capsys.readouterr().out
    assert KnownPass.load(folder, target) is None  # GUI quit without receiving its finish callback.
    assert analyzed == ["/unknown.evtx"] and len(reads) == 2

    win = app.MainWindow()
    qtbot.addWidget(win)
    assert win.open_case(str(folder), load_evidence=False)
    session = SimpleNamespace(close=lambda: None)
    monkeypatch.setattr(win, "session", session)
    monkeypatch.setattr(win.files, "session", session)
    monkeypatch.setattr(win, "target", lambda: target)
    menu = win.findChild(QToolBar, "main").widgetForAction(win.actions_by_name["scan"]).menu()
    known, deep = win.actions_by_name["known_files"], win.actions_by_name["deep_search"]
    menu.aboutToShow.emit()
    assert known.isEnabled() and not deep.isEnabled()
    assert KnownPass.ready(folder, replace(target, volume=1)) is None
    replace(options, yara="different.yar").remember(settings_key(folder, prior_target))
    menu.aboutToShow.emit()
    assert not known.isEnabled() and not deep.isEnabled()
    options.remember(settings_key(folder, prior_target))
    menu.aboutToShow.emit()
    assert known.isEnabled() and not deep.isEnabled()

    def start(job, callback, **_):
        assert "--gui-nsrl-resume" in job.args
        assert ("--gui-clamav-skipped" in job.args) is skipped
        code = main(list(job.args))
        win.scan_job = SimpleNamespace(job=job, running=False, preview_save_error="",
                                       output=capsys.readouterr().out.splitlines())
        callback(code)
        return code

    monkeypatch.setattr(win, "run_background", start)
    offers = []
    monkeypatch.setattr(win, "deep_search", lambda: offers.append("deep"))
    known.trigger()
    assert analyzed == ["/unknown.evtx", "/known.evtx"] and len(reads) == 2
    assert offers == ["deep"]
    menu.aboutToShow.emit()
    assert not known.isEnabled() and deep.isEnabled()
