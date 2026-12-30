import json

from analizator.gui.process_tree import build, matches

SOURCE = dict(evidence_id=1, path_key="a" * 64, partition=9, volume=0, shadow=None, snapshot=None)
A = "12345678-2222-3333-4444-555555555555"
B = "87654321-2222-3333-4444-555555555555"


def event(ident, code, host="PC", **fields):
    security = code >= 4688
    data = {"provider": "Microsoft-Windows-Security-Auditing" if security else "Microsoft-Windows-Sysmon",
            "channel": "Security" if security else "Microsoft-Windows-Sysmon/Operational",
            "event_id": code, "computer": host, "fields": fields}
    return {"id": ident, "module": "windows.evtx", "kind": "evtx_event", "_source_origin": SOURCE,
            "ts_ns": ident, "detail": json.dumps(data)}


def test_file_writer_and_parent_with_download():
    rows = [event(1, 1, ProcessGuid=A, Image=r"C:\browser.exe"),
            event(2, 1, ProcessGuid=B, ParentProcessGuid="{" + A + "}", Image=r"C:\shell.exe"),
            event(3, 22, ProcessGuid=B, QueryName="example.invalid"),
            event(4, 11, ProcessGuid=B, TargetFilename=r"C:\Temp\result.cmd"),
            event(5, 11, ProcessGuid=B, TargetFilename=r"C:\Other\result.cmd"),
            {"id": 6, "module": "browser", "kind": "browser_download", "_source_origin": SOURCE,
             "detail": json.dumps({"target_path": "C:/shell.exe", "urls": ["https://example.invalid/"]})}]
    tree = build(rows[::-1], SOURCE, "/temp/RESULT.cmd")
    assert [e.row["id"] for _, e in tree.focus] == [4]
    assert tree.nodes["pc", A].children == [("pc", B)]
    assert [e.code for e in tree.nodes["pc", B].events] == [1, 22, 11, 11]
    assert [d["row"]["id"] for d in tree.downloads] == [6]
    assert not matches("D:/Temp/result.cmd", "C:/Temp/result.cmd")


def test_isolation_stub_and_zero_guid():
    rows = [event(1, 1, host="other", ProcessGuid=A),
            event(2, 1, ProcessGuid=B, ParentProcessGuid=A, ParentImage="browser.exe"),
            {**event(3, 1, ProcessGuid=A), "_source_origin": {**SOURCE, "shadow": 3}},
            event(4, 11, ProcessGuid="00000000-0000-0000-0000-000000000000")]
    tree = build(rows, SOURCE, selected=2)
    assert tree.nodes["pc", A].start is None
    assert not tree.nodes["other", A].children
    assert tree.incomplete == 1
    assert not build(rows, None).nodes


def test_security_parent_requires_active_pid_and_path():
    child = dict(ProcessId="0x10", ParentProcessName="C:/a.exe", NewProcessId=123)
    rows = [event(1, 4688, NewProcessId=16, NewProcessName=r"C:\a.exe"),
            event(2, 4688, **child), event(3, 4689, ProcessId=16), event(4, 4688, **child)]
    tree = build(rows[::-1], SOURCE)
    assert tree.nodes["pc", "4688/#2"].uncertain
    assert tree.nodes["pc", "4688/#4"].parent is None


def test_equal_timestamp_cycle_is_broken():
    rows = [event(1, 1, ProcessGuid=A, ParentProcessGuid=B),
            {**event(2, 1, ProcessGuid=B, ParentProcessGuid=A), "ts_ns": 1}]
    assert all(n.conflict and not n.parent for n in build(rows, SOURCE).nodes.values())


def test_tree_expands_to_file_writer(request):
    import pytest

    pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    from PySide6.QtWidgets import QWidget

    qtbot = request.getfixturevalue("qtbot")

    from analizator.gui.process_tree_view import ProcessTree

    rows = [event(1, 1, ProcessGuid=A, Image="browser.exe"),
            event(2, 1, ProcessGuid=B, ParentProcessGuid=A, Image="child.exe", CommandLine="child.exe test"),
            event(3, 11, ProcessGuid=B, TargetFilename="C:/Temp/file.txt")]
    owner = QWidget()
    qtbot.addWidget(owner)
    dialog = ProcessTree(owner, build(rows, SOURCE, "/Temp/file.txt"), "/Temp/file.txt", None)
    qtbot.addWidget(dialog)
    assert dialog.tree.currentItem().parent().text(0) == "browser.exe"
    assert dialog.current_event.row["id"] == 3
    assert "child.exe test" in dialog.details.toPlainText()


def test_relative_navigation_and_context_menu(request):
    import pytest

    pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QWidget

    from analizator.gui.i18n import tr
    from analizator.gui.process_tree_view import ProcessTree

    qtbot = request.getfixturevalue("qtbot")
    other = "abcdef12-2222-3333-4444-555555555555"
    rows = [event(1, 1, ProcessGuid=A, Image="browser.exe"),
            event(2, 1, ProcessGuid=B, ParentProcessGuid=A, Image="child.exe"),
            event(3, 1, ProcessGuid=other, ParentProcessGuid=A, Image="helper.exe")]
    owner = QWidget()
    qtbot.addWidget(owner)
    dialog = ProcessTree(owner, build(rows, SOURCE, selected=1), "", 1, "child")
    qtbot.addWidget(dialog)
    dialog.show()
    assert dialog.relatives.count() == 2
    dialog.relatives.activated.emit(1)
    assert dialog.current_event.row["id"] == 3

    def choose_parent():
        menu = QApplication.activePopupWidget()
        menu.close()
        next(a for a in menu.actions() if a.text() == tr("Show parent process")).trigger()

    QTimer.singleShot(0, choose_parent)
    dialog._menu(dialog.tree.visualItemRect(dialog.items["pc", B]).center())
    assert dialog.current_event.row["id"] == 1
    assert "child.exe" in dialog.notice.text()
    dialog._navigate(("pc", A), "parent")
    assert dialog.notice.text() == tr("No recorded parent for this process.")
    dialog._navigate(("pc", B), "child")
    assert dialog.notice.text() == tr("No recorded children for this process.")
