"""Exercise the actual Qt tree and evidence table without a display or case image."""
import json
from types import SimpleNamespace

import pytest


@pytest.mark.integration
@pytest.mark.parametrize(("lang", "labels"), [
    ("en", ("Credentials validated", "Validation failed", "Validation unknown")),
    ("pl", ("Poświadczenia poprawne", "Błąd weryfikacji", "Nieznany wynik weryfikacji")),
])
def test_ntlm_tree(monkeypatch, lang, labels):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from analizator.gui import i18n
    from analizator.gui.logon_view import Logons

    app = QApplication.instance() or QApplication([])
    rows = []
    # Security 4776 sample from Microsoft Learn, varying only the status and record ID.
    for record, status in enumerate(("0x0", "0xc0000234", None), 1):
        fields = {"Workstation": "WIN81", "TargetUserName": "dadmin", "Status": status}
        data = {"channel": "Security", "computer": "DC01.contoso.local", "event_id": 4776,
                "record_id": record, "fields": fields}
        rows.append({"module": "windows.evtx", "kind": "evtx_event", "id": record,
                     "ts_ns": 10**9, "detail": json.dumps(data)})
    artifacts = SimpleNamespace(all_rows=rows + [rows[0]], predicate=None)
    previous = i18n.language()
    try:
        i18n.set_language(lang)
        view = Logons(SimpleNamespace(case=None, artifacts=artifacts))
        try:
            view.show()
            app.processEvents()
            view._step()
            assert view.tree.topLevelItemCount() == 1
            station = view.tree.topLevelItem(0)
            assert station.text(0) == "NTLM · win81"
            assert station.text(1) == "3"
            user = station.child(0)
            assert user.text(0) == "dadmin"
            validator = user.child(0)
            assert validator.text(0) == "dc01.contoso.local"
            assert validator.childCount() == 3
            for index, code in enumerate(("0x00000000", "0xc0000234", "?")):
                leaf = validator.child(index)
                assert leaf.text(0) == f"{code} · 4776 · {labels[index]}"
                view.tree.setCurrentItem(leaf)
                assert view.members.all_rows == [rows[index]]
            view.multi.setChecked(True)
            assert view.tree.topLevelItemCount() == 0
            assert not view.members.all_rows
        finally:
            view.close()
            view.deleteLater()
    finally:
        i18n.set_language(previous)


def test_logon_source_navigation_uses_exact_ids_without_opening_images(tmp_path, monkeypatch):
    import hashlib

    from analizator.commands import Case
    from analizator.contracts.types import Artifact, ImageInfo

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.detect.logon_basis import finding_basis
    from analizator.gui import case_tabs, logon_view
    from analizator.gui.app import MainWindow

    app = widgets.QApplication.instance() or widgets.QApplication([])
    case = Case(str(tmp_path / "source.noindex"), "tester", False)
    try:
        for host in ("one", "two"):
            offline = str(tmp_path / host / "disk.E01")
            ident = case.db.add_evidence(ImageInfo(offline, 4096, "ewf"))
            case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "/Security.evtx", 10**9, {
                "record_id": 1, "scan_origin": {"evidence_id": ident,
                                              "path_key": hashlib.sha256(offline.encode()).hexdigest()},
            }))
        case.db.add_artifact(Artifact("detect.logons", "logon_alert", "/Security.evtx", 2 * 10**9, {
            "rule": "multiple_hosts", "source_ip": "192.0.2.1", "trigger_user": "lab\\user",
            "artifact_ids": [2, 1, 999], "basis": finding_basis("multiple_hosts"),
        }))
    finally:
        case.close()

    seen = []

    class Locations:
        def __init__(self, _win, records):
            seen.append([e.id for e in records])

        def exec(self):
            pass

        def deleteLater(self):
            pass

    monkeypatch.setattr(case_tabs, "EvidenceLocations", Locations)
    win = MainWindow()
    try:
        # Even the same filename on a different evidence image cannot become the default source.
        assert win.open_case(str(case.dir))
        assert win.session is None
        tab = win.ct.logons
        win.tabs.setCurrentWidget(tab)
        tab.mode.setCurrentIndex(4)
        win.show()
        app.processEvents()
        tab._step()
        win.ct.timeline.predicate = lambda row: row["id"] == 3
        win.ct.timeline.apply()
        tab.members.view.selectRow(0)
        explanations = []
        monkeypatch.setattr(logon_view, "message", lambda _win, msg, **_kw: explanations.append(msg))
        tab.why.click()
        assert "Threshold of distinct host names" in explanations[0]
        assert "Accuracy or agreement of the source clocks" in explanations[0]
        tab.sources.click()
        assert not tab.why.isEnabled()
        assert [r["id"] for r in tab.members.all_rows] == [2, 1]
        assert "999" in tab.source_note.text()
        captured = []
        monkeypatch.setattr(tab.members, "show_text", lambda row, key, *args, **kwargs: captured.append((row["id"], key)))
        for index in range(2):
            tab.members.view.selectRow(index)
            tab.record.click()
            tab.evidence.click()
        assert captured == [(2, "detail"), (1, "detail")]
        assert seen == [[2], [1]]
        assert win.session is None and [r["id"] for r in win.ct.timeline.model.rows] == [3]
    finally:
        win.close()
