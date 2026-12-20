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
