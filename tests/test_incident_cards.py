import json

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from analizator.gui.dashboard import Dashboard


def test_incident_cards_follow_saved_rows_and_filters(qapp):
    panel = Dashboard()
    rows = [dict(id=i, time=str(i), ts_ns=i if i else None, module="windows.evtx", kind="evtx_event",
                 severity="high" if i > 1 else "medium", attack="", path="/log",
                 detail=json.dumps({"fields": {"QueryName": f"d{i}.invalid", "User": "<img>"}}))
            for i in reversed(range(6))]
    cards = panel.reconstruction
    try:
        panel.resize(1100, 620)
        panel.refresh(rows)
        panel.show()
        qapp.processEvents()
        assert len(cards.order) == 5 and len(panel.model.rows) == 6
        assert "d1.invalid" in cards.cards[0].text()
        assert "d1.invalid" in cards.cards[0].toolTip()
        assert "<img>" not in cards.cards[0].toolTip()
        cards.cards[1].click()
        assert panel.selected()["id"] == 2 and panel.jump.isEnabled()
        assert cards.indicators.options.currentData() == "d2.invalid"
        located = []
        panel.locate.connect(located.append)
        panel.jump.click()
        assert located == [2]
        cards.next.click()
        assert not cards.indicators.copy.isEnabled()
        assert "d5.invalid" in cards.cards[0].text() and not cards.next.isEnabled()
        panel.view.selectRow(next(i for i, row in enumerate(panel.model.rows) if row["id"] == 1))
        assert cards.offset == 0 and cards.cards[0].isChecked()
        panel.buttons["high"].click()
        assert len(cards.order) == 4 and "d2.invalid" in cards.cards[0].text()
        panel.buttons["all"].click()
        panel.set_column_filter("severity", frozenset({"medium"}))
        assert len(cards.order) == 1 and len(panel.model.rows) == 2
        panel.refresh([])
        assert not cards.order and all(card.isHidden() for card in cards.cards)
        assert not panel.jump.isEnabled() and not cards.indicators.options.count()
    finally:
        panel.close()


SOURCE = dict(evidence_id=1, path_key="a"*64, partition=9, volume=0, shadow=None, snapshot=None)
A = "12345678-2222-3333-4444-555555555555"
B = "87654321-2222-3333-4444-555555555555"


def event(i, code, host="pc", **fields):
    security = code >= 4688
    data = {"provider": "Microsoft-Windows-Security-Auditing" if security else "Microsoft-Windows-Sysmon",
            "channel": "Security" if security else "Microsoft-Windows-Sysmon/Operational",
            "event_id": code, "computer": host, "fields": fields}
    return dict(id=i, ts_ns=i, time=str(i), severity="medium", module="windows.evtx", kind="evtx_event",
                path="/log", attack="", detail=json.dumps(data), _source_origin=SOURCE)


def test_incident_edges_are_directional_and_scoped():
    from analizator.gui.incident_links import reconstruct
    rows = [event(1, 1, ProcessGuid=A), event(2, 11, ProcessGuid=A, TargetFilename="C:/x.exe"),
            event(3, 1, ProcessGuid=B, ParentProcessGuid=A, Image="C:/x.exe"),
            event(4, 22, ProcessGuid=B), event(5, 3, host="other", ProcessGuid=B),
            dict(event(6, 3, ProcessGuid=B), _source_origin=dict(SOURCE, partition=7)),
            event(7, 5, ProcessGuid=B), event(8, 3, ProcessGuid=B),
            event(9, 4688, NewProcessId="123", NewProcessName="C:/app.exe"),
            event(10, 4688, ProcessId="123", ParentProcessName="C:/app.exe", NewProcessId="234"),
            event(11, 4689, ProcessId="123"),
            event(12, 4688, ProcessId="123", ParentProcessName="C:/app.exe", NewProcessId="345")]
    links = reconstruct(rows[::-1])
    assert {(e.source, e.target, e.automatic) for edges in links.values() for e in edges} == {
        (1, 2, True), (1, 3, True), (2, 3, False), (3, 4, True), (3, 7, True), (9, 10, False)}
    assert not reconstruct([event(1, 11, ProcessGuid=A, TargetFilename="C:/x.exe"),
                            event(2, 23, ProcessGuid=A, TargetFilename="C:/x.exe"),
                            event(3, 1, ProcessGuid=B, Image="C:/x.exe")])


def test_navigate_incident_edges(qapp):
    from PySide6.QtTest import QTest
    from analizator.gui.i18n import tr
    panel = Dashboard()
    cards = panel.reconstruction
    try:
        panel.refresh([event(1, 1, ProcessGuid=A),
                       event(2, 11, ProcessGuid=A, TargetFilename="C:/x.exe"),
                       event(3, 1, ProcessGuid=B, Image="C:/x.exe")])
        panel.show()
        for _ in range(100):
            QTest.qWait(15)
            if cards.job is None:
                break
        assert cards.links
        cards.cards[1].click()
        assert cards.relations.count() == 2
        assert "#1 → #2" in cards.cards[1].toolTip()
        assert tr("Automatic") in cards.cards[1].accessibleName()
        assert tr("To verify") in cards.cards[1].accessibleName()
        cards.relations.setCurrentIndex(cards.relations.findData(3))
        cards.follow.click()
        assert panel.selected()["id"] == 3
        assert "#2 → #3" in cards.relations.currentText()
        panel.set_column_filter("id", frozenset({"3"}))
        cards.cards[0].click()
        located = []
        panel.locate.connect(located.append)
        cards.follow.click()
        assert located == [2]
        panel.refresh([])
        assert not cards.links and not cards.follow.isEnabled()
    finally:
        panel.close()
