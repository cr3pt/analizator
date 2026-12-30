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
