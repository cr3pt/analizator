"""Per-case display preferences, independent of evidence and unlock options."""
import sqlite3
from typing import Any

from analizator.case_index import Results
from analizator.gui.files_view import TREE_HEADERS
from analizator.gui.i18n import tr

ERRORS = (OSError, sqlite3.Error, KeyError, ValueError, TypeError, IndexError, AttributeError, OverflowError)


def tables(w: Any) -> dict[str, Any]:
    return dict(artifacts=w.artifacts, timeline=w.ct.timeline, annotations=w.ct.annotations,
                dashboard=w.ct.dashboard, groups=w.ct.relations.groups, members=w.ct.relations.members,
                memory=w.memory.view, documents=w.documents.table, bad=w.documents.bad,
                hits=w.files.hits, found=w.files.found)


def tabs(w: Any) -> dict[str, Any]:
    return dict(tables(w), files=w.files, documents=w.documents, relations=w.ct.relations, log=w.log,
                mail=w.mail.view)


def save(w: Any) -> None:
    if not w.case:
        return
    try:
        tab = next((k for k, v in tabs(w).items() if v is w.tabs.currentWidget()), "files")
        data = {k: dict(text=t.filter.text(), order=t.model.order,
                        more_columns=t.more_columns is not None and t.more_columns.isChecked(),
                        allowed={key: sorted(vals) for key, vals in t.model.filters.allowed.items()})
                for k, t in tables(w).items()}
        dates = [[d.field.currentData(), d.op.currentData(), d.first.text(), d.second.text()]
                 if d.rule() else None for d in (w.files.dates, w.ct.dates)]
        dash = w.ct.dashboard
        bar = w.documents.bar
        target = w.target()
        source = ([target.image, target.partition, target.volume, target.snapshot, target.shadow] if target
                  else w.deferred_source or [])
        Results(w.case.dir).put("case", "view", "", dict(
            tab=tab, source=source, tables=data, tree=w.files.filters, dates=dates, query=w.files.query.text(),
            mode=w.files.mode.currentIndex(), category=bar.tabData(bar.currentIndex()) if bar.count() else None,
            module=dash.module.currentData(), technique=dash.technique.currentData(),
            severity=next((key for key, button in dash.buttons.items() if button.isChecked()), "all")))
    except ERRORS as exc:
        w._log(f"View: {exc}")


def disk_scope(value: object) -> list[Any] | None:
    if type(value) is not list or len(value) != 5:
        return None
    path, part, volume, snapshot, shadow = value
    if (type(path) is not str or not path or "\0" in path or
            not (part is None or type(part) is int and part >= 0) or
            not (type(volume) is int and 0 <= volume <= 99) or
            not (snapshot is None or type(snapshot) is str and len(snapshot) <= 1024) or
            not (shadow is None or type(shadow) is int and shadow > 0) or
            snapshot is not None and shadow is not None):
        return None
    return value


def remember_disk(w: Any, target: Any) -> None:
    try:
        scope = disk_scope([target.image, target.partition, target.volume, target.snapshot, target.shadow])
        if scope is not None:
            Results(w.case.dir).put("case", "last-opened-disk", "", scope)
    except ERRORS as exc:
        w._log(f"View: {exc}")


def last_disk(w: Any) -> list[Any] | None:
    try:
        return disk_scope(Results(w.case.dir).get("case", "last-opened-disk"))
    except ERRORS as exc:
        w._log(f"View: {exc}")
        return None


def read(w: Any) -> dict[str, Any]:
    try:
        state = Results(w.case.dir).get("case", "view")
        return state if isinstance(state, dict) else {}
    except ERRORS as exc:
        w._log(f"View: {exc}")
        return {}


def restore(w: Any, state: dict[str, Any]) -> None:
    try:
        w.documents.preferred = state.get("category")
        w.files.query.setText(state.get("query", ""))
        w.files.mode.setCurrentIndex(state.get("mode", 0))
        w.files.filters.clear()
        for i, header in enumerate(TREE_HEADERS):
            text = state.get("tree", {}).get(str(i), "")
            if text:
                w.files.filters[i] = text
            w.files.tree.headerItem().setText(i, tr(header) + (" ▼" if text else ""))
        w.files.details_toggle.setChecked(state.get("file_columns") is True)
        w.files._details(w.files.details_toggle.isChecked())
        for d, values in zip((w.files.dates, w.ct.dates), state.get("dates", [None, None]), strict=True):
            d.clear()
            if values and (d is not w.files.dates or (getattr(w.session, "catalog", None)
                                                      and w.session.catalog.ready())):
                d.set_values(*values)
                d.apply()
        dash = w.ct.dashboard
        for key in ("module", "technique"):
            combo = getattr(dash, key)
            combo.setCurrentIndex(max(0, combo.findData(state.get(key))))
        dash.buttons.get(state.get("severity"), dash.buttons["all"]).setChecked(True)
        for key, table in tables(w).items():
            data = state.get("tables", {}).get(key, {})
            valid = {k for k, _ in table.model.columns}
            table.filter.setText(data.get("text", ""))
            if table.more_columns is not None:
                table.more_columns.setChecked(data.get("more_columns") is True)
            table.model.filters.clear()
            for column, vals in data.get("allowed", {}).items():
                if column in valid:
                    table.model.filters.set(column, vals)
            order = data.get("order")
            table.model.order = (order[0], bool(order[1])) if order and order[0] in valid else None
            table.apply()
        active = state.get("tab")
        vol = getattr(w.session, "catalog", None)
        if active == "documents" and w.files.session and vol and vol.ready():
            w.documents.show_files()
        elif active in tabs(w) and w.tabs.indexOf(tabs(w)[active]) >= 0:
            w.tabs.setCurrentWidget(tabs(w)[active])
    except ERRORS as exc:
        w._log(f"View: {exc}")
