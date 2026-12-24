"""Defensive comparison of imported results, without executing rules or altering evidence."""
import json

import pytest

from analizator.detect.external import parse
from analizator.detect.rule_aliases import MAX_BYTES, parse_aliases
from analizator.gui import relations
from tests.test_external_detections import EXPORTS, ROW


def _group(name="same-meaning", a="First", b="Second"):
    return {"id": name, "rules": [
        {"engine": "hayabusa", "rule_id": a}, {"engine": "chainsaw", "rule_id": b},
    ]}


def _encode(*groups):
    return json.dumps({"version": 1, "groups": groups}).encode()


def _rows():
    source = {"id": ROW["id"], "ts_ns": ROW["timestamp_ns"], "time": "now", "severity": "info",
              "module": "windows.evtx", "kind": "evtx_event", "path": "/x.evtx", "detail": json.dumps(ROW["data"])}
    hits = []
    for i, (engine, ident, field) in enumerate(
        (("hayabusa", "First", "RuleID"), ("chainsaw", "Second", "id")), 10
    ):
        raw = json.dumps([{**EXPORTS[engine], field: ident}]).encode()
        art = parse(engine, raw, [ROW], "/result.json")[0][0]
        hits.append({"id": i, "ts_ns": art.timestamp_ns, "time": "now", "path": art.source_path,
                     "module": art.module, "kind": art.kind, "severity": "medium", "detail": json.dumps(art.data)})
    return [*hits, source]  # source can occur after its hits in the view


def test_explicit_map_adds_alias_group_and_keeps_source_rows(monkeypatch, tmp_path):
    rows = _rows()
    assert relations.correlate(rows) == []
    aliases = parse_aliases(_encode(_group()))

    def never_cache(*_):
        pytest.fail("rule aliases must not populate the case cache")

    monkeypatch.setattr(relations, "Results", never_cache)
    group, = relations.cached_correlate(rows, tmp_path, aliases)
    assert (group["scope"], group["value"], group["count"], group["sources"]) == ("#8", "same-meaning", 2, 2)
    assert [row["id"] for row, _, _ in group["matches"]] == [10, 11]
    assert [json.loads(row["detail"])["rule_id"] for row, _, _ in group["matches"]] == ["First", "Second"]


@pytest.mark.parametrize("case", ["missing", "recovered", "new-time", "other-host", "invalid-link", "different-event"])
def test_mapping_does_not_replace_event_validation(case):
    a, b, source = _rows()
    rows = [a, b, source]
    if case == "missing":
        rows.pop()
    elif case == "recovered":
        source["detail"] = json.dumps({**ROW["data"], "recovered": True})
    elif case == "new-time":
        source["ts_ns"] += 1
    elif case == "other-host":
        source["detail"] = json.dumps({**ROW["data"], "computer": "other"})
    elif case == "invalid-link":
        b["detail"] = json.dumps({**json.loads(b["detail"]), "artifact_id": None})
    else:
        source2 = dict(source, id=99, detail=json.dumps({**ROW["data"], "record_id": 45}))
        data = json.loads(b["detail"])
        b["detail"] = json.dumps({**data, "artifact_id": 99, "locator": ["pc", "security", 4625, 45]})
        rows.append(source2)
    assert relations.correlate(rows, parse_aliases(_encode(_group()))) == []


def test_mapping_does_not_duplicate_same_uuid_group():
    from tests.test_external_detections import RULE

    a, b, source = _rows()
    for hit in (a, b):
        hit["detail"] = json.dumps({**json.loads(hit["detail"]), "rule_id": RULE})
    group = _group(a=RULE, b=RULE)
    group["rules"].append({"engine": "zircolite", "rule_id": "extra-id-with-no-hit"})
    groups = relations.correlate([a, b, source], parse_aliases(_encode(group)))
    assert len(groups) == 1 and groups[0]["value"] == RULE


def test_rule_names_are_not_fuzzy_or_case_folded():
    assert not relations.correlate(_rows(), parse_aliases(_encode(_group(a="first"))))
    assert parse_aliases(_encode(_group(a="{932A2E82-F615-456D-88B6-57230E9EE57C}")))[
        ("hayabusa", "932a2e82-f615-456d-88b6-57230e9ee57c")] == "same-meaning"


@pytest.mark.parametrize("raw", [
    b" " * (MAX_BYTES + 1), b'{"version":1,"version":1,"groups":[]}', b'{"version":true,"groups":[]}',
    _encode(_group(), _group("other")), _encode(_group(a="Second")), _encode(_group(name="../invalid")),
    _encode({"id": "bad", "rules": [{"engine": "hayabusa", "rule_id": "x"},
                                     {"engine": "hayabusa", "rule_id": "y"}]}),
])
def test_bad_alias_maps_are_rejected(raw):
    with pytest.raises(ValueError):
        parse_aliases(raw)


def test_gui_alias_map_is_scoped_to_case(tmp_path, monkeypatch):
    qtw = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui import relations_view

    app = qtw.QApplication.instance() or qtw.QApplication([])
    view = relations_view.Relations()
    try:
        path = tmp_path / "rule-map.json"
        path.write_bytes(_encode(_group()))
        monkeypatch.setattr(relations_view, "pick_open", lambda *_: str(path))
        view.set_case_directory(tmp_path / "case-a")
        view.refresh(_rows())
        view.load_aliases.click()
        view.populate()
        assert view.groups.model.rowCount() == 1
        view.clear_aliases.click()
        view.populate()
        assert view.groups.model.rowCount() == 0
        view.load_aliases.click()
        view.set_case_directory(tmp_path / "case-b")
        view.refresh(_rows())
        view.populate()
        assert not view.clear_aliases.isEnabled() and view.groups.model.rowCount() == 0
    finally:
        view.close()
        app.processEvents()
