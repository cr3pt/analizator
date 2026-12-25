"""Saved case provenance, never guessed from the image open in the GUI."""
import hashlib
import os
from contextlib import closing

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.commands import Case
from analizator.contracts.types import Artifact, ImageInfo
from analizator.gui.app import MainWindow
from analizator.gui.cell_dialog import CellDialog
from analizator.gui.i18n import tr


def test_artifact_origin_read_only_and_path_free_case_reference(tmp_path):
    app = QApplication.instance() or QApplication([])
    path = tmp_path / "provenance.noindex"
    disk = "/examiner/private/Windows.E01"
    other_disk = "/different/Windows.E01"
    log = "/Windows/System32/winevt/logs/Security.evtx"
    ns = 1700000000000000000
    with closing(Case(str(path), "analyst", allow_indexing=False)) as case:
        evidence = case.db.add_evidence(ImageInfo(disk, 4096, "e01"))
        other = case.db.add_evidence(ImageInfo(other_disk, 4096, "e01"))
        current = {"record_id": 39, "record_offset": 4220, "source_inode": 13, "channel": "Security",
                   "timestamp_basis": "evtx_time_created", "recovered": False,
                   "scan_origin": {"partition": 9, "volume": 0, "snapshot": None, "shadow": 2,
                                   "path_key": hashlib.sha256(disk.encode()).hexdigest(), "evidence_id": evidence}}
        raw = case.db.add_artifact(Artifact("windows.evtx", "evtx_event", log, ns, current))
        conflict = case.db.add_artifact(Artifact("windows.evtx", "evtx_event", log, ns, {
            **current, "scan_origin": {**current["scan_origin"], "evidence_id": other}}))
        unlinked = case.db.add_artifact(Artifact("windows.evtx", "evtx_event", log, ns, {}))
        imported = case.db.add_artifact(Artifact("detect.external", "external_detection", "/host/alerts.jsonl", ns, {
            "artifact_id": raw, "engine": "chainsaw", "parser_version": "1", "row": 4,
            "match": 2, "rule_id": "test", "sha256": "a" * 64,
        }))
        correlation = case.db.add_artifact(Artifact("detect.evtx_rules", "evtx_rule_match", log, ns, {
            "artifact_id": raw, "artifact_ids": [raw, conflict], "rule_id": "multiple",
        }))
        case.audit.append("analyst", "scan_done", "synthetic origin test")
    before = [(path / name).read_bytes() for name in ("case.db", "audit.jsonl")]
    win = MainWindow(case=str(path))
    try:
        table = win.artifacts
        place, basis = tr("Locator"), tr("Field provenance")
        origin = win.case.artifact_origin(raw)
        assert origin[place][tr("Evidence registration ID")] == evidence
        assert origin[place][tr("Partition")] == 9
        assert origin[place][tr("Log path in evidence")] == log
        assert origin[place][tr("Record ID")] == 39
        assert origin[place][tr("Offset in EVTX file (bytes)")] == 4220
        assert origin[basis][tr("Timestamp basis")] == tr("EVTX TimeCreated (FILETIME)")
        for ident in (conflict, unlinked, correlation):
            assert win.case.artifact_origin(ident)[place][tr("Evidence registration ID")] == tr("Not recorded")
        assert win.case.artifact_origin(correlation)[basis][tr("Source EVTX artifact ID")] == tr("See event members")
        imp = win.case.artifact_origin(imported)
        assert imp[place][tr("Evidence registration ID")] == evidence
        assert imp[basis][tr("Record fields source")] == tr("Imported detection export")
        assert imp[basis][tr("Export row")] == 4 and imp[basis][tr("Source EVTX artifact ID")] == raw

        assert win.case.artifact_origin(True) is None
        row_index = next(i for i, row in enumerate(table.model.rows) if row["id"] == raw)
        table.view.selectRow(row_index)
        table.detail_button.click()
        dialog = table.findChild(CellDialog)
        assert dialog.source is dialog.tabs.currentWidget()
        assert dialog.source.tree.topLevelItem(0).text(0) == place
        assert dialog.copy_original() == table.model.rows[row_index]["detail"]
        dialog.reference_button.click()
        assert app.clipboard().text() == f"artifact:{raw}"
        assert [(path / name).read_bytes() for name in ("case.db", "audit.jsonl")] == before
    finally:
        win.close()
