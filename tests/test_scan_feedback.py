import json
import os
from types import SimpleNamespace

import pytest

from analizator import parallel_digests as pd
from analizator import scan_checklist, scan_ram
from analizator.contracts.types import Partition
from analizator.fsbackend import WorkerFs
from analizator.parallel_scan_groups import ElasticGroup


def test_dynamic_sparse_workers(monkeypatch):
    fs = WorkerFs(None, Partition(1, 0, 15 << 30, "test", ""))
    config = pd.Plan(12, 1 << 30)
    monkeypatch.setattr(fs, "_parallel_plan", lambda name: config)
    assert fs.detector_plan("nginx") == config
    task, slots = fs._stage_task(["nginx"], config, None, None, None)
    assert isinstance(task, ElasticGroup) and task.minimum == 1 and slots == 12


def test_ram_nsrl_precedes_engines(monkeypatch):
    size = 15 << 30
    fs = WorkerFs(None, Partition(1, 0, size, "test", ""))
    fs._scan_blocks = object()
    monkeypatch.setattr(fs, "_eligible_parallel_source", lambda: True)
    monkeypatch.setattr(os, "process_cpu_count", lambda: 18)
    for free in (64 << 30, 9 << 30, 5 << 30):
        monkeypatch.setattr(pd, "available_memory", lambda free=free: free)
        assert fs.pipeline_plan(["clamav", "yara"]) == ({}, 0)
        config = fs._parallel_plan()
        assert config.workers == min(17, (free * 4 // 5 - pd.HOST_RESERVE) // (pd.MIN_LANE_MEMORY + pd.LANE_RESERVE))
        assert config.workers * (config.lane_bytes + pd.LANE_RESERVE) + pd.HOST_RESERVE <= free * 4 // 5
    assert pd.classification_plan(size, 18, 1 << 30, 2 << 30) is None


def test_ram_events(monkeypatch):
    prefix = "steps-" + "a"*32 + ":"
    monkeypatch.setenv(scan_checklist.CHANNEL, prefix)
    lines = []
    monkeypatch.setattr(scan_checklist, "stderr_line", lines.append)
    checklist = scan_checklist.Checklist()
    cache = scan_ram.Blocks(scan_ram.Plan(8, 8, 1), lambda start, n: bytes(n))
    try:
        with scan_ram._report(cache, checklist.image_ram):
            cache.start()
            assert cache.read_at(0, 8) == bytes(8)
    finally:
        cache.close()
    events = [scan_checklist.decode(line.removeprefix(prefix)) for line in lines]
    assert events[0]["ram_used"] == 0 and events[-1]["ram_used"] == 8
    for invalid in (9, -1, True):
        assert scan_checklist.decode(json.dumps(dict(events[-1], ram_used=invalid))) is None


def test_ram_bar_and_path_menu(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui import i18n
    from analizator.gui.image_feedback import RamBar, connect_path_menu

    app = widgets.QApplication.instance() or widgets.QApplication([])
    monkeypatch.setattr(i18n, "_current", "pl")
    bar = RamBar()
    bar.display(dict(ram_used=4, ram_capacity=8, ram_size=16, ram_failures=0))
    assert bar.bar.value() == 50 and "rotacyjny" in bar.toolTip()
    bar.display(None)
    assert bar.isHidden()
    view = widgets.QTableWidget(1, 2)
    model = SimpleNamespace(columns=[("kind", "Kind"), ("path", "Path")],
                            rows=[{"path": "/display", "_source_path": "/original"}])
    seen, errors = [], []
    connect_path_menu(SimpleNamespace(view=view, model=model), seen.append, errors.append)
    view.clicked.emit(view.model().index(0, 0))
    assert not view.findChildren(widgets.QMenu)
    view.clicked.emit(view.model().index(0, 1))
    app.processEvents()
    menu = view.findChild(widgets.QMenu)
    action, = menu.actions()
    assert action.text() == "Przejdź do pliku"
    model.rows.clear()
    action.trigger()
    menu.close()
    assert seen == ["/original"] and len(errors) == 1
