"""Offline behavior of the installed-only rules updater and its cross-process lease."""

import json
import sys

import pytest

from analizator.cli import main
from analizator.commands_rules import EXIT_BUSY
from analizator.rules import update
from analizator.rules.installed import use_lease
from analizator.rules.store import Store, StoreBusy


def _installed(store: Store, name: str, data: bytes = b"existing") -> None:
    with store.staging(name) as staged:
        (staged / "test.dat").write_bytes(data)
        store.commit(name, staged, {"version": "old"})


def test_installed_only_never_downloads_uninstalled_or_unknown_sources(monkeypatch, capsys):
    store = Store()
    called = []
    monkeypatch.setattr(update, "update", lambda sources, *_a, **_kw: called.extend(s.name for s in sources) or [])
    assert main(["rules", "update", "--installed-only"]) == 0
    assert called == [] and "nothing downloaded" in capsys.readouterr().out

    for name in ("nsrl-modern-minimal", "yara-forge-core", "other-source"):
        _installed(store, name)
    # A missing destination recorded in a stale manifest is not a request to reinstall.
    manifest_path = store.root / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["sources"]["attack-enterprise"] = {"version": "stale"}
    manifest_path.write_text(json.dumps(manifest))
    assert main(["rules", "update", "--installed-only"]) == 0
    assert called == ["yara-forge-core", "nsrl-modern-minimal"]
    assert main(["rules", "update", "--installed-only", "--force"]) == 1
    assert main(["rules", "update", "--installed-only", "clamav"]) == 1


def test_update_defers_before_download_when_installed_rules_are_in_use(monkeypatch, capsys):
    store = Store()
    _installed(store, "yara-forge-core")
    called = []
    monkeypatch.setattr(update, "update", lambda *_a, **_kw: called.append("network") or [])
    with use_lease("installed"):
        assert main(["rules", "update", "--installed-only"]) == EXIT_BUSY
        assert main(["rules", "update", "yara-forge-core"]) == EXIT_BUSY
    assert called == [] and "update deferred" in capsys.readouterr().err
    assert main(["rules", "update", "--installed-only"]) == 0
    assert called == ["network"]


def test_installed_path_reader_refuses_to_overlap_a_writer():
    store = Store()
    with store.lease():
        with pytest.raises(StoreBusy, match="Rules and databases are busy"):
            with use_lease(str(store.path("yara-forge-core"))):
                pytest.fail("reader ran while writer owns lease")
        # Custom files outside the installed rules tree remain independent.
        with use_lease(str(store.root.parent / "custom.yar")):
            pass


@pytest.mark.skipif(sys.platform == "win32", reason="Windows uses an exclusive byte-range lock")
def test_posix_readers_share_lease():
    with use_lease("installed"), use_lease("installed:clamav"):
        pass


def test_manifest_failure_restores_previous_database(monkeypatch):
    store = Store()
    name = "nsrl-modern-minimal"
    _installed(store, name)
    previous = store.manifest()

    def fail(_data):
        raise OSError("manifest storage failed")

    monkeypatch.setattr(store, "_write_manifest", fail)
    with store.staging(name) as staged:
        (staged / "test.dat").write_bytes(b"new")
        with pytest.raises(OSError, match="manifest storage failed"):
            store.commit(name, staged, {"version": "new"})
    assert (store.path(name) / "test.dat").read_bytes() == b"existing"
    assert store.manifest() == previous


def test_auto_rules_opt_in_idle_only_and_retries_busy(monkeypatch, tmp_path):
    qtc = pytest.importorskip("PySide6.QtCore")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    qtw = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui import auto_rules

    app = qtw.QApplication.instance() or qtw.QApplication([])
    parent = qtc.QObject()
    prefs = qtc.QSettings(str(tmp_path / "prefs.ini"), qtc.QSettings.Format.IniFormat)
    monkeypatch.setattr(auto_rules, "QSettings", lambda *_: prefs)
    instances, log, refreshed = [], [], []
    idle = False

    class FakeJob:
        def __init__(self, _parent, job):
            self.job, self.output = job, ["update output"]
            self.callback = None
            self.code = None
            instances.append(self)

        def start(self):
            pass

        def deleteLater(self):  # noqa: N802
            pass

    monkeypatch.setattr(auto_rules, "BackgroundJob", FakeJob)
    monkeypatch.setattr(auto_rules, "on_finish", lambda job, callback: setattr(job, "callback", callback))
    ctl = auto_rules.AutoRules(parent, lambda: idle, log.append, lambda: refreshed.append(True))
    ctl._tick()
    assert not ctl.enabled and not instances
    ctl.set_enabled(True)
    app.processEvents()
    assert ctl.enabled and not instances
    idle = True
    ctl._tick()
    assert ctl.running and len(instances) == 1
    assert instances[0].job.args == ("rules", "update", "--installed-only")
    assert not ctl.check_now()
    instances[0].callback(EXIT_BUSY)
    assert not ctl.running and not refreshed and not log
    ctl._tick()
    assert len(instances) == 1
    ctl._retry_after = 0
    ctl._tick()
    assert len(instances) == 2
    instances[-1].callback(0)
    assert refreshed == [True] and "update output" in log
    ctl._tick()
    assert len(instances) == 2
    ctl.set_enabled(False)
    assert not ctl.enabled
    assert ctl.check_now()  # explicit one-shot does not enable automation
    instances[-1].callback(0)
