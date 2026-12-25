"""Structural trust checks for a native encrypted image; no real user material."""
import os
import plistlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator.gui import case_vault as cv


def attachment(root: Path, encrypted: object = True, **extra: object) -> dict:
    return {"image-path": "/Users/example/Case.sparsebundle", "image-encrypted": encrypted,
            "system-entities": [{"dev-entry": "/dev/disk5"}, {"mount-point": str(root)}], **extra}


def mount(root: Path) -> cv.VaultMount:
    attrs = root.stat()
    return cv.VaultMount(root, "/Users/example/Case.sparsebundle", attrs.st_dev, attrs.st_ino)


def test_native_query_uses_plist_and_no_passphrase(monkeypatch, tmp_path):
    called = []

    def run(args, **kw):
        called.append((args, kw))
        return SimpleNamespace(stdout=plistlib.dumps({"images": [attachment(tmp_path)]}))

    monkeypatch.setattr(cv.subprocess, "run", run)
    assert cv._encrypted_attachment(cv._hdi_info(), tmp_path) == "/Users/example/Case.sparsebundle"
    args, kw = called[0]
    assert args == ["/usr/bin/hdiutil", "info", "-plist"]
    assert kw["stdin"] == cv.subprocess.DEVNULL and kw["check"]
    assert set(kw["env"]) == {"PATH", "LC_ALL"}


def test_read_write_overlay_unencrypted_and_ambiguous_are_rejected(tmp_path):
    for images in ([], [attachment(tmp_path, False)], [attachment(tmp_path, "true")],
                   [attachment(tmp_path, **{"shadow-path": "/tmp/plain.shadow"})],
                   [attachment(tmp_path), attachment(tmp_path)]):
        with pytest.raises(ValueError):
            cv._encrypted_attachment({"images": images}, tmp_path)
    assert cv._encrypted_attachment({"images": [attachment(tmp_path)]}, tmp_path)


def test_destination_checks_reject_outside_and_symlink(tmp_path):
    root, outside = tmp_path / "mount", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    cv.check_output(str(root / "inside" / "new.E01"), mount(root))
    with pytest.raises(ValueError, match="inside"):
        cv.check_output(str(outside / "new.E01"), mount(root))
    (root / "alias").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="inside"):
        cv.check_output(str(root / "alias" / "new.E01"), mount(root))


def test_prepare_holds_existing_encrypted_root_and_will_not_reuse_a_case(tmp_path, monkeypatch):
    known = mount(tmp_path)
    monkeypatch.setattr(cv, "check_mount", lambda _: known)
    case = tmp_path / "x.noindex"
    with cv.prepare_new_case(str(case), known):
        assert case.is_dir() and case.stat().st_mode & 0o777 == 0o700
    with pytest.raises(ValueError, match="already exists"):
        with cv.prepare_new_case(str(case), known):
            pytest.fail("overwrote a registered case")
    ordinary = tmp_path / "outside.noindex"
    with pytest.raises(ValueError, match="changed"):
        with cv.prepare_new_case(str(ordinary), cv.VaultMount(known.root, "different", known.device, known.inode)):
            pytest.fail("stale attachment was used")
    assert not ordinary.exists()


def test_wizard_fails_closed_before_creating_case_on_detached_volume(tmp_path, monkeypatch):
    from analizator.gui.wizard_plan import Plan
    from analizator.gui.wizard_run import execute

    case = tmp_path / "x.noindex"
    messages = []
    win = SimpleNamespace(_error=messages.append)

    def ejected(_):
        raise ValueError("The encrypted volume changed. Select it again.")

    monkeypatch.setattr(cv, "check_mount", ejected)
    plan = Plan(case=str(case), vault_mount=mount(tmp_path))
    assert not execute(win, plan)
    assert messages and not case.exists()


def test_malformed_system_reply_fails_closed(monkeypatch):
    monkeypatch.setattr(cv.subprocess, "run", lambda *_, **_kw: SimpleNamespace(stdout=b"<?xml broken"))
    with pytest.raises(ValueError, match="Cannot verify"):
        cv._hdi_info()


def test_vault_wizard_page_records_verified_mount(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    qt = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui.wizard import OpenWizard

    app = qt.QApplication.instance() or qt.QApplication([])

    monkeypatch.setattr(cv, "VOLUMES", tmp_path)
    root = tmp_path / "mount"
    root.mkdir()
    known = mount(root)
    monkeypatch.setattr(cv, "check_mount", lambda path: known if path == str(root) else None)
    wizard = OpenWizard(None, "examiner", None)
    page = wizard.pages[0]
    page.vault.setChecked(True)
    page.fields.location.setText(str(root))
    page.fields.name.setText("test")
    page.check()
    assert page.plan.vault_mount == known and page.plan.case == str(root / "test.noindex")
    assert not (root / "test.noindex").exists()  # only the final execution may create it
    wizard.close()
    app.processEvents()


def test_case_creation_refuses_replaced_or_missing_encrypted_directory(tmp_path):
    from analizator.commands import Case

    reserved = tmp_path / "mount" / "sealed.noindex"
    reserved.mkdir(parents=True)
    saved = reserved.stat()
    identity = saved.st_dev, saved.st_ino
    moved = tmp_path / "moved.noindex"
    reserved.rename(moved)
    with pytest.raises(OSError):
        Case(str(reserved), "test", False, expected_directory=identity)
    assert not reserved.exists()
    reserved.mkdir()
    with pytest.raises(ValueError, match="encrypted volume changed"):
        Case(str(reserved), "test", False, expected_directory=identity)
    assert not list(reserved.iterdir())
