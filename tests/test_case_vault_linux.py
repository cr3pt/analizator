"""Simulated Linux system mount metadata, plus an opt-in real LUKS2 smoke check."""

import os
import sys
from pathlib import Path

import pytest

from analizator.gui import case_vault as cv
from analizator.gui import case_vault_linux as linux

_UUID = "CRYPT-LUKS2-00112233445566778899aabbccddeeff-case"
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux mount verification")


@pytest.fixture
def fake_system(tmp_path, monkeypatch):
    root = tmp_path / "Case Storage"
    root.mkdir()
    device = root.stat().st_dev
    pair = f"{os.major(device)}:{os.minor(device)}"
    table = tmp_path / "mountinfo"
    line = f"18 12 {pair} / {str(root).replace(' ', r'\040')} rw,nosuid - ext4 /dev/dm-2 rw\n"
    table.write_text(line)
    sys_block = tmp_path / "sys"
    mapper = sys_block / pair / "dm"
    mapper.mkdir(parents=True)
    (mapper / "uuid").write_text(_UUID + "\n")
    (mapper / "suspended").write_text("0\n")
    monkeypatch.setattr(linux, "MOUNTINFO", table)
    monkeypatch.setattr(linux, "SYS_BLOCK", sys_block)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    return root, table, mapper, line


def test_new_case_only_created_on_same_encrypted_mount(fake_system):
    from analizator.commands import Case

    root, table, _, line = fake_system
    checked = cv.check_mount(str(root))
    assert checked.attachment == f"linux:18:{_UUID}"
    case = root / "test.noindex"
    with cv.prepare_new_case(str(case), checked) as identity:
        opened = Case(str(case), "examiner", False, expected_directory=identity)
        try:
            opened.audit.append("examiner", "test_event", "synthetic")
        finally:
            opened.close()
    assert (case / "case.db").is_file() and (case / "audit.jsonl").is_file()
    table.write_text(line.replace("18 12 ", "19 12 "))
    stale = root / "stale.noindex"
    with pytest.raises(ValueError, match="changed"), cv.prepare_new_case(str(stale), checked):
        pytest.fail("accepted replaced mount")
    assert not stale.exists()


@pytest.mark.parametrize("old,new", [
    (" - ext4 ", " - xfs "),
    (" /dev/dm-2 rw", " /dev/dm-2 ro"),
    (" rw,nosuid ", " ro,nosuid "),
    (" / ", " /folder "),
    ("18 12 ", "a 12 "),
])
def test_unverified_linux_mount_is_rejected(fake_system, old, new):
    root, table, _, line = fake_system
    table.write_text(line.replace(old, new))
    with pytest.raises(ValueError, match="LUKS2"):
        cv.check_mount(str(root))


def test_rejects_symlink_stacked_or_suspended_mount(fake_system, tmp_path):
    root, table, mapper, line = fake_system
    alias = tmp_path / "alias"
    alias.symlink_to(root, target_is_directory=True)
    with pytest.raises(ValueError, match="root"):
        cv.check_mount(str(alias))
    (mapper / "suspended").write_text("1")
    with pytest.raises(ValueError, match="LUKS2"):
        cv.check_mount(str(root))
    (mapper / "suspended").write_text("0")
    table.write_text(line + line.replace("18 12 ", "19 12 "))
    with pytest.raises(ValueError, match="LUKS2"):
        cv.check_mount(str(root))


def test_plain_or_missing_mapping_rejected(fake_system):
    root, _, mapper, _ = fake_system
    ident = mapper / "uuid"
    ident.write_text("LVM-00112233445566778899aabbccddeeff-case")
    with pytest.raises(ValueError, match="LUKS2"):
        cv.check_mount(str(root))
    ident.unlink()
    with pytest.raises(ValueError, match="LUKS2"):
        cv.check_mount(str(root))


def test_native_mounted_luks2():
    if not (root := os.environ.get("ANALIZATOR_TEST_LUKS2_MOUNT")):
        pytest.skip("set ANALIZATOR_TEST_LUKS2_MOUNT to an unlocked test mount root")
    attached = cv.check_mount(root)
    assert attached.root == Path(root)
    assert ":CRYPT-LUKS2-" in attached.attachment
