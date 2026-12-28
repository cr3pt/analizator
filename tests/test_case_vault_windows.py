"""Portable policy tests; Windows-only tests use a temporary ordinary directory."""
import base64
import sys
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from analizator.gui import case_vault_windows as windows

_SLASH = chr(92)
_ID = _SLASH * 2 + "?" + _SLASH + "Volume{12345678-aaaa-bbbb-cccc-123456789abc}" + _SLASH


def test_only_drive_roots_are_eligible():
    assert windows.is_drive_root("e:" + _SLASH)
    for path in ("E:", "E:/", "E:" + _SLASH + "case", _SLASH * 2 + "host", _ID):
        assert not windows.is_drive_root(path)


def test_query_only_checks_exact_volume_and_current_status():
    script = windows._query(_ID)
    assert _ID in script and "Win32_EncryptableVolume" in script
    assert {line.rsplit(" ", 1)[-1] for line in script.splitlines() if "-MethodName" in line} == {
        "GetProtectionStatus", "GetConversionStatus", "GetLockStatus",
    }
    assert "$conversion.EncryptionPercentage -eq 100" in script
    assert "$state.ProtectionStatus -eq 1" in script
    assert "$conversion.ConversionStatus -eq 1" in script
    assert "$lock.LockStatus -eq 0" in script
    with pytest.raises(ValueError):
        windows._query(_ID + "'; exit 40")


@pytest.mark.parametrize(("code", "ask", "message"), [
    (40, False, None),
    (41, False, "fully encrypted"),
    (42, True, None),
    (42, False, "Cannot verify"),
    (99, True, "Cannot verify"),
])
def test_query_verification_codes_are_fail_closed(monkeypatch, code, ask, message):
    calls = []
    monkeypatch.setattr(windows, "_powershell", lambda: ("trusted-system-powershell", "trusted-cwd"))

    def run(argv, **kwargs):
        assert kwargs["cwd"] == "trusted-cwd"
        assert argv[:5] == ["trusted-system-powershell", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]
        assert base64.b64decode(argv[-1]).decode("utf-16-le") == windows._query(_ID)
        return SimpleNamespace(returncode=code)

    def elevated(*args):
        calls.append(args)
        return 40

    monkeypatch.setattr(windows.subprocess, "run", run)
    monkeypatch.setattr(windows, "_query_elevated", elevated)
    if message:
        with pytest.raises(ValueError, match=message):
            windows._verify(_ID, allow_elevation=ask)
    else:
        windows._verify(_ID, allow_elevation=ask)
    assert len(calls) == int(ask and code == 42)


def test_reservation_rechecks_identity_before_creating(tmp_path, monkeypatch):
    root, case = tmp_path, tmp_path / "test.noindex"

    @contextmanager
    def pin(_path):
        yield 16

    @contextmanager
    def reserve(parent, name):
        assert (parent, name) == (16, case.name)
        case.mkdir()
        yield 17

    monkeypatch.setattr(windows, "elevated", lambda: False)
    monkeypatch.setattr(windows, "pin_output", pin)
    monkeypatch.setattr(windows, "reserve_directory", reserve)
    monkeypatch.setattr(windows, "_verify", lambda identity, **_: assert_verified(identity))
    monkeypatch.setattr(windows, "_volume_id", lambda _: "replaced")
    ident = root.stat().st_dev, root.stat().st_ino
    with pytest.raises(ValueError, match="changed"), windows.prepare(root, case, _ID, ident):
        pytest.fail("must not create a case on the replacement volume")
    assert not case.exists()

    monkeypatch.setattr(windows, "_volume_id", lambda _: _ID)
    with windows.prepare(root, case, _ID, ident) as reserved:
        s = case.stat()
        assert (s.st_dev, s.st_ino) == reserved


def assert_verified(identity):
    assert identity == _ID


@pytest.mark.skipif(sys.platform != "win32", reason="requires native NTFS and the Windows kernel")
def test_native_ntfs_reservation_is_exclusive(tmp_path):
    from analizator.unpack.windows_output import pin_output, reserve_directory

    with pin_output(str(tmp_path)) as parent:
        with reserve_directory(parent, "case.noindex"):
            assert (tmp_path / "case.noindex").is_dir()
        with pytest.raises(FileExistsError), reserve_directory(parent, "case.noindex"):
            pytest.fail("must refuse to reuse an existing directory")
