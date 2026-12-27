from ctypes import POINTER, c_uint32, cast
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from analizator.gui import scan_awake


@pytest.mark.parametrize("fail", [False, True])
def test_native_macos_assertion_targets_only_idle_sleep(monkeypatch, fail):
    def create(kind, level, name, ident):
        assert (kind, level, name) == (11, 255, 12)
        cast(ident, POINTER(c_uint32))[0] = 100
        return 1 if fail else 0

    cf = SimpleNamespace(CFStringCreateWithCString=Mock(side_effect=[11, 12]), CFRelease=Mock())
    io = SimpleNamespace(IOPMAssertionCreateWithName=Mock(side_effect=create), IOPMAssertionRelease=Mock(return_value=0))
    monkeypatch.setattr(scan_awake.c, "CDLL", lambda path: cf if "CoreFoundation" in path else io)
    monkeypatch.setattr(scan_awake, "supported", lambda: True)

    guard = scan_awake.ScanAwake()
    if fail:
        with pytest.raises(OSError):
            guard.start()
        guard.stop()
        io.IOPMAssertionRelease.assert_not_called()
    else:
        guard.start()
        guard.start()
        guard.stop()
        guard.stop()
        io.IOPMAssertionRelease.assert_called_once_with(100)
    assert cf.CFStringCreateWithCString.call_args_list == [
        call(None, b"PreventUserIdleSystemSleep", scan_awake.UTF8),
        call(None, b"Analizator: scan in progress", scan_awake.UTF8),
    ]
    assert cf.CFRelease.call_args_list == [call(12), call(11)]
