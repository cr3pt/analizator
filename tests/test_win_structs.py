# FILE: tests/test_win_structs.py
"""Layout of the Windows sandbox ctypes structures (T-012e3b), checked on any 64-bit host.

ctypes.WinDLL and msvcrt are faked so the modules import off Windows; sizes are the x64 values
from the Windows SDK headers. A wrong layout here would corrupt CreateProcessW/job calls."""
import ctypes
import ctypes.wintypes
import importlib
import sys
import types

import pytest

pytestmark = pytest.mark.skipif(ctypes.sizeof(ctypes.c_void_p) != 8, reason="x64 layouts")


class _Fn:
    restype = None
    argtypes = ()

    def __call__(self, *a):
        raise AssertionError("fake WinDLL function called")


class _Dll:
    def __init__(self, *a, **k):
        self._fns = {}

    def __getattr__(self, name):
        return self._fns.setdefault(name, _Fn())


@pytest.fixture
def win(monkeypatch):
    if sys.platform != "win32":
        monkeypatch.setattr(ctypes, "WinDLL", _Dll, raising=False)
        monkeypatch.setitem(sys.modules, "msvcrt", types.ModuleType("msvcrt"))
        # Windows is LLP64: long/DWORD are 32-bit. Rebuild wintypes with that model.
        monkeypatch.setattr(ctypes, "c_long", ctypes.c_int)
        monkeypatch.setattr(ctypes, "c_ulong", ctypes.c_uint)
        importlib.reload(ctypes.wintypes)
    for m in [m for m in sys.modules if m.startswith("analizator.worker.win")]:
        monkeypatch.delitem(sys.modules, m)
    from analizator.worker.win import spawn, winapi

    yield winapi, spawn
    monkeypatch.undo()
    importlib.reload(ctypes.wintypes)


def test_sizes(win):
    k, _ = win
    expected = {k.STARTUPINFOW: 104, k.STARTUPINFOEXW: 112, k.PROCESS_INFORMATION: 24,
                k.SECURITY_CAPABILITIES: 24, k.JOBOBJECT_BASIC_LIMIT_INFORMATION: 64,
                k.IO_COUNTERS: 48, k.JOBOBJECT_EXTENDED_LIMIT_INFORMATION: 144, k.TRUSTEE_W: 32,
                k.EXPLICIT_ACCESS_W: 48}
    assert {t.__name__: ctypes.sizeof(t) for t in expected} == {t.__name__: n for t, n in expected.items()}


def test_every_function_has_a_prototype(win):
    k, _ = win
    if sys.platform == "win32":
        pytest.skip("real DLLs")
    for dll in (k.kernel32, k.advapi32, k.userenv, k.ole32):
        for name, fn in dll._fns.items():
            assert fn.argtypes or name == "GetCurrentProcess", name


def test_env_block(win):
    _, spawn = win
    blk = spawn.env_block({"b": "2", "A": "1", "SYSTEMROOT": r"C:\Windows"})
    assert blk[:] == "A=1\0b=2\0SYSTEMROOT=C:\\Windows\0\0\0"
    for bad in ({"A=B": "x"}, {"": "x"}, {"A": "x\0y"}):
        with pytest.raises(ValueError):
            spawn.env_block(bad)


def test_mitigations_exclude_breaking_policies(win):
    _, spawn = win
    m = spawn.MITIGATIONS
    assert m & (1 << 12) and m & (1 << 24) and m & (1 << 32) and m & (1 << 52)
    assert m & (1 << 36)  # dynamic code prohibited (T-012e3c)
    assert not m & (1 << 28)  # win32k lockdown breaks _ctypes and system tools (Windows 11)
    assert not m & (0x1 << 44)  # block non-Microsoft binaries would refuse python315.dll
