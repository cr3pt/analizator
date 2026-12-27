"""One macOS idle-sleep assertion owned by the GUI process during a scan."""
import ctypes as c
import sys
from collections.abc import Callable

SETTING = "scan/prevent_idle_sleep"
FRAMEWORKS = "/System/Library/Frameworks"
UTF8 = 0x08000100  # kCFStringEncodingUTF8
ASSERTION_ON = 255  # kIOPMAssertionLevelOn


def supported() -> bool:
    return sys.platform == "darwin"


def _acquire() -> Callable[[], None]:
    cf = c.CDLL(f"{FRAMEWORKS}/CoreFoundation.framework/CoreFoundation")
    io = c.CDLL(f"{FRAMEWORKS}/IOKit.framework/IOKit")
    string = cf.CFStringCreateWithCString
    string.argtypes = [c.c_void_p, c.c_char_p, c.c_uint32]
    string.restype = c.c_void_p
    cf.CFRelease.argtypes = [c.c_void_p]
    cf.CFRelease.restype = None
    create = io.IOPMAssertionCreateWithName
    create.argtypes = [c.c_void_p, c.c_uint32, c.c_void_p, c.POINTER(c.c_uint32)]
    create.restype = c.c_int32
    release = io.IOPMAssertionRelease
    release.argtypes = [c.c_uint32]
    release.restype = c.c_int32
    assertion = c.c_uint32()
    kind = name = None
    try:
        # Never inhibit display sleep, forced system sleep or a closed lid.
        kind = string(None, b"PreventUserIdleSystemSleep", UTF8)
        name = string(None, b"Analizator: scan in progress", UTF8)
        if not kind or not name or create(kind, ASSERTION_ON, name, c.byref(assertion)) or not assertion.value:
            raise OSError("idle sleep assertion unavailable")
    finally:
        if name:
            cf.CFRelease(name)
        if kind:
            cf.CFRelease(kind)

    def done() -> None:
        if release(assertion.value):
            raise OSError("could not release idle sleep assertion")

    return done


class ScanAwake:
    def __init__(self) -> None:
        self._release: Callable[[], None] | None = None

    def start(self) -> None:
        if supported() and self._release is None:
            self._release = _acquire()

    def stop(self) -> None:
        if self._release is not None:
            self._release()
            self._release = None
