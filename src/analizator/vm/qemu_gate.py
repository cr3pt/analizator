"""Launch a trusted QEMU only after external lifetime controls are established."""
import ctypes
import os
import signal
import subprocess
import sys


def main():
    mode, parent, *command = sys.argv[1:]
    if mode == "kvm" and sys.platform == "linux":
        # Exit the trusted emulator when the Analizator job dies, including GUI cancellation.
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != int(parent):
            return 3
        os.execv(command[0], command)
    if mode == "whpx" and sys.platform == "win32":
        # One byte, not buffered; the QEMU child inherits the remaining protocol stream.
        if os.read(0, 1) != b"G":
            return 3
        return subprocess.call(command, close_fds=True)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
