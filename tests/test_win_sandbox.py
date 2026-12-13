# FILE: tests/test_win_sandbox.py
"""Windows worker sandbox (T-012e3b): AppContainer + Job Object, negative tests. win32 only."""
import json
import os
import socket
import sys
import threading

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only (T-012e3b)", allow_module_level=True)

from analizator.worker.win import launch

MEM = 512 << 20

PROBE = r"""
import json, os, socket, subprocess, sys
r = {}
def t(name, fn):
    try:
        fn(); r[name] = "ok"
    except BaseException as e:
        r[name] = type(e).__name__
from analizator.worker.win.verify import check_sandboxed
t("verify", check_sandboxed)
t("tmp_write", lambda: open(os.path.join(os.environ["TMP"], "a.txt"), "w").write("x"))
t("cwd_write", lambda: open("b.txt", "w").write("x"))  # cwd = launch.run_dir
t("home_write", lambda: open(os.path.join(sys.argv[1], "pwn.txt"), "w").write("x"))
t("user_read", lambda: open(sys.argv[2], "rb").read())
t("loopback", lambda: socket.create_connection(("127.0.0.1", int(sys.argv[3])), timeout=3).close())
t("internet", lambda: socket.create_connection(("1.1.1.1", 53), timeout=3).close())
t("child", lambda: subprocess.run([sys.executable, "-c", "0"], timeout=10))
def rwx():
    import ctypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.VirtualAlloc.restype = ctypes.c_void_p
    k.VirtualAlloc.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong)
    if not k.VirtualAlloc(None, 4096, 0x3000, 0x40):  # MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE
        raise OSError(ctypes.get_last_error())
t("rwx", rwx)
t("stdin", lambda: r.__setitem__("echo", sys.stdin.readline().strip()))
print(json.dumps(r), flush=True)
"""


@pytest.fixture(scope="module")
def box():
    with launch.container() as c:
        yield c


def _run(box, code, args=(), stdin=b"", mem=MEM):
    with launch.run_dir(box) as tmp:
        p = launch.start(box, ["-c", code, *args], tmp, mem, 30)
        try:
            p.stdin.write(stdin)
            p.stdin.close()
            out, err = p.stdout.read(), p.stderr.read()
            rc = p.wait(60)
        finally:
            p.kill()
            p.close()
        return rc, out.decode(errors="replace"), err.decode(errors="replace")


def test_probe(box, tmp_path):
    secret = tmp_path / "evidence.bin"  # %TEMP% of the examiner: not readable by the container
    secret.write_bytes(b"evidence")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def accept():
        try:
            srv.accept()
        except OSError:  # closed by the test after the worker failed to connect
            pass

    threading.Thread(target=accept, daemon=True).start()
    home = os.path.expanduser("~")
    rc, out, err = _run(box, PROBE, [home, str(secret), str(srv.getsockname()[1])], b"hello\n")
    srv.close()
    assert rc == 0, err
    r = json.loads(out)
    assert r["verify"] == "ok" and r["tmp_write"] == "ok" and r["cwd_write"] == "ok" and r["echo"] == "hello", r
    for k in ("home_write", "user_read", "loopback", "internet", "child", "rwx"):  # rwx: dynamic-code ban
        assert r[k] != "ok", (k, r)
    assert not os.path.exists(os.path.join(home, "pwn.txt"))


def test_memory_cap(box):
    rc, out, err = _run(box, "b = bytearray(2 << 30); print('allocated')", mem=256 << 20)
    assert "allocated" not in out
    assert rc != 0


def test_kill_ends_job(box):
    with launch.run_dir(box) as tmp:
        p = launch.start(box, ["-c", "import time; time.sleep(60)"], tmp, MEM, 30)
        p.kill()
        assert p.wait(10) == 1
        p.close()


def test_verify_fails_outside_sandbox():
    from analizator.worker.win.verify import WindowsSandboxError, check_sandboxed

    with pytest.raises(WindowsSandboxError):
        check_sandboxed()
