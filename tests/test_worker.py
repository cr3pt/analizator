import os
import signal
import subprocess
import sys
import textwrap

import pytest

from analizator.worker import supervisor
from analizator.worker.limits import Limits, UnsupportedPlatform, rlimit_plan
from analizator.worker.rss import rss_bytes, rss_from_ps
from analizator.worker.supervisor import run_worker

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX workers only (T-012e3)")
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux-specific enforcement")
MiB = 1 << 20
HEAD = """
import os, sys, time
from analizator.ipc.frames import read_frame, write_frame
from analizator.ipc.messages import *
from analizator.contracts.types import Artifact

def say(out, msg):
    write_frame(out, encode(msg))
"""
# The OS sandbox (Linux: Landlock, macOS: Seatbelt, T-038) refuses to create the file.
DENIED = "PermissionError"
SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))


def make(tmp_path, name, body):
    (tmp_path / f"{name}.py").write_text(HEAD + textwrap.dedent(body))
    return name


def go(tmp_path, name, body, on_read=lambda r: b"", **limits):
    mod = make(tmp_path, name, body)
    base = dict(wall_seconds=20.0, cpu_seconds=20)
    path = [str(tmp_path), SRC, *[p for p in sys.path if p]]
    return run_worker(mod, Limits(**{**base, **limits}), on_read, extra_pythonpath=path)


@posix_only
def test_ok_roundtrip_with_read_and_artifact(tmp_path):
    seen = []
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        say(out, ReadRequest(1, 100, 4))
        reply = decode(read_frame(inp), PARENT_TO_WORKER)
        say(out, ArtifactMsg(Artifact("w", "k", "/p", 1, {"d": reply.data.decode()}, ("T1",))))
        say(out, Done(1))
        return 0
    """
    res = go(tmp_path, "w_ok", body, on_read=lambda r: seen.append(r) or b"ABCD")
    assert res.status == "ok" and res.returncode == 0 and res.signal is None
    assert res.hello.module == "w" and seen[0].offset == 100
    assert res.artifacts[0].data == {"d": "ABCD"} and res.artifacts[0].attack == ("T1",)


@posix_only
def test_wall_timeout_kills_busy_loop(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        while True:
            pass
    """
    res = go(tmp_path, "w_spin", body, wall_seconds=1.0)
    assert res.status == "timeout" and res.signal == signal.SIGKILL
    assert 0.9 < res.elapsed_s < 10


@posix_only
def test_cpu_limit_stops_worker_before_wall_timeout(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        while True:
            pass
    """
    res = go(tmp_path, "w_cpu", body, cpu_seconds=1, wall_seconds=30.0)
    assert res.status == "crashed" and res.signal in (signal.SIGXCPU, signal.SIGKILL)
    assert res.elapsed_s < 15


@linux_only
def test_address_space_limit_turns_big_allocation_into_memory_error(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        x = bytearray(900 * 1024 * 1024)
        say(out, Done())
        return 0
    """
    res = go(tmp_path, "w_as", body, memory_bytes=300 * MiB)
    assert res.status == "crashed" and "MemoryError" in res.stderr_tail


@posix_only
def test_rss_watchdog_kills_worker_without_address_space_limit(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        hog = b"x" * (400 * 1024 * 1024)
        time.sleep(30)
        return 0
    """
    res = go(tmp_path, "w_rss", body, memory_bytes=150 * MiB, address_space_limit=False, rss_poll_seconds=0.05)
    assert res.status == "memory" and res.signal == signal.SIGKILL and res.elapsed_s < 20


@posix_only
def test_worker_cannot_write_file_data(tmp_path):
    target = tmp_path / "out.bin"
    body = f"""
    def main(inp, out):
        say(out, Hello("w", "1"))
        try:
            with open({str(target)!r}, "wb") as fh:
                fh.write(b"x" * 4096)
                fh.flush()
        except OSError as exc:
            say(out, ErrorMsg(None, type(exc).__name__))
        say(out, Done())
        return 0
    """
    res = go(tmp_path, "w_fsize", body)
    assert res.status == "ok" and res.errors == (DENIED,)
    assert not target.exists() or target.stat().st_size == 0


@linux_only
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="RLIMIT_NPROC is not enforced for root")
def test_worker_cannot_fork(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        try:
            pid = os.fork()
            if pid == 0:
                os._exit(0)
            say(out, ErrorMsg(None, "forked"))
        except OSError:
            say(out, ErrorMsg(None, "fork blocked"))
        say(out, Done())
        return 0
    """
    res = go(tmp_path, "w_fork", body)
    # seccomp kills the worker on fork/clone (SIGSYS); without the sandbox RLIMIT_NPROC refuses it.
    assert (res.status == "crashed" and res.signal == signal.SIGSYS) or \
        (res.status == "ok" and res.errors == ("fork blocked",))
    assert "forked" not in res.errors


@posix_only
def test_stray_print_and_stdin_cannot_touch_the_protocol(tmp_path):
    body = """
    def main(inp, out):
        print("junk on stdout")
        say(out, Hello("w", "1"))
        say(out, ErrorMsg(None, "stdin=" + repr(sys.stdin.read())))
        say(out, Done())
        return 0
    """
    res = go(tmp_path, "w_stray", body)
    assert res.status == "ok" and "junk on stdout" in res.stderr_tail and res.errors == ("stdin=''",)


@posix_only
@pytest.mark.parametrize("name,body", [
    ("w_forge", """
    def main(inp, out):
        say(out, Hello("w", "1"))
        say(out, ReadResult(1, b"forged"))
        time.sleep(30)
    """),
    ("w_nohello", """
    def main(inp, out):
        say(out, Done())
        time.sleep(30)
    """),
    ("w_garbage", """
    def main(inp, out):
        say(out, Hello("w", "1"))
        out.write(b"\\xff\\xff\\xff\\xff")
        out.flush()
        time.sleep(30)
    """),
    ("w_dup", """
    def main(inp, out):
        say(out, Hello("w", "1"))
        say(out, Hello("w", "1"))
        time.sleep(30)
    """),
])
def test_protocol_violations_kill_the_worker(tmp_path, name, body):
    res = go(tmp_path, name, body)
    assert res.status == "protocol" and res.signal == signal.SIGKILL and res.detail
    assert res.elapsed_s < 15


@posix_only
def test_exit_without_done_and_crash_are_reported(tmp_path):
    res = go(tmp_path, "w_early", """
    def main(inp, out):
        say(out, Hello("w", "1"))
        return 0
    """)
    assert res.status == "crashed" and "without done" in res.detail
    res = go(tmp_path, "w_boom", """
    def main(inp, out):
        say(out, Hello("w", "1"))
        raise RuntimeError("kaboom")
    """)
    assert res.status == "crashed" and res.returncode == 1 and "RuntimeError: kaboom" in res.stderr_tail
    res = go(tmp_path, "w_failed", """
    def main(inp, out):
        say(out, Hello("w", "1"))
        say(out, ErrorMsg(None, "cannot open filesystem: offset 0"))
        say(out, Done())
        return 1
    """)
    assert res.status == "failed" and res.errors == ("cannot open filesystem: offset 0",)


@posix_only
def test_artifact_cap(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        for i in range(50):
            say(out, ArtifactMsg(Artifact("w", "k", f"/p{i}")))
        say(out, Done(50))
        return 0
    """
    res = go(tmp_path, "w_many", body, max_artifacts=3)
    assert res.status == "artifacts" and len(res.artifacts) == 3


@posix_only
def test_stderr_flood_does_not_deadlock_and_is_capped(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        sys.stderr.write("E" * (5 * 1024 * 1024))
        sys.stderr.flush()
        say(out, Done())
        return 0
    """
    res = go(tmp_path, "w_flood", body, max_stderr=1000)
    assert res.status == "ok" and len(res.stderr_tail) == 1000


@posix_only
def test_read_handler_failures_reach_the_worker_as_errors(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        for i in (1, 2):
            say(out, ReadRequest(i, 0, 4))
            r = decode(read_frame(inp), PARENT_TO_WORKER)
            say(out, ErrorMsg(None, "got:" + r.message))
        say(out, Done())
        return 0
    """

    def handler(req):
        if req.id == 1:
            raise ValueError("secret path /evidence")
        return b"too long data"

    res = go(tmp_path, "w_rerr", body, on_read=handler)
    assert res.status == "ok"
    assert res.errors == ("got:read failed: ValueError", "got:read handler returned more than requested")


@posix_only
def test_worker_that_hangs_after_done_is_killed(tmp_path, monkeypatch):
    monkeypatch.setattr(supervisor, "EXIT_GRACE_S", 0.5)
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        say(out, Done())
        time.sleep(60)
    """
    res = go(tmp_path, "w_hang", body)
    assert res.status == "timeout" and "did not exit" in res.detail and res.elapsed_s < 15


def test_limits_validation_and_json_roundtrip():
    lim = Limits(memory_bytes=5 * MiB, wall_seconds=2.5, address_space_limit=False)
    assert Limits.from_json(lim.to_json()) == lim
    for bad in ({"memory_bytes": 0}, {"cpu_seconds": True}, {"wall_seconds": -1}, {"max_open_files": 1.5},
                {"address_space_limit": 1}):
        with pytest.raises(ValueError):
            Limits(**bad)
    for text in ('{"nope": 1}', "[1]", "not json"):
        with pytest.raises(ValueError):
            Limits.from_json(text)


def test_rlimit_plan_per_platform():
    lim = Limits()

    def names(platform, limits=lim):
        return [n for n, _, _ in rlimit_plan(limits, platform)]

    assert "RLIMIT_AS" in names("linux")
    assert "RLIMIT_AS" not in names("linux", Limits(address_space_limit=False))
    assert "RLIMIT_AS" not in names("darwin") and "RLIMIT_DATA" not in names("darwin")
    assert {"RLIMIT_CORE", "RLIMIT_FSIZE", "RLIMIT_NOFILE", "RLIMIT_CPU", "RLIMIT_NPROC"} <= set(names("darwin"))
    assert {n: (s, h) for n, s, h in rlimit_plan(lim, "linux")}["RLIMIT_CPU"] == (60, 61)
    with pytest.raises(UnsupportedPlatform):
        rlimit_plan(lim, "win32")


def test_run_worker_refuses_unsandboxed_on_windows_and_unknown_hosts(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(UnsupportedPlatform, match="not available on Windows"):
        run_worker("x", Limits(), lambda r: b"", sandbox=False)
    monkeypatch.setattr(sys, "platform", "plan9")
    with pytest.raises(UnsupportedPlatform):
        run_worker("x", Limits(), lambda r: b"")


@posix_only
def test_rss_probes():
    assert rss_bytes(os.getpid()) > MiB
    assert rss_bytes(2**22 + 12345) is None
    if os.path.exists("/bin/ps"):
        assert rss_from_ps(os.getpid()) > MiB
    assert rss_from_ps(os.getpid(), ps="/nonexistent/ps") is None


@posix_only
def test_bootstrap_rejects_bad_arguments():
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([SRC, *sys.path])}
    for args in (["{}"], ["{}", "bad module;"], ["{}", "../x"]):
        p = subprocess.run([sys.executable, "-m", "analizator.worker.bootstrap", *args], env=env,
                           capture_output=True, timeout=30)
        assert p.returncode == 2


@posix_only
def test_apply_rlimits_in_a_throwaway_process():
    code = ("from analizator.worker.limits import Limits, apply_rlimits;"
            "import resource;"
            "print(','.join(apply_rlimits(Limits(max_open_files=33))));"
            "print(resource.getrlimit(resource.RLIMIT_NOFILE))")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([SRC, *sys.path])}
    p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    assert "RLIMIT_NOFILE" in p.stdout and "(33, 33)" in p.stdout


@posix_only
def test_error_flood_from_worker_is_a_protocol_violation(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        while True:
            say(out, ErrorMsg(None, "x" * 4000))
    """
    res = go(tmp_path, "w_errflood", body)
    assert res.status == "protocol" and res.detail == "too many error messages"
    assert len(res.errors) == supervisor.MAX_ERRORS + 1


@posix_only
def test_stat_and_file_reads_over_the_pipe(tmp_path):
    from analizator.worker.evidence import FileSetHandler

    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "bands").mkdir()
    (tmp_path / "b" / "Info.plist").write_bytes(b"PLIST")
    (tmp_path / "b" / "bands" / "a").write_bytes(b"BAND-A")
    body = """
    from analizator.worker.client import Channel
    def main(inp, out):
        ch = Channel(inp, out)
        ch.hello("w", "1")
        ch.error(repr((ch.stat(0), ch.stat(1), ch.stat(12), ch.read(1, 3, 12), ch.read(0, 99, 0))))
        ch.done()
        return 0
    """
    res = go(tmp_path, "w_stat", body, on_read=FileSetHandler("sparsebundle", str(tmp_path / "b")))
    assert res.status == "ok", res
    assert res.errors == ("(5, None, 6, b'AND', b'PLIST')",)


@posix_only
def test_stat_refused_for_a_single_window(tmp_path):
    body = """
    from analizator.worker.client import Channel, RemoteReadError
    def main(inp, out):
        ch = Channel(inp, out)
        ch.hello("w", "1")
        try:
            ch.stat(0)
        except RemoteReadError as exc:
            ch.error(str(exc))
        ch.done()
        return 0
    """
    res = go(tmp_path, "w_stat2", body)
    assert res.status == "ok" and res.errors == ("stat not supported for this evidence",)
