"""Parent side of a parser worker (SPEC 4.5, T-012c): spawn, talk IPC, enforce limits, kill.

The worker never gets a path to the evidence: bytes arrive only through `on_read` (T-012d).
Everything the worker sends is untrusted. Status values: ok, timeout, memory, artifacts,
protocol, crashed, sandbox. The FIRST reason that kills the worker wins.
"""
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from analizator.contracts.types import Artifact
from analizator.ipc.frames import FrameError, read_frame, write_frame
from analizator.ipc.messages import (
    WORKER_TO_PARENT,
    ArtifactMsg,
    Done,
    ErrorMsg,
    Hello,
    ProtocolError,
    ReadRequest,
    ReadResult,
    decode,
    encode,
)
from analizator.worker.bootstrap import SANDBOX_EXIT, TMP_ENV
from analizator.worker.limits import Limits, UnsupportedPlatform
from analizator.worker.rss import rss_bytes

ReadHandler = Callable[[ReadRequest], bytes]
EXIT_GRACE_S = 5.0


@dataclass(frozen=True, slots=True)
class WorkerResult:
    status: str
    artifacts: tuple[Artifact, ...] = ()
    errors: tuple[str, ...] = ()
    returncode: int | None = None
    signal: int | None = None
    stderr_tail: str = ""  # hostile text: pass through printable() before showing it
    elapsed_s: float = 0.0
    hello: Hello | None = None
    detail: str = ""


class _StderrTail(threading.Thread):
    """Drains stderr so the worker never blocks on a full pipe; keeps only the last bytes."""

    def __init__(self, stream: object, cap: int) -> None:
        super().__init__(daemon=True)
        self._stream, self._cap, self.buf = stream, cap, bytearray()

    def run(self) -> None:
        while chunk := self._stream.read(65536):  # type: ignore[attr-defined]
            self.buf += chunk
            del self.buf[: -self._cap]


class _Guard:
    """Kill switch shared by the timers and the main loop; the first reason wins."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc, self._lock = proc, threading.Lock()
        self.reason: str | None = None

    def kill(self, reason: str) -> None:
        with self._lock:
            if self.reason is None:
                self.reason = reason
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def _watch_memory(guard: _Guard, limits: Limits, stop: threading.Event) -> None:
    while not stop.wait(limits.rss_poll_seconds):
        if guard.proc.poll() is not None:
            return
        rss = rss_bytes(guard.proc.pid)
        if rss is not None and rss > limits.memory_bytes:
            guard.kill("memory")
            return


def _answer(req: ReadRequest, on_read: ReadHandler) -> ReadResult | ErrorMsg:
    try:
        data = on_read(req)
    except Exception as exc:  # noqa: BLE001 - any handler failure is reported to the worker, not raised
        return ErrorMsg(req.id, f"read failed: {type(exc).__name__}")
    if len(data) > req.length:
        return ErrorMsg(req.id, "read handler returned more than requested")
    return ReadResult(req.id, data)


def _pump(proc: subprocess.Popen[bytes], guard: _Guard, limits: Limits, on_read: ReadHandler):
    arts: list[Artifact] = []
    errors: list[str] = []
    hello: Hello | None = None
    done, detail = False, ""
    try:
        while (raw := read_frame(proc.stdout)) is not None:  # type: ignore[arg-type]
            msg = decode(raw, WORKER_TO_PARENT)
            if hello is None and not isinstance(msg, Hello):
                raise ProtocolError("first message must be hello")
            match msg:
                case Hello():
                    if hello is not None:
                        raise ProtocolError("duplicate hello")
                    hello = msg
                case ReadRequest():
                    write_frame(proc.stdin, encode(_answer(msg, on_read)))  # type: ignore[arg-type]
                case ArtifactMsg(artifact):
                    if len(arts) >= limits.max_artifacts:
                        guard.kill("artifacts")
                        break
                    arts.append(artifact)
                case ErrorMsg(message=text):
                    errors.append(text)
                case Done():
                    done = True
                    break
    except (FrameError, ProtocolError) as exc:
        detail = str(exc)
        guard.kill("protocol")
    except OSError as exc:  # worker died while we were writing to it
        detail = f"pipe error: {type(exc).__name__}"
    return arts, errors, hello, done, detail


def run_worker(
    module: str, limits: Limits, on_read: ReadHandler, *, extra_pythonpath: Sequence[str] = (),
    python: str | None = None,
) -> WorkerResult:
    if sys.platform == "win32":
        raise UnsupportedPlatform("parser worker is not supported on Windows (deferred, T-012e3)")
    with tempfile.TemporaryDirectory(prefix="analizator-w-") as tmpdir:
        return _run(module, limits, on_read, extra_pythonpath, python, tmpdir)


def _run(
    module: str, limits: Limits, on_read: ReadHandler, extra_pythonpath: Sequence[str],
    python: str | None, tmpdir: str,
) -> WorkerResult:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
           TMP_ENV: tmpdir, "TMPDIR": tmpdir}
    if extra_pythonpath:
        env["PYTHONPATH"] = os.pathsep.join(extra_pythonpath)
    cmd = [python or sys.executable, "-X", "utf8", "-s", "-B", "-P", "-m",
           "analizator.worker.bootstrap", limits.to_json(), module]
    start = time.monotonic()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, close_fds=True, start_new_session=True, cwd=tmpdir)
    guard, stop = _Guard(proc), threading.Event()
    tail = _StderrTail(proc.stderr, limits.max_stderr)
    timer = threading.Timer(limits.wall_seconds, guard.kill, ("timeout",))
    watcher = threading.Thread(target=_watch_memory, args=(guard, limits, stop), daemon=True)
    for t in (tail, watcher):
        t.start()
    timer.start()
    try:
        arts, errors, hello, done, detail = _pump(proc, guard, limits, on_read)
        try:
            proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        try:
            proc.wait(timeout=EXIT_GRACE_S)
        except subprocess.TimeoutExpired:
            guard.kill("timeout")
            detail = detail or "worker did not exit after done"
            proc.wait()
    finally:
        timer.cancel()
        stop.set()
        guard.kill(guard.reason or "cleanup")  # reap stragglers in the group
        proc.wait()
        tail.join(timeout=2)
        for f in (proc.stdout, proc.stdin, proc.stderr):
            if f:
                f.close()
    rc = proc.returncode
    reason = guard.reason
    stderr_text = tail.buf.decode("utf-8", "replace")
    if reason is not None and reason in ("timeout", "memory", "artifacts", "protocol"):
        status = reason
    elif rc == SANDBOX_EXIT and "sandbox error" in stderr_text:
        status = "sandbox"
        detail = detail or "worker sandbox failed (Landlock/seccomp)"
    elif done and hello is not None and rc == 0:
        status = "ok"
    else:
        status = "crashed"
        detail = detail or ("worker exited without done" if rc == 0 else "")
    return WorkerResult(status, tuple(arts), tuple(errors), rc, -rc if rc and rc < 0 else None,
                        stderr_text, time.monotonic() - start, hello, detail)
