"""Parent side of a parser worker (SPEC 4.5, T-012c): spawn, talk IPC, enforce limits, kill.

The worker never gets a path to the evidence: bytes arrive only through `on_read` (T-012d).
Everything the worker sends is untrusted. Status values: ok, timeout, memory, artifacts,
protocol, crashed, sandbox, cancelled. The FIRST reason that kills the worker wins.
"""
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from analizator import scan_activity
from analizator.contracts.types import Artifact, FileEntry
from analizator.ipc.frames import FrameError, read_frame, write_frame, write_read_result
from analizator.ipc.messages import (
    WORKER_TO_PARENT,
    ArtifactMsg,
    CachedSha256,
    CachedSha256Result,
    Done,
    EntryMsg,
    ErrorMsg,
    Hello,
    ProtocolError,
    ReadRequest,
    ReadResult,
    Stat,
    StatResult,
    decode,
    encode,
)
from analizator.worker.bootstrap import NO_SANDBOX_ENV, READ_ENV, SANDBOX_EXIT, TMP_ENV
from analizator.worker.client import MAX_ERRORS
from analizator.worker.gate import refuse_unsandboxed_windows, require_worker_sandbox
from analizator.worker.limits import Limits
from analizator.worker.open_progress import OpenProgress, current_progress
from analizator.worker.rss import rss_bytes

ReadHandler = Callable[[ReadRequest], bytes]
ArtifactSink = Callable[[Artifact], None]
EntrySink = Callable[[FileEntry], None]
Starter = Callable[[list[str], dict[str, str], str, Limits], Any]


@dataclass(frozen=True, slots=True)
class _Sinks:
    on_read: ReadHandler
    on_artifact: ArtifactSink | None = None
    on_entry: EntrySink | None = None
    on_cached_sha256: Callable[[str], str | None] | None = None


EXIT_GRACE_S = 5.0
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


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
    peak_rss: int = 0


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
        self.peak_rss = 0

    def kill(self, reason: str) -> None:
        with self._lock:
            if self.reason is None:
                self.reason = reason
        if sys.platform == "win32":
            self.proc.kill()  # TerminateJobObject: the worker and anything it could have started
            return
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def _watch_memory(guard: _Guard, limits: Limits, stop: threading.Event,
                  progress: OpenProgress | None = None,
                  activity: scan_activity.Controller | None = None) -> None:
    while not stop.wait(limits.rss_poll_seconds):
        if guard.proc.poll() is not None:
            return
        if activity is not None:
            activity.sync()
        # Also stop workers doing CPU work or blocked between IPC messages.
        if progress is not None and progress.cancelled():
            guard.kill("cancelled")
            return
        rss = rss_bytes(guard.proc.pid)
        if rss is not None:
            guard.peak_rss = max(guard.peak_rss, rss)
        if limits.enforce_memory and rss is not None and rss > limits.memory_bytes:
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


def _answer_stat(req: Stat, on_read: ReadHandler) -> StatResult | ErrorMsg:
    stat = getattr(on_read, "stat", None)
    if stat is None:
        return ErrorMsg(req.id, "stat not supported for this evidence")
    try:
        return StatResult(req.id, stat(req.file))
    except Exception as exc:  # noqa: BLE001 - reported to the worker like a failed read
        return ErrorMsg(req.id, f"stat failed: {type(exc).__name__}")


def _pump(proc: subprocess.Popen[bytes], guard: _Guard, limits: Limits, sinks: _Sinks,
          activity: scan_activity.Controller | None = None):
    progress = current_progress()
    arts: list[Artifact] = []
    n_arts = n_current = n_hashes = 0
    current_limit = scan_activity.MAX_EVENTS
    if limits.wall_seconds is not None:
        current_limit = min(current_limit, max(32, int(limits.wall_seconds * 12)))
    errors: list[str] = []
    hello: Hello | None = None
    done, detail = False, ""
    try:
        while (raw := read_frame(proc.stdout, results=limits.stream_results and hello is not None)) is not None:  # type: ignore[arg-type]
            if progress is not None and progress.cancelled():
                guard.kill("cancelled")
                break
            msg = decode(raw, WORKER_TO_PARENT, results=limits.stream_results)
            if hello is None and not isinstance(msg, Hello):
                raise ProtocolError("first message must be hello")
            match msg:
                case Hello():
                    if hello is not None:
                        raise ProtocolError("duplicate hello")
                    hello = msg
                case ReadRequest():
                    answer = _answer(msg, sinks.on_read)
                    if progress is not None:
                        progress.record(len(answer.data) if isinstance(answer, ReadResult) else 0)
                    if isinstance(answer, ReadResult):
                        write_read_result(proc.stdin, answer)  # type: ignore[arg-type]
                    else:
                        write_frame(proc.stdin, encode(answer))  # type: ignore[arg-type]
                case Stat():
                    write_frame(proc.stdin, encode(_answer_stat(msg, sinks.on_read)))  # type: ignore[arg-type]
                case CachedSha256(ident, identity):
                    if sinks.on_cached_sha256 is None:
                        raise ProtocolError("cached SHA-256 requests are not enabled for this task")
                    n_hashes += 1
                    # An exceptional run with many matches can still hash bytes in the worker.
                    digest = sinks.on_cached_sha256(identity) if n_hashes <= 65536 else None
                    write_frame(proc.stdin, encode(CachedSha256Result(ident, digest)))  # type: ignore[arg-type]
                case ArtifactMsg(artifact):
                    if (artifact.module, artifact.kind) == ("worker.fs", scan_activity.KIND):
                        n_current += 1
                        if activity is None or (not limits.stream_results and n_current > current_limit):
                            raise ProtocolError("unexpected or excessive current file telemetry")
                        activity.emit(proc.pid, artifact.data)
                        continue
                    if limits.max_artifacts is not None and n_arts >= limits.max_artifacts:
                        guard.kill("artifacts")
                        break
                    n_arts += 1
                    if sinks.on_artifact is None:
                        arts.append(artifact)
                    else:
                        sinks.on_artifact(artifact)
                case EntryMsg(entry):
                    if sinks.on_entry is None:
                        raise ProtocolError("entry messages not expected")
                    sinks.on_entry(entry)
                case ErrorMsg(message=text):
                    if not limits.stream_results and len(errors) > MAX_ERRORS:  # an honest worker sends MAX_ERRORS + 1 at most
                        raise ProtocolError("too many error messages")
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
    python: str | None = None, params: dict[str, Any] | None = None,
    on_artifact: ArtifactSink | None = None, on_entry: EntrySink | None = None,
    files: Mapping[str, bytes] | None = None, sandbox: bool = True, secret: str | None = None,
    read_dirs: Sequence[str] = (), on_cached_sha256: Callable[[str], str | None] | None = None,
) -> WorkerResult:
    """Run `module` in a sandboxed worker. With on_artifact/on_entry results are streamed to the
    callbacks (not kept in WorkerResult.artifacts); max_artifacts still applies to artifacts.
    files: examiner-side inputs (e.g. compiled rules) written into the worker's per-run
    directory, readable by the worker under its sandbox; names must be plain file names.
    sandbox=False (only from --unsafe-no-sandbox) skips Landlock/seccomp; rlimits still apply.
    secret: passed only in the worker's environment (unlock.SECRET_ENV), never in argv or a file.
    read_dirs: examiner-side directories the sandbox also lets the worker read (T-046: ClamAV)."""
    from analizator.diagnostics import event

    task = (params or {}).get("op")
    event("worker_start", module=module, op=task, container=(params or {}).get("container"), sandbox=sandbox,
          memory_limit=limits.memory_bytes if limits.enforce_memory else None, index_budget=(params or {}).get("index_bytes"))
    require_worker_sandbox()  # even with sandbox=False: the flag never unlocks an unsandboxed host
    refuse_unsandboxed_windows(sandbox)
    if sys.platform.startswith("linux") and (0 in os.getresuid() or 0 in os.getresgid()):
        # RLIMIT_FSIZE and a capability drop cannot change the owner of created files.
        # Check before staging inputs, including for the explicit no-sandbox mode.
        event("worker_end", status="sandbox", reason="privileged_user")
        return WorkerResult("sandbox", detail="Linux parser workers require an unprivileged user "
                            "and group. Run without sudo or root credentials.")
    read_dirs = [os.path.abspath(d) for d in read_dirs]
    detectors = (params or {}).get("detectors")
    if on_cached_sha256 is not None:
        from analizator.file_scan_history import DIGEST_CACHE_DETECTORS

        if (not sandbox or task != "scan" or not isinstance(detectors, (tuple, list))
                or not any(name in DIGEST_CACHE_DETECTORS for name in detectors if type(name) is str)
                or (params or {}).get("scan_cached_sha256") is not True
                or (params or {}).get("priority_phase") not in ("unrecognized", "recognized")):
            raise ValueError("cached SHA-256 requires an eligible sandboxed priority pass")
    volatile = (params or {}).get("clamav") is not None or (
        isinstance(detectors, (tuple, list)) and "clamav" in detectors)
    if volatile and not sandbox:
        raise ValueError("ClamAV evidence scans require the worker sandbox")
    with _workdir([*extra_pythonpath, *read_dirs], volatile=volatile) as (tmpdir, starter):
        for name, data in (files or {}).items():
            if not _FILE_NAME.fullmatch(name):
                raise ValueError(f"invalid worker file name {name!r}")
            with open(os.path.join(tmpdir, name), "xb") as fh:
                fh.write(data)
        sinks = _Sinks(on_read, on_artifact, on_entry, on_cached_sha256)
        result = _run(module, limits, sinks, extra_pythonpath, python, tmpdir, params, sandbox, secret,
                      starter, read_dirs)
        signame = None
        if result.signal:
            try:
                signame = signal.Signals(result.signal).name
            except ValueError:
                signame = str(result.signal)
        event("worker_end", op=task, status=result.status, rc=result.returncode, signal=signame,
              seconds=round(result.elapsed_s, 3), errors=len(result.errors), peak_rss=result.peak_rss or None,
              reads=getattr(on_read, "requests", None), bytes_served=getattr(on_read, "bytes_served", None))
        return result


def _popen(cmd: list[str], env: dict[str, str], cwd: str, limits: Limits) -> subprocess.Popen[bytes]:
    return subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, close_fds=True, start_new_session=True, cwd=cwd,
                            umask=0o077 if sys.platform.startswith("linux") else -1)


@contextmanager
def _workdir(extra_pythonpath: Sequence[str], *, volatile: bool = False) -> Iterator[tuple[str, Starter]]:
    """Per-run directory and process starter. Windows: inside the AppContainer folder (T-012e3d)."""
    if volatile:
        from analizator.worker.clamav_ram import workspace

        with workspace() as ram:
            yield os.path.realpath(ram), _popen
        return
    if sys.platform != "win32":
        with tempfile.TemporaryDirectory(prefix="analizator-w-") as d:
            # Seatbelt allows the resolved directory, not the /var alias in macOS TMPDIR.
            yield (os.path.realpath(d) if sys.platform == "darwin" else d), _popen
        return
    from analizator.worker.win import launch

    with launch.container(list(extra_pythonpath)) as c, launch.run_dir(c) as d:
        yield d, launch.starter(c)


def _run(
    module: str, limits: Limits, sinks: _Sinks, extra_pythonpath: Sequence[str],
    python: str | None, tmpdir: str, params: dict[str, Any] | None, sandbox: bool = True,
    secret: str | None = None, starter: Starter = _popen, read_dirs: Sequence[str] = (),
) -> WorkerResult:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
           TMP_ENV: tmpdir, "TMPDIR": tmpdir}
    if sys.platform.startswith("linux"):
        # zoneinfo imports sysconfig, which expands "~" for its user scheme.
        # Without HOME this can reach an NSS socket and trigger SIGSYS. Use only
        # the worker's existing scratch directory, never the examiner's home.
        env["HOME"] = tmpdir
    if not sandbox:
        env[NO_SANDBOX_ENV] = "1"
    if read_dirs:
        env[READ_ENV] = os.pathsep.join(read_dirs)
    if secret is not None:
        from analizator.unlock import SECRET_ENV

        env[SECRET_ENV] = secret
    if extra_pythonpath:
        env["PYTHONPATH"] = os.pathsep.join(extra_pythonpath)
    cmd = [python or sys.executable, "-X", "utf8", "-s", "-B", "-P", "-m",
           "analizator.worker.bootstrap", limits.to_json(), module]
    if params is not None:
        cmd.append(json.dumps(params, separators=(",", ":")))
    progress = current_progress()
    if progress is not None and progress.cancelled():
        return WorkerResult("cancelled")
    start = time.monotonic()
    activity = None
    if (module == "analizator.worker.tasks.fs" and (params or {}).get("op") in ("scan", "digests")
            and scan_activity.GATE_ENV in os.environ):
        gate = os.path.join(tmpdir, scan_activity.CONTROL)
        try:
            activity = scan_activity.Controller(gate)
        except (OSError, ValueError, KeyError):
            pass  # optional examiner view must never prevent scanning
        else:
            env[scan_activity.WORKER_ENV] = gate
    try:
        proc: Any = starter(cmd, env, tmpdir, limits)
    except BaseException:
        if activity is not None:
            activity.close(0)
        raise
    guard, stop = _Guard(proc), threading.Event()
    tail = _StderrTail(proc.stderr, limits.max_stderr)
    timer = (threading.Timer(limits.wall_seconds, guard.kill, ("timeout",))
             if limits.wall_seconds is not None else None)
    watcher = threading.Thread(target=_watch_memory, args=(guard, limits, stop, progress, activity), daemon=True)
    for t in (tail, watcher):
        t.start()
    if timer is not None:
        timer.start()
    try:
        arts, errors, hello, done, detail = _pump(proc, guard, limits, sinks, activity)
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
        if timer is not None:
            timer.cancel()
        stop.set()
        guard.kill(guard.reason or "cleanup")  # reap stragglers in the group
        proc.wait()
        if activity is not None:
            watcher.join()
            activity.close(proc.pid)
        tail.join(timeout=2)
        for f in (proc.stdout, proc.stdin, proc.stderr):
            if f:
                f.close()
        if hasattr(proc, "close"):  # Windows SandboxedProcess: release process and job handles
            proc.close()
    rc = proc.returncode
    reason = guard.reason
    stderr_text = tail.buf.decode("utf-8", "replace")
    if reason is not None and reason in ("timeout", "memory", "artifacts", "protocol", "cancelled"):
        status = reason
    elif rc == SANDBOX_EXIT and "sandbox error" in stderr_text:
        status = "sandbox"
        detail = detail or ("worker sandbox failed (AppContainer check)" if sys.platform == "win32" else
                            "worker sandbox failed (Landlock/seccomp/Seatbelt); --unsafe-no-sandbox "
                            "overrides at your own risk")
    elif done and hello is not None and rc == 0:
        status = "ok"
    elif done and hello is not None and rc == 1 and errors:
        status = "failed"  # orderly exit: the task reported why (bad evidence, not a worker fault)
    else:
        status = "crashed"
        if rc is not None and rc < 0 and sys.platform != "win32":
            try:
                reason_text = signal.Signals(-rc).name
            except ValueError:
                reason_text = f"signal {-rc}"
        elif rc == 0:
            reason_text = "worker exited without done"
        else:
            reason_text = f"exit {rc}"
        detail = f"{reason_text}: {detail}" if detail else reason_text
    return WorkerResult(status, tuple(arts), tuple(errors), rc, -rc if rc and rc < 0 else None,
                        stderr_text, time.monotonic() - start, hello, detail, guard.peak_rss)


def sandbox_mode(platform: str = sys.platform, enabled: bool = True) -> str:
    """What isolates workers on this host, for the audit log (SPEC 4.6)."""
    if not enabled:
        return "DISABLED (--unsafe-no-sandbox)"
    if platform.startswith("linux"):
        return "landlock+seccomp"
    if platform == "darwin":
        return "seatbelt"
    if platform == "win32":
        return "appcontainer+job"
    return "unsupported"
