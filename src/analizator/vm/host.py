"""One disposable VM per sample. No non-VM fallback or VM-initiated channel."""
import os
import queue
import re
import selectors
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from threading import Thread

from analizator.imageio.archive import archive_format
from analizator.vm import archive_scope, backend, text_preview
from analizator.vm import protocol as p

TIMEOUT = 260


def runtime() -> Path:
    kind, _ = backend.current()
    base = backend.base_dir(kind)
    # Activating a generation swaps only a small, non-symlink reference.
    _trusted(base, stat.S_ISDIR)
    pointer = base / "current"
    _trusted(pointer, stat.S_ISREG)
    with pointer.open("rt", encoding="ascii") as stream:
        generation = stream.read(80).strip()
    if not re.fullmatch(r"vm-[0-9a-f]{24}", generation):
        raise ValueError("invalid VM runtime generation")
    return validate_root(base / generation)


def _trusted(path: Path, kind) -> None:
    try:
        s = path.lstat()
    except FileNotFoundError as exc:
        raise ValueError("VM runtime is not installed; run the VM setup from the project checkout") from exc
    if (backend.is_link(s) or not kind(s.st_mode)
            or (os.name == "posix" and (s.st_mode & 0o022 or s.st_uid not in (0, os.getuid())))):
        raise ValueError("untrusted VM runtime directory or file")


def validate_root(root: Path) -> Path:
    _trusted(root, stat.S_ISDIR)
    kind, arch = backend.current()
    names = ("vmlinuz", "initrd.img", "root.raw")
    if kind == "apple":
        names += ("analizator-vm-runner",)
    else:
        _trusted(root / "platform", stat.S_ISREG)
        if (root / "platform").stat().st_size > 32 or (root / "platform").read_text(
            encoding="ascii"
        ).strip() != f"{kind}/{arch}":
            raise ValueError("VM runtime does not match the host architecture")
    for name in names:
        path = root / name
        _trusted(path, stat.S_ISREG)
        if path.stat().st_size <= 0:
            raise ValueError("incomplete VM runtime")
    return root


def _sample_header(size, documents, preview):
    if preview is None:
        return p.header(b"ADOC" if documents else b"SAMP", size)
    if documents:
        raise ValueError("choose a single VM action")
    prefix = text_preview.encode(preview)
    return p.header(b"TEXT", size + len(prefix)) + prefix


def exchange(proc: subprocess.Popen, sample: bytes, timeout: float = TIMEOUT, *, documents: bool = False, preview: dict | None = None) -> bytes:
    assert proc.stdin is not None and proc.stdout is not None
    rfd, wfd = proc.stdout.fileno(), proc.stdin.fileno()
    os.set_blocking(rfd, False)
    os.set_blocking(wfd, False)
    finish = time.monotonic() + timeout
    reply = bytearray()
    sent = 0
    ready = False
    size = None
    head = _sample_header(len(sample), documents, preview)
    data = memoryview(sample)
    with selectors.DefaultSelector() as selector:
        selector.register(rfd, selectors.EVENT_READ)
        while True:
            remaining = finish - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("VM did not finish in time")
            for key, _ in selector.select(remaining):
                if key.fd == rfd:
                    chunk = os.read(rfd, 8192)
                    if not chunk:
                        raise ValueError("VM closed the channel without a complete report")
                    reply.extend(chunk)
                    if not ready and len(reply) >= 4:
                        if bytes(reply) != b"AVM1":
                            raise ValueError("invalid VM startup response")
                        ready = True
                        reply.clear()
                        selector.register(wfd, selectors.EVENT_WRITE)
                        continue
                    if ready and len(reply) >= 8 and size is None:
                        tag, size = struct.unpack_from(">4sI", reply)
                        if tag != b"RSLT" or not 1 <= size <= p.MAX_REPLY:
                            raise ValueError("invalid VM reply frame")
                    if size is not None and len(reply) >= size + 8:
                        if len(reply) != size + 8 or sent != len(head) + len(data):
                            raise ValueError("unexpected VM reply bytes")
                        return bytes(reply[8:])
                else:
                    block = head[sent:] if sent < len(head) else data[sent - len(head):sent - len(head) + 65536]
                    try:
                        sent += os.write(wfd, block)
                    except BlockingIOError:
                        continue
                    if sent == len(head) + len(data):
                        selector.unregister(wfd)


def _pipe_exchange(proc: subprocess.Popen, sample: bytes, timeout: float = TIMEOUT, *, documents: bool = False, preview: dict | None = None) -> bytes:
    """Bounded protocol for Windows anonymous pipes (not selectable with selectors)."""
    assert proc.stdin is not None and proc.stdout is not None
    outcome = queue.Queue(maxsize=1)

    def transfer():
        try:
            if p.read_exact(proc.stdout, 4) != b"AVM1":
                raise ValueError("invalid VM startup response")
            proc.stdin.write(_sample_header(len(sample), documents, preview))
            for offset in range(0, len(sample), 1 << 20):
                proc.stdin.write(sample[offset:offset + (1 << 20)])
            proc.stdin.flush()
            outcome.put(p.read_frame(proc.stdout, b"RSLT", p.MAX_REPLY))
        except (OSError, ValueError) as exc:
            outcome.put(exc)

    Thread(target=transfer, daemon=True).start()
    try:
        result = outcome.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError("VM did not finish in time") from exc
    if isinstance(result, Exception):
        raise result
    return result


def _win_job(proc: subprocess.Popen):
    import ctypes
    from ctypes import wintypes

    from analizator.worker.win import winapi as k

    assign = k.kernel32.AssignProcessToJobObject
    assign.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    assign.restype = wintypes.BOOL
    job = k.kernel32.CreateJobObjectW(None, None)
    k.check(job, "CreateJobObjectW")
    info = k.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = k.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    try:
        k.check(k.kernel32.SetInformationJobObject(job, k.JobObjectExtendedLimitInformation,
                                                   ctypes.byref(info), ctypes.sizeof(info)), "VM job limits")
        k.check(assign(job, int(proc._handle)), "Assign VM to process-lifetime job")
    except BaseException:
        k.kernel32.CloseHandle(job)
        raise
    return lambda: k.kernel32.CloseHandle(job)


def analyse(sample: bytes, root: Path, *, diagnostics: bool = False, documents: bool = False,
            preview: dict | None = None) -> dict:
    if not 0 < len(sample) <= p.MAX_SAMPLE:
        raise ValueError("sample exceeds the VM size limit")
    if preview is not None and (documents or not text_preview.valid(preview)):
        raise ValueError("invalid VM text selection")
    kind, arch = backend.current()
    validate_root(root)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    kwargs = {}
    if kind == "apple":
        command = [str(root / "analizator-vm-runner"), str(root)]
    else:
        qemu = backend.qemu_binary(kind, arch)
        gate = Path(__file__).with_name("qemu_gate.py")
        command = [sys.executable, "-I", str(gate), kind, str(os.getpid()),
                   *backend.qemu_args(kind, arch, qemu, root)]
        if kind == "whpx":
            windows = os.environ.get("SYSTEMROOT", r"C:\Windows")
            env = {"SYSTEMROOT": windows, "PATH": f"{qemu.parent};{Path(windows) / 'System32'}"}
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=None if diagnostics else subprocess.DEVNULL, env=env, cwd=str(root),
                            close_fds=True, **kwargs)
    close_job = None
    try:
        if kind == "whpx":
            close_job = _win_job(proc)
            assert proc.stdin is not None
            proc.stdin.write(b"G")
            proc.stdin.flush()
        runner = _pipe_exchange if kind == "whpx" else exchange
        if preview is not None:
            raw = runner(proc, sample, timeout=100, preview=preview)
            return text_preview.decode(raw, preview)
        raw = runner(proc, sample, documents=True) if documents else runner(proc, sample)
        head = sample[:512]
        archive = documents or archive_scope.identify(head) is not None or archive_format(head) is not None
        return p.decode_report(raw, sample, require_inventory=archive)
    finally:
        if close_job:
            close_job()
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        for pipe in (proc.stdin, proc.stdout):
            if pipe is not None:
                pipe.close()
