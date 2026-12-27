"""One disposable VM per sample. No non-VM fallback or VM-initiated channel."""
import os
import platform
import selectors
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

from analizator.vm import protocol as p

TIMEOUT = 260


def runtime() -> Path:
    if sys.platform != "darwin" or platform.machine() != "arm64" or os.geteuid() == 0:
        raise ValueError("VM analysis currently requires an unprivileged Apple-silicon macOS host")
    root = Path.home() / "Library/Application Support/analizator/vm-runtime"
    # Runtime is explicitly provisioned by the examiner, never supplied by evidence.
    for name in ("", "analizator-vm-runner", "vmlinuz", "initrd.img", "root.raw"):
        path = root / name
        try:
            s = path.lstat()
        except FileNotFoundError as exc:
            raise ValueError("VM runtime is not installed; no sample was analysed") from exc
        want = stat.S_ISREG if name else stat.S_ISDIR
        if not want(s.st_mode) or s.st_mode & 0o022 or s.st_uid not in (0, os.getuid()):
            raise ValueError("untrusted VM runtime directory or file")
    return root


def exchange(proc: subprocess.Popen, sample: bytes, timeout: float = TIMEOUT) -> bytes:
    assert proc.stdin is not None and proc.stdout is not None
    rfd, wfd = proc.stdout.fileno(), proc.stdin.fileno()
    os.set_blocking(rfd, False)
    os.set_blocking(wfd, False)
    finish = time.monotonic() + timeout
    reply = bytearray()
    sent = 0
    ready = False
    size = None
    head = p.header(b"SAMP", len(sample))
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


def analyse(sample: bytes, root: Path) -> dict:
    if not 0 < len(sample) <= p.MAX_SAMPLE:
        raise ValueError("sample exceeds the VM size limit")
    proc = subprocess.Popen(
        [str(root / "analizator-vm-runner"), str(root)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, cwd="/", close_fds=True)
    try:
        return p.decode_report(exchange(proc, sample), sample)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        for pipe in (proc.stdin, proc.stdout):
            if pipe is not None:
                pipe.close()
