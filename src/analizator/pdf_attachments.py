"""List PDF attachments with the native Poppler CLI, only inside an OS sandbox."""
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _command(sample: str) -> list[str]:
    if sys.platform.startswith("linux") and all(Path("/usr/bin", t).is_file()
                                               for t in ("pdfdetach", "bwrap", "prlimit")):
        args = ["/usr/bin/prlimit", "--as=805306368", "--cpu=12", "--", "/usr/bin/bwrap",
                "--unshare-all", "--die-with-parent", "--ro-bind", "/usr", "/usr",
                "--dev", "/dev", "--tmpfs", "/tmp"]
        for directory in ("/lib", "/lib64"):
            if Path(directory).exists():
                args.extend(["--ro-bind", directory, directory])
        return [*args, "--ro-bind", sample, "/sample.pdf", "--chdir", "/tmp",
                "--", "/usr/bin/pdfdetach", "-list", "/sample.pdf"]
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file():
        for prefix in ("/opt/homebrew", "/usr/local"):
            exe = Path(prefix, "bin/pdfdetach")
            if exe.is_file():
                profile = ('(version 1)(deny default)(allow process-exec)(allow sysctl-read)'
                           '(allow file-read* (subpath "/usr/lib") (subpath "/System")'
                           f' (subpath "{prefix}") (literal "/dev/null") (literal (param "DOC")))')
                return ["/usr/bin/sandbox-exec", "-D", f"DOC={sample}", "-p", profile, str(exe), "-list", sample]
    raise RuntimeError("Sandboxed pdfdetach unavailable")


def list_attachments(data: bytes) -> str:
    import select

    with tempfile.TemporaryDirectory(suffix=".noindex") as temp:
        sample = Path(temp).resolve() / "sample.pdf"
        command = _command(str(sample))
        sample.write_bytes(data)
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env={"LANG": "C", "PATH": "/usr/bin:/bin"}, cwd="/",
                              start_new_session=True) as proc:
            try:
                assert proc.stdout is not None
                deadline = time.monotonic() + 15
                output = bytearray()
                while len(output) < 48000:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                        raise TimeoutError("pdfdetach timeout")
                    block = os.read(proc.stdout.fileno(), 4096)
                    if not block:
                        code = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
                        return f"Exit {code}\n" + output.decode("utf-8", "replace")
                    output.extend(block)
                return output[:48000].decode("utf-8", "replace") + "\n[truncated]"
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
