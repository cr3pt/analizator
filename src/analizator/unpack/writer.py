# FILE: src/analizator/unpack/writer.py
"""Parent side of unpacking (T-048): validate the worker's stream and write members to disk.

The worker is untrusted: names go through names.safe_parts, chunks must arrive in order, and
nothing is ever overwritten (O_EXCL, no symlinks followed). A finished file is made read-only and
hashed (MD5, SHA-1, SHA-256) as it is written. A member that fails (bad CRC, short data, a name
that is refused or already exists) leaves no file behind and is recorded with its error.
"""
import base64
import binascii
import hashlib
import os
import shutil
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from analizator.contracts.types import Artifact
from analizator.unpack.names import UnsafeName, safe_parts

CHUNK = 512 << 10
RESERVE = 1 << 30  # stop before the disk is full: the examiner's system keeps working
CHECK_EVERY = 64 << 20
_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)


def open_output_directory(path: str, *, require_private: bool = True) -> int:
    """Open the canonical output path without re-resolving any symlinks."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    path = os.path.abspath(path)
    fd = os.open(os.path.sep, flags)
    try:
        for part in Path(path).parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        if require_private:
            _private_directory_fd(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _private_directory_fd(fd: int) -> None:
    st = os.fstat(fd)
    if st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise UnsafeName("output directories must be owned by this user and not writable by others")


class UnpackWriteError(ValueError):
    """The stream is malformed or the output folder cannot take more: the run stops."""


class UnpackWriter:
    def __init__(self, out_dir: str, single_name: str, max_total: int = 0,
                 progress: Callable[[int], None] | None = None, *, windows_root: int | None = None) -> None:
        self.out_dir, self.single, self.max_total = os.path.abspath(out_dir), single_name, max_total
        self.progress = progress
        self.total, self._since_check = 0, 0
        self.files: list[dict[str, Any]] = []
        self.skipped: list[dict[str, Any]] = []
        self._cur: dict[str, Any] | None = None
        self._last_seq = 0
        self._root_fd = open_output_directory(self.out_dir) if os.name == "posix" else None

        self._windows = ExitStack()
        self._closed = False
        self._win_root: int | None = None
        if os.name == "nt":
            from analizator.unpack.windows_output import pin_output

            self._win_root = (windows_root if windows_root is not None
                              else self._windows.enter_context(pin_output(self.out_dir)))
        elif os.name != "posix":
            raise UnpackWriteError("unsupported platform for secure unpack output")

    def _open_windows(self, cur: dict[str, Any], name: str) -> None:
        from analizator.unpack.windows_output import stage_output

        parts = safe_parts(name) if name else safe_parts(self.single)
        cur["path"] = "/".join(parts)
        with ExitStack() as stack:
            assert self._win_root is not None
            staged = stack.enter_context(stage_output(self._win_root, parts))
            cur["fd"], cur["staged"] = staged.fd, staged
            cur["windows"] = stack.pop_all()

    def _open_anchored(self, cur: dict[str, Any], name: str) -> None:
        assert self._root_fd is not None
        parts = safe_parts(name) if name else safe_parts(self.single)
        cur["path"] = "/".join(parts)
        parent = os.dup(self._root_fd)
        try:
            for part in parts[:-1]:
                try:
                    os.mkdir(part, 0o700, dir_fd=parent)
                except FileExistsError:
                    pass
                try:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                except OSError as exc:
                    raise UnsafeName(f"{part!r} is not a folder that can be opened safely") from exc
                os.close(parent)
                parent = child
                _private_directory_fd(parent)
            cur["fd"] = os.open(parts[-1], _FLAGS, 0o600, dir_fd=parent)
            cur["parent_fd"], cur["name"] = parent, parts[-1]
        finally:
            if "parent_fd" not in cur:
                os.close(parent)

    def _open(self, seq: int, name: str) -> dict[str, Any]:
        cur: dict[str, Any] = {"seq": seq, "member": name or None, "path": None, "fd": None, "written": 0,
                               "saved": 0, "h": [hashlib.md5(), hashlib.sha1(), hashlib.sha256()], "error": None}
        try:
            if self._root_fd is not None:
                self._open_anchored(cur, name)
            else:
                self._open_windows(cur, name)
        except FileExistsError:
            cur["error"] = f"{cur['path']} already exists: never overwritten"
        except (UnsafeName, OSError) as exc:
            cur["error"] = str(exc)[:300]
        return cur

    def _seq(self, seq: Any) -> int:
        if type(seq) is not int or seq <= self._last_seq:
            raise UnpackWriteError("unpack stream out of order")
        self._last_seq = seq
        return seq

    def feed(self, a: Artifact) -> None:
        if self._closed:
            raise UnpackWriteError("unpack writer is closed")
        d = a.data
        if a.kind == "unpack_skip":
            if self._cur is not None:
                raise UnpackWriteError("member not finished")
            self.skipped.append({"member": a.source_path, "reason": str(d.get("reason"))[:300]})
            self._seq(d.get("seq"))
            return
        if a.kind != "unpack_data":
            raise UnpackWriteError(f"unexpected message {a.kind!r}")
        seq, off, b64 = d.get("seq"), d.get("offset"), d.get("b64")
        if type(off) is not int or not isinstance(b64, str):
            raise UnpackWriteError("malformed unpack message")
        cur = self._cur
        if cur is None:
            cur = self._cur = self._open(self._seq(seq), a.source_path)
        if seq != cur["seq"] or off != cur["written"] or (a.source_path or None) != cur["member"]:
            raise UnpackWriteError(f"unpack stream inconsistent at member {cur['seq']}")
        try:
            data = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise UnpackWriteError(f"bad chunk data: {exc}") from exc
        self._write(cur, data)
        if d.get("last") is True:
            err = d.get("error")
            self._finish(cur, str(err)[:300] if err else None, d.get("mtime"))

    def _write(self, cur: dict[str, Any], data: bytes) -> None:
        if len(data) > CHUNK:
            raise UnpackWriteError("chunk larger than the protocol allows")
        if self.max_total and self.total + len(data) > self.max_total:
            raise UnpackWriteError(f"unpacked data would exceed {self.max_total} bytes")
        self._since_check += len(data)
        if self._since_check >= CHECK_EVERY:
            self._since_check = 0
            if shutil.disk_usage(self.out_dir).free < RESERVE + CHECK_EVERY:
                raise UnpackWriteError(f"less than 1 GiB free in {self.out_dir}: unpacking stopped")
        cur["written"] += len(data)
        self.total += len(data)
        if cur["fd"] is not None and not cur["error"]:
            remaining = memoryview(data)
            try:
                while remaining:
                    n = os.write(cur["fd"], remaining)
                    if not 0 < n <= len(remaining):
                        raise OSError("incomplete file write")
                    for h in cur["h"]:
                        h.update(remaining[:n])
                    cur["saved"] += n
                    remaining = remaining[n:]
            except OSError as exc:
                cur["error"] = f"write failed: {exc}"[:300]
        if self.progress:
            self.progress(self.total)

    def _finish(self, cur: dict[str, Any], error: str | None, mtime: Any) -> None:
        self._cur = None
        error = cur["error"] or error
        if cur["fd"] is not None:
            if (parent := cur.get("parent_fd")) is not None:
                try:
                    try:
                        if not error:
                            os.fchmod(cur["fd"], 0o400)
                    except OSError as exc:
                        error = f"cannot set read-only mode: {exc}"[:300]
                    finally:
                        os.close(cur["fd"])
                    if error:
                        # Keep the check and cleanup relative to the same opened directory.
                        os.unlink(cur["name"], dir_fd=parent)
                finally:
                    os.close(parent)
            else:
                with cur["windows"]:
                    try:
                        if not error:
                            cur["staged"].commit()
                    except FileExistsError:
                        error = f"{cur['path']} already exists: never overwritten"
                    except OSError as exc:
                        error = f"cannot publish unpacked member: {exc}"[:300]
        md5, sha1, sha256 = (h.hexdigest() for h in cur["h"])
        rec = {"member": cur["member"], "path": None if error else cur["path"], "size": cur["saved"],
               "mtime": mtime if type(mtime) is int else None, "error": error}
        if not error:
            rec.update(md5=md5, sha1=sha1, sha256=sha256)
        self.files.append(rec)

    def close(self) -> None:
        """Worker stopped mid-member: remove the partial file and record why."""
        try:
            if self._cur is not None:
                self._finish(self._cur, "stream ended before the member was complete", None)
        finally:
            self._closed = True
            try:
                if self._root_fd is not None:
                    os.close(self._root_fd)
                    self._root_fd = None
            finally:
                self._windows.close()
