# FILE: src/analizator/unpack/sevenzip.py
"""7z through py7zr inside the sandboxed worker (T-048b): every coder, AES-256 with a password.

py7zr pushes decoded bytes into writer objects, so members go straight to a Sink (the worker turns
it into IPC chunks). A member is closed only when the next one starts or extraction ends, because
py7zr checks a member's CRC after closing its writer: a CRC or password failure is then reported
on that member (the parent deletes it) and the members not reached are listed as skipped.
Without py7zr (optional extra `7z`) the worker falls back to libarchive, which cannot decrypt.
"""
import lzma
import zlib
from typing import IO, Any, Protocol

MAX_NAME = 4096


class Sink(Protocol):
    def begin(self, name: str, size: int | None, mtime: int | None) -> None: ...
    def write(self, data: bytes) -> None: ...
    def end(self, error: str | None) -> None: ...
    def skip(self, name: str, reason: str) -> None: ...


def available() -> bool:
    try:
        import py7zr  # noqa: F401
    except ImportError:
        return False
    return True


class _Writer:
    """py7zr Py7zIO duck type: forwards writes, never seeks back."""

    def __init__(self, sink: Sink) -> None:
        self._sink, self._n = sink, 0

    def write(self, s: bytes | bytearray) -> int:
        self._sink.write(bytes(s))
        self._n += len(s)
        return len(s)

    def read(self, size: int | None = None) -> bytes:
        return b""

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._n

    def seekable(self) -> bool:
        return False

    def flush(self) -> None:
        pass

    def size(self) -> int:
        return self._n

    def close(self) -> None:
        pass


class _Factory:
    """py7zr WriterFactory: name (as py7zr sanitised it) -> member metadata -> begin on the sink."""

    def __init__(self, sink: Sink, meta: dict[str, tuple[str, int | None, int | None]]) -> None:
        self.sink, self.meta, self.open, self.done = sink, meta, False, set[str]()

    def create(self, filename: str) -> _Writer:
        self.finish(None)
        name, size, mtime = self.meta.get(filename, (filename, None, None))
        self.done.add(filename)
        self.sink.begin(name, size, mtime)
        self.open = True
        return _Writer(self.sink)

    def finish(self, error: str | None) -> None:
        if self.open:
            self.sink.end(error)
            self.open = False


def _key(name: str) -> str | None:
    """The key py7zr gives the writer factory for `name`; None when py7zr refuses the path."""
    from py7zr.exceptions import Bad7zFile
    from py7zr.helpers import get_sanitized_output_path

    try:
        return str(get_sanitized_output_path(name, None).as_posix())
    except (Bad7zFile, ValueError, OSError):
        return None


def _plan(z: Any, sink: Sink) -> tuple[list[str], dict[str, tuple[str, int | None, int | None]]]:
    targets: list[str] = []
    meta: dict[str, tuple[str, int | None, int | None]] = {}
    for f in z.files:
        name = str(f.filename)[:MAX_NAME]
        if f.is_directory:
            continue
        if f.is_symlink or f.is_junction or f.is_socket:
            sink.skip(name, "link: not unpacked" if not f.is_socket else "special file: not unpacked")
            continue
        key = _key(name)
        if key is None or key in meta:
            sink.skip(name, "unsafe or duplicate path: not unpacked")
            continue
        lw = f.lastwritetime
        meta[key] = (name, int(f.uncompressed), int(lw.totimestamp()) if lw is not None else None)
        targets.append(name)
    return targets, meta


def extract(fh: IO[bytes], password: str | None, sink: Sink) -> None:
    import py7zr
    from py7zr.exceptions import ArchiveError, PasswordRequired

    from analizator.unpack.members import PasswordError

    try:
        z = py7zr.SevenZipFile(fh, mode="r", password=password)
    except PasswordRequired as exc:  # encrypted header
        raise PasswordError("password-required", "the archive is encrypted: give its password") from exc
    except Exception as exc:  # noqa: BLE001 - py7zr reports a garbled header as almost anything
        if password is not None:  # an encrypted header decoded with a wrong key looks corrupt
            raise PasswordError("wrong-password", "the password does not open the archive") from exc
        raise ValueError(f"cannot open the 7z archive: {exc}") from exc
    with z:
        if z.needs_password() and password is None:
            raise PasswordError("password-required", "the archive is encrypted: give its password")
        targets, meta = _plan(z, sink)
        fac = _Factory(sink, meta)
        try:
            z.extract(targets=targets, factory=fac)  # type: ignore[arg-type]
        except PasswordRequired as exc:
            fac.finish("password required")
            raise PasswordError("password-required", "the archive is encrypted: give its password") from exc
        except (ArchiveError, lzma.LZMAError, zlib.error, EOFError, ValueError, OSError) as exc:
            if z.needs_password() and len(fac.done) <= 1:  # garbage from the first member = wrong key
                fac.finish("wrong password")
                raise PasswordError("wrong-password", "the password does not open the archive") from exc
            fac.finish(f"{type(exc).__name__}: {exc}"[:300])
            for key, (name, _, _) in meta.items():
                if key not in fac.done:
                    sink.skip(name, "not decoded: extraction stopped at an earlier error")
            return
        fac.finish(None)

