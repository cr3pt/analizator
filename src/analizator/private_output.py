"""Private creation modes. Never change process umask or chmod existing cases."""
import os
import stat
import sys
from pathlib import Path


def private_opener(path: str, flags: int) -> int:
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)


def private_file(path: Path) -> None:
    """Precreate a database (SQLite derives journal modes from it) or a marker."""
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Expected a regular file: {path}") from None
    else:
        os.close(fd)


def private_directory(path: Path) -> None:
    """Create missing parents privately too. Path.mkdir(parents=True) uses 0777 for them."""
    if not path.parent.exists():
        private_directory(path.parent)
    path.mkdir(mode=0o700, exist_ok=True)


def check_destination(path: str, allow_indexing: bool = False) -> None:
    """Check a file destination, resolving aliases before testing folder names."""
    if sys.platform == "darwin" and not allow_indexing:
        if not any(p.name.endswith(".noindex") for p in Path(path).resolve().parents):
            raise ValueError("On macOS choose a folder ending in .noindex or pass --allow-indexing")


def unpack_folder(archive: str) -> Path:
    path = Path(archive).absolute()
    if sys.platform == "darwin":
        return path.with_name(path.name + ".unpack.noindex")
    if os.name == "posix":
        return path.with_name(path.name + ".unpack")
    return path.parent


def prepare_unpack(archive: str, out_dir: str | None, allow_indexing: bool) -> str:
    if out_dir:
        folder = Path(out_dir).absolute()
        check_destination(str(folder / "manifest.json"), allow_indexing)
    else:
        folder = unpack_folder(archive)
        if os.name == "posix":
            folder.mkdir(mode=0o700, exist_ok=True)
            st = folder.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise ValueError(f"Expected a private unpack folder owned by this user: {folder}")
            check_destination(str(folder / "manifest.json"), allow_indexing)
    return str(folder)
