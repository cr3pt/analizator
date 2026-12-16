# FILE: src/analizator/expose_fuse.py
"""Read-only FUSE file system with the decoded evidence as plain files (T-070), like Arsenal Image
Mounter's "virtual dd": other tools read the image without understanding its container.

Only image FILES are exposed; the evidence's own file system is never mounted (SPEC 4.2). Mount
options: ro, nosuid, nodev, noexec everywhere; on macOS also nobrowse (no Finder, Spotlight or
Quick Look), noappledouble and noapplexattr. Every write-like call fails with EROFS.
Needs libfuse (Linux), macFUSE (macOS) or WinFsp (Windows) and the `mfusepy` package.
"""
import errno
import os
import stat
import sys
import time
from typing import Any

MOUNT_OPTS = {"ro": True, "nosuid": True, "nodev": True, "noexec": True, "fsname": "analizator",
              "default_permissions": True}
MAC_OPTS = {"nobrowse": True, "noappledouble": True, "noapplexattr": True, "volname": "analizator"}
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC


def mount_options(platform: str = sys.platform) -> dict[str, Any]:
    opts = dict(MOUNT_OPTS)
    if platform == "darwin":
        opts.update(MAC_OPTS)
    if platform == "win32":  # WinFsp-FUSE knows none of the Unix flags
        opts = {"ro": True}
    return opts


def load_fuse() -> Any:
    try:
        import mfusepy
    except ImportError as exc:
        raise RuntimeError("expose needs the mfusepy package: pip install 'analizator[expose]'") from exc
    except OSError as exc:  # library not found
        raise RuntimeError(f"expose needs libfuse / macFUSE / WinFsp on this host: {exc}") from exc
    return mfusepy


def build_ops(fuse: Any, files: dict[str, Any], mtime: float | None = None) -> Any:
    """files: name -> source with .size and .read(offset, size)."""
    now = mtime if mtime is not None else time.time()

    class ReadOnlyImages(fuse.Operations):  # type: ignore[misc, name-defined]
        def getattr(self, path: str, fh: int | None = None) -> dict[str, Any]:
            if path == "/":
                return {"st_mode": stat.S_IFDIR | 0o555, "st_nlink": 2, "st_mtime": now, "st_ctime": now,
                        "st_atime": now}
            src = files.get(path[1:])
            if src is None:
                raise fuse.FuseOSError(errno.ENOENT)
            return {"st_mode": stat.S_IFREG | 0o444, "st_nlink": 1, "st_size": src.size, "st_mtime": now,
                    "st_ctime": now, "st_atime": now}

        def readdir(self, path: str, fh: int) -> list[str]:
            if path != "/":
                raise fuse.FuseOSError(errno.ENOTDIR)
            return [".", "..", *files]

        def open(self, path: str, flags: int) -> int:
            if path[1:] not in files:
                raise fuse.FuseOSError(errno.ENOENT)
            if flags & WRITE_FLAGS:
                raise fuse.FuseOSError(errno.EROFS)
            return 0

        def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
            src = files.get(path[1:])
            if src is None:
                raise fuse.FuseOSError(errno.ENOENT)
            try:
                return bytes(src.read(offset, size))
            except OSError as exc:
                raise fuse.FuseOSError(errno.EIO) from exc

        def statfs(self, path: str) -> dict[str, int]:
            return {"f_bsize": 4096, "f_frsize": 4096, "f_blocks": 0, "f_bfree": 0, "f_bavail": 0,
                    "f_files": len(files), "f_ffree": 0, "f_namemax": 255, "f_flag": getattr(os, "ST_RDONLY", 1)}

    def _erofs(*_a: Any, **_k: Any) -> Any:
        raise fuse.FuseOSError(errno.EROFS)

    for name in ("write", "create", "truncate", "unlink", "mkdir", "rmdir", "rename", "chmod", "chown",
                 "symlink", "link", "utimens", "setxattr", "removexattr", "mknod"):
        setattr(ReadOnlyImages, name, _erofs)
    return ReadOnlyImages()


def run(files: dict[str, Any], mountpoint: str, platform: str = sys.platform) -> None:
    """Blocks until unmounted (Ctrl+C, or `umount`/`fusermount -u`)."""
    fuse = load_fuse()
    fuse.FUSE(build_ops(fuse, files), mountpoint, foreground=True, nothreads=True, **mount_options(platform))
