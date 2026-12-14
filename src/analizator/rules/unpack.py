# FILE: src/analizator/rules/unpack.py
"""Safe extraction of downloaded ZIP archives: only wanted suffixes, no traversal, size caps."""
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

MAX_MEMBERS = 50_000


def _safe_name(name: str) -> PurePosixPath | None:
    p = PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute() or not p.parts or any(x in ("", ".", "..") or ":" in x for x in p.parts):
        return None
    return p


def extract(archive: Path, dest: Path, suffixes: tuple[str, ...], max_total: int,
            max_file: int | None = None, strip: int = 0,
            progress: Callable[[int], None] | None = None) -> list[Path]:
    """Extract members whose name ends with one of suffixes into dest; skip everything else.
    strip: leading path components to drop. Returns the written paths (sorted)."""
    out: list[Path] = []
    total = 0
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise ValueError(f"{archive.name}: more than {MAX_MEMBERS} members")
        for info in infos:
            if info.is_dir() or not info.filename.lower().endswith(suffixes):
                continue
            rel = _safe_name(info.filename)
            if rel is None or len(rel.parts) <= strip:
                raise ValueError(f"{archive.name}: unsafe member name {info.filename!r}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"{archive.name}: symlink member {info.filename!r}")
            total += info.file_size
            if total > max_total or (max_file is not None and info.file_size > max_file):
                raise ValueError(f"{archive.name}: unpacked size exceeds the limit")
            target = dest.joinpath(*rel.parts[strip:])
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "xb") as dst:
                _copy(src, dst, info.file_size, progress)
            out.append(target)
    return sorted(out)


def _copy(src, dst, declared: int, progress: Callable[[int], None] | None = None) -> None:  # type: ignore[no-untyped-def]
    """Copy at most `declared` bytes: a member whose real size exceeds its header is rejected."""
    left = declared
    while chunk := src.read(min(1 << 20, left + 1)):
        left -= len(chunk)
        if left < 0:
            raise ValueError("member larger than its declared size")
        dst.write(chunk)
        if progress:
            progress(declared - left)
    if left:
        raise ValueError("member shorter than its declared size")
