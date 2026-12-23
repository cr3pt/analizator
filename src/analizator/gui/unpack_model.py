# FILE: src/analizator/gui/unpack_model.py
"""Qt-free part of unpacking archived evidence in the GUI (T-048).

Reads only the archive's first bytes (magic, the ZIP encryption flag) and the manifest that
`analizator unpack` wrote; the archive itself is decoded by the CLI command in the worker.
"""
import json
import os
import struct
from pathlib import Path

from analizator.imageio import sniff
from analizator.imageio.archive import HEAD_BYTES, archive_format
from analizator.private_output import unpack_folder

PASSWORD_CODES = ("password-required", "wrong-password")
# preferred order when an archive holds several files: the first segment of a set, then containers
_PREFERRED = ("e01", "ex01", "dmg", "encrypted-dmg", "sparseimage", "vdi", "hds", "vmdk", "vhdx", "vhd", "qcow2", "raw")


def archive_kind(path: str) -> str | None:
    """Archive format of a regular file (zip, gzip, ...), None for anything else."""
    p = Path(path).expanduser()
    if not p.is_file():
        return None
    with open(p, "rb") as fh:
        return archive_format(fh.read(HEAD_BYTES))


def zip_encrypted(path: str) -> bool:
    """True when the first ZIP entry is encrypted (general purpose flag bit 0): ask the password first."""
    with open(Path(path).expanduser(), "rb") as fh:
        head = fh.read(8)
    return len(head) == 8 and head[:4] == b"PK\x03\x04" and bool(struct.unpack_from("<H", head, 6)[0] & 1)


def password_problem(output: list[str]) -> str | None:
    """'password-required' or 'wrong-password' when the unpack command failed for that reason."""
    for line in output:
        for code in PASSWORD_CODES:
            if code in line:
                return code
    return None


def latest_manifest(archive: str) -> Path | None:
    """The manifest the last `unpack` of this archive wrote (<archive>.unpack[-N].json)."""
    path = Path(archive).expanduser().absolute()
    def latest(folder: Path) -> Path | None:
        base = str(folder / path.name) + ".unpack"
        found, n = None, 1
        while os.path.isfile(cand := base + (".json" if n == 1 else f"-{n}.json")):
            found, n = Path(cand), n + 1
        return found

    folder = unpack_folder(str(path))
    found = latest(folder)
    # Older Linux builds placed manifests next to the archive.
    return found or (latest(path.parent) if folder == path.with_name(path.name + ".unpack") else None)


def _rank(path: str) -> tuple[int, int]:
    try:
        kind = sniff(path)
    except OSError:
        return (len(_PREFERRED) + 1, 0)
    order = _PREFERRED.index(kind) if kind in _PREFERRED else len(_PREFERRED)
    first_segment = 0 if path.lower().endswith((".e01", ".ex01")) or kind not in ("e01", "ex01") else 1
    return (order, first_segment)


def unpacked_image(archive: str) -> str | None:
    """The image to open after unpacking: the best disk image among the files written, if any."""
    man = latest_manifest(archive)
    if man is None:
        return None
    data = json.loads(man.read_text(encoding="utf-8"))
    out = data.get("out_dir", str(man.parent))
    files = [os.path.join(out, *f["path"].split("/")) for f in data.get("files", [])
             if isinstance(f, dict) and isinstance(f.get("path"), str)]
    files = [f for f in files if os.path.isfile(f) and os.path.getsize(f) > 0]
    return min(files, key=_rank, default=None)
