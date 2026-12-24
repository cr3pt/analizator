# FILE: src/analizator/gui/unpack_model.py
"""Qt-free part of unpacking archived evidence in the GUI (T-048).

The current job returns a structured result; historical manifests are never used to open evidence.
"""
import json
import os
import stat
import struct
from pathlib import Path

from analizator.imageio import sniff
from analizator.imageio.archive import HEAD_BYTES, archive_format
from analizator.private_output import unpack_folder
from analizator.unpack.names import UnsafeName, safe_parts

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


def _result_file(root: Path, row: object) -> str | None:
    if not isinstance(row, dict) or type(row.get("size")) is not int or row["size"] <= 0:
        return None
    candidate = root
    try:
        parts = safe_parts(row.get("path"))
        for part in parts:
            candidate /= part
            info = candidate.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                return None  # Windows FILE_ATTRIBUTE_REPARSE_POINT
        if stat.S_ISREG(info.st_mode) and info.st_size == row["size"]:
            return str(candidate)
    except (OSError, UnsafeName):
        pass
    return None


def _job_result(output: list[str], token: str) -> dict | None:
    prefix = "unpack-result: "
    lines = [line[len(prefix):] for line in output if line.startswith(prefix)]
    if len(lines) != 1:
        return None
    try:
        data = json.loads(lines[0])
    except ValueError:
        return None
    return data if isinstance(data, dict) and data.get("token") == token else None


def destination_rejected(output: list[str], token: str) -> bool:
    return _job_result(output, token) == {"token": token, "error": "invalid-destination"}


def current_result(archive: str, output: list[str], token: str, *,
                   out_dir: str | None = None) -> tuple[str | None, bool]:
    """Accept only the structured result from this invocation and files in its expected folder."""
    data = _job_result(output, token)
    if data is None or "error" in data:
        return None, False
    try:
        root = Path(out_dir).absolute() if out_dir is not None else unpack_folder(archive)
        # Match the CLI's parent alias normalization; do not follow a link at the output root.
        if os.name == "posix":
            root = root.parent.resolve(strict=True) / root.name
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            return None, False
        if (data.get("archive") != os.path.abspath(archive) or data.get("out") != str(root)
                or not isinstance(data.get("files"), list) or type(data.get("partial")) is not bool):
            return None, False
        files = [path for row in data["files"] if (path := _result_file(root, row)) is not None]
        return min(files, key=_rank, default=None), data["partial"]
    except (OSError, ValueError):
        return None, False
