# FILE: src/analizator/gui/memory_open.py
"""Memory dumps opened as evidence (T-059h), without Qt: which path the GUI takes and what it says.

A dump picked as a disk image goes to the Memory tab (`memory scan`) instead of being hashed as a disk.
A file that is not recognised up front and then has no file system gets a plain message, not the
Sleuth Kit error, and the offer to analyse it as a memory dump.
"""
from pathlib import Path

from analizator.gui.i18n import tr
from analizator.memory.formats import UNSUPPORTED
from analizator.memory.probe import maybe_memory, memory_kind

NO_FS_MARKERS = ("Cannot determine file system type", "Unable to open the image as a filesystem")
KIND_NAMES = {"raw": "RAW", "lime": "LiME", "elfcore": "ELF core", "crashdump64": "Windows crash dump (64-bit)",
              "crashdump32": "Windows crash dump (32-bit)", "minidump": "Windows minidump", "avml": "AVML",
              "hiberfil": "Windows hiberfil", "vmware-state": "VMware state"}


def dump_kind(path: str) -> str | None:
    """Memory format of path, None for a disk image or a file that cannot be read here."""
    try:
        return memory_kind(path)
    except OSError:
        return None  # the command that reads it reports the real error


def kind_name(kind: str) -> str:
    return KIND_NAMES.get(kind, kind)


def is_no_fs_error(text: str) -> bool:
    return any(m in text for m in NO_FS_MARKERS)


def detected_text(path: str, kind: str) -> str:
    text = tr("MEMORY_DETECTED").format(name=Path(path).name, fmt=kind_name(kind))
    if kind in UNSUPPORTED:
        text += "\n\n" + UNSUPPORTED[kind]
    return text


def no_fs_text(path: str, detail: str) -> str:
    """Readable message for a file system that could not be opened; the original error stays as detail."""
    return tr("NO_FILESYSTEM").format(name=Path(path).name, detail=detail.strip())


def offer_memory(path: str, detail: str) -> bool:
    """After a failed open: is it worth asking whether path is a memory dump?"""
    return is_no_fs_error(detail) and maybe_memory(path)
