"""Image sources. open_image() picks the reader from the file signature, not the extension."""
import os
import stat

from analizator.imageio.ewf import EWF1, EWF2, LOGICAL, EwfImage
from analizator.imageio.raw import RawImage

__all__ = ["EwfImage", "RawImage", "open_image", "sniff"]


def sniff(path: str) -> str:
    """Return 'e01', 'ex01', 'logical' or 'raw'. Devices and non-regular files are always raw."""
    if not stat.S_ISREG(os.stat(path).st_mode):
        return "raw"
    with open(path, "rb") as fh:
        head = fh.read(8)
    if head == EWF1:
        return "e01"
    if head == EWF2:
        return "ex01"
    return "logical" if head in LOGICAL else "raw"


def open_image(path: str) -> RawImage | EwfImage:
    kind = sniff(path)
    if kind == "logical":
        raise ValueError("logical evidence files (L01/Lx01) are not disk images")
    if kind in ("e01", "ex01"):
        return EwfImage(path, kind)
    return RawImage(path)
