"""Image sources. open_image() picks the reader from the file signature, not the extension."""
import os
import stat

from analizator.imageio.dmg import KOLY, DmgImage
from analizator.imageio.ewf import EWF1, EWF2, LOGICAL, EwfImage
from analizator.imageio.raw import RawImage

__all__ = ["DmgImage", "EwfImage", "RawImage", "open_image", "sniff"]
ENCRYPTED_DMG = (b"encrcdsa", b"cdsaencr", b"AEA1")


def sniff(path: str) -> str:
    """Return 'e01', 'ex01', 'logical', 'dmg', 'encrypted-dmg' or 'raw'. Devices are always raw."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        return "raw"
    with open(path, "rb") as fh:
        head = fh.read(8)
        tail = b""
        if st.st_size >= 512:
            fh.seek(st.st_size - 512)
            tail = fh.read(4)
    if head.startswith(ENCRYPTED_DMG):
        return "encrypted-dmg"
    if tail == KOLY:
        return "dmg"
    if head == EWF1:
        return "e01"
    if head == EWF2:
        return "ex01"
    return "logical" if head in LOGICAL else "raw"


def open_image(path: str) -> RawImage | EwfImage | DmgImage:
    kind = sniff(path)
    if kind == "encrypted-dmg":
        raise ValueError("encrypted disk image (DMG/AEA): not supported yet (T-008b3)")
    if kind == "dmg":
        return DmgImage(path)
    if kind == "logical":
        raise ValueError("logical evidence files (L01/Lx01) are not disk images")
    if kind in ("e01", "ex01"):
        return EwfImage(path, kind)
    return RawImage(path)
