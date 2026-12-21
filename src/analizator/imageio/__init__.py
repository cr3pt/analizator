"""Image sources. open_image() picks the reader from the file signature, not the extension."""
import os
import stat

from analizator.imageio.aff4 import Aff4Image, is_aff4
from analizator.imageio.archive import HEAD_BYTES, NotADiskImage, archive_format, not_a_disk_image
from analizator.imageio.dmg import KOLY, DmgImage
from analizator.imageio.ewf import EWF1, EWF2, LOGICAL, EwfImage
from analizator.imageio.qcow2 import Qcow2Image, is_qcow2
from analizator.imageio.raw import RawImage
from analizator.imageio.sparsebundle import SparseBundleImage, is_sparsebundle
from analizator.imageio.sparseimage import SparseImage, is_sparseimage
from analizator.imageio.vhd import VhdImage, is_vhd
from analizator.imageio.vhdx import VhdxImage, is_vhdx
from analizator.imageio.virtual_disk import HDS_MAGIC, VDI_MAGIC, HdsImage, VdiImage
from analizator.imageio.vmdk import VmdkImage, is_vmdk

__all__ = ["Aff4Image", "DmgImage", "EwfImage", "NotADiskImage", "archive_format", "check_not_archive", "check_not_logical", "Qcow2Image", "RawImage", "SparseBundleImage", "SparseImage", "HdsImage", "VdiImage", "VhdImage", "VhdxImage", "VmdkImage", "open_image", "sniff"]
ENCRYPTED_DMG = (b"encrcdsa", b"cdsaencr", b"AEA1")


def sniff(path: str) -> str:
    """Return 'e01', 'ex01', 'logical', 'ad1', 'aff4', 'dmg', 'encrypted-dmg', 'sparsebundle', 'sparseimage', 'vhd', 'vmdk',
    'vdi', 'hds', 'vmdk-descriptor', 'qcow2', 'vhdx', 'archive' (gzip, zip, tar...: see check_not_archive) or 'raw'.

    Devices and other non-regular files are raw."""
    if is_sparsebundle(path):
        return "sparsebundle"
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        return "raw"
    with open(path, "rb") as fh:
        first = fh.read(HEAD_BYTES)
        head = first[:8]
        tail = zip_tail = b""
        if st.st_size >= 512:
            fh.seek(st.st_size - 512)
            tail = fh.read(8)
        if first[:4] == b"PK\x03\x04":
            fh.seek(max(0, st.st_size - (64 << 10)))
            zip_tail = fh.read(64 << 10)
    if head in LOGICAL:
        return "logical"
    if first.startswith(b"ADSEGMENTEDFILE"):
        return "ad1"
    if head.startswith(ENCRYPTED_DMG):
        return "encrypted-dmg"
    if tail[:4] == KOLY:
        return "dmg"
    if is_sparseimage(head):
        return "sparseimage"
    if first[:16] in HDS_MAGIC:
        return "hds"
    if first[64:68] == VDI_MAGIC:
        return "vdi"
    if is_vhdx(head):
        return "vhdx"
    if is_qcow2(head):
        return "qcow2"
    if is_vmdk(head):
        return "vmdk"
    if head.startswith(b"# Disk D"):
        return "vmdk-descriptor"
    if is_vhd(tail):
        return "vhd"
    if head == EWF1:
        return "e01"
    if head == EWF2:
        return "ex01"
    if is_aff4(first, zip_tail):
        return "aff4"
    return "archive" if archive_format(first) else "raw"


def check_not_logical(kind: str) -> None:
    """Reject logical evidence before disk or partition parsing."""
    if kind in ("logical", "ad1"):
        label = "FTK AD1" if kind == "ad1" else "L01/Lx01"
        raise ValueError(f"logical evidence files ({label}) are not disk images")


def check_not_archive(path: str) -> None:
    """NotADiskImage naming the archive format when path is a regular file holding an archive."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        return
    with open(path, "rb") as fh:
        name = archive_format(fh.read(HEAD_BYTES))
    if name:
        raise not_a_disk_image(path, name)


def open_image(path: str) -> RawImage | EwfImage | DmgImage | SparseBundleImage | SparseImage | VdiImage | HdsImage | VhdImage | VmdkImage | Qcow2Image | VhdxImage:
    kind = sniff(path)
    if kind == "vdi":
        return VdiImage(path)
    if kind == "hds":
        return HdsImage(path)
    if kind == "vhdx":
        return VhdxImage(path)
    if kind == "qcow2":
        return Qcow2Image(path)
    if kind == "vmdk":
        return VmdkImage(path)
    if kind == "vmdk-descriptor":
        raise ValueError("VMDK descriptor file: open the extent file it names (flat/split extents not supported)")
    if kind == "vhd":
        return VhdImage(path)
    if kind == "sparseimage":
        return SparseImage(path)
    if kind == "sparsebundle":
        return SparseBundleImage(path)
    if kind == "encrypted-dmg":
        raise ValueError("encrypted disk image: decrypted only in the sandboxed worker (open_evidence with a password)")
    if kind == "dmg":
        return DmgImage(path)
    if kind == "archive":
        check_not_archive(path)
    check_not_logical(kind)
    if kind in ("e01", "ex01"):
        return EwfImage(path, kind)
    if kind == "aff4":
        from analizator.imageio.aff4 import segment_names
        from analizator.imageio.blob import FileBlob

        return Aff4Image([FileBlob(n) for n in segment_names(path)])  # type: ignore[return-value]
    return RawImage(path)
