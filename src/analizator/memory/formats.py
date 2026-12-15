# FILE: src/analizator/memory/formats.py
"""Memory dump format detection from the first bytes (T-059a). No size or extension heuristics:
anything without a known header is a raw (flat) physical memory image (.raw, .mem, .vmem, AVML v1 = LiME).
A process minidump (MDMP) holds virtual memory of one process (T-059g)."""
import struct

from analizator.imageio.archive import archive_format

HEAD = 0x2100  # covers the 64-bit crash dump header and its bitmap header at 0x2000
LIME = b"EMiL"  # 0x4C694D45 little-endian
AVML = b"AVML"  # 0x4C4D5641: AVML v2, Snappy-compressed ranges
ELF = b"\x7fELF"
VMWARE_STATE = {b"\xd0\xbe\xd2\xbe", b"\xd1\xba\xd1\xba", b"\xd2\xbe\xd2\xbe", b"\xd3\xbe\xd3\xbe"}
HIBERFIL = {b"hibr", b"wake", b"rstr", b"hors"}
EWF = (b"EVF\x09\x0d\x0a\xff\x00", b"EVF2\x0d\x0a\x81\x00")

SUPPORTED = ("raw", "lime", "elfcore", "crashdump64", "crashdump32", "minidump")
# kind -> what the examiner can do instead (shown with the refusal)
UNSUPPORTED = {
    "avml": "AVML-compressed dump: convert it with `avml-convert --format lime` (uncompressed LiME)",
    "hiberfil": "Windows hibernation file: decompression is not implemented yet",
    "vmware-state": "VMware suspended state (.vmss/.vmsn): analyse the matching .vmem file instead",
    "aff4": "AFF4 container: export it to RAW first (e.g. aff4imager --export)",
    "ewf": "E01 holding RAM: export it to RAW first (ewfexport)",
    "elf": "ELF file that is not a core dump",
    "archive": "compressed or archived file: unpack it first (`analizator unpack`)",
}
KINDS = frozenset(SUPPORTED) | frozenset(UNSUPPORTED)


def detect(head: bytes) -> str:
    magic = head[:4]
    if magic == LIME:
        return "lime"
    if magic == AVML:
        return "avml"
    if magic == ELF:
        return "elfcore" if len(head) >= 18 and struct.unpack_from("<H", head, 16)[0] == 4 else "elf"
    if magic == b"MDMP":
        return "minidump"
    if head[:8] == b"PAGEDU64":
        return "crashdump64"
    if head[:8] == b"PAGEDUMP":
        return "crashdump32"
    if magic.lower() in HIBERFIL:
        return "hiberfil"
    if magic in VMWARE_STATE:
        return "vmware-state"
    if head[:8] in EWF:
        return "ewf"
    if magic == b"PK\x03\x04" and b"aff4" in head[:4096].lower():
        return "aff4"
    if archive_format(head):
        return "archive"
    return "raw"
