# FILE: src/analizator/detect/codesign.py
"""Embedded code signature (LC_CODE_SIGNATURE SuperBlob) parser (T-017d2).

Reports what the signature CLAIMS: flags, identifier, team id, entitlements and a signer hint from
the CMS blob. No hash or certificate chain is verified (that needs Apple's trust store and the
notarization service), so a "signed" result is never proof of authenticity.
"""
import plistlib
import re
import struct
from dataclasses import dataclass, field
from typing import Any

MAX_SIG = 4 << 20
MAX_BLOBS = 64
MAX_KEYS = 64
CSMAGIC_EMBEDDED = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
CSSLOT_CODEDIRECTORY = 0
CSSLOT_TICKET = 0x10002  # stapled notarization ticket (presence only, not verified)
CS_FLAGS = {0x2: "adhoc", 0x100: "hard", 0x200: "kill", 0x800: "restrict", 0x1000: "enforcement",
            0x2000: "library_validation", 0x10000: "runtime", 0x20000: "linker_signed"}
HASH_TYPES = {1: "sha1", 2: "sha256", 3: "sha256_truncated", 4: "sha384"}
# Entitlements that weaken the hardened runtime or grant powerful access.
RISKY_ENTITLEMENTS = {
    "com.apple.security.cs.disable-library-validation": "T1574.004",
    "com.apple.security.cs.allow-dyld-environment-variables": "T1574.006",
    "com.apple.security.cs.allow-unsigned-executable-memory": "",
    "com.apple.security.cs.disable-executable-page-protection": "",
    "com.apple.security.get-task-allow": "",
    "com.apple.security.cs.debugger": "",
    "com.apple.private.security.no-sandbox": "",
    "com.apple.private.tcc.allow": "",
}
_SIGNER_RE = re.compile(rb"(Developer ID Application|Apple Development|Apple Distribution|Mac Developer"
                        rb"|3rd Party Mac Developer Application|Software Signing|Apple Mac OS Application"
                        rb" Signing)(: [\x20-\x7e]{1,120})?")


class SignatureError(ValueError):
    pass


@dataclass(slots=True)
class CodeSignature:
    identifier: str = ""
    team_id: str = ""
    flags: list[str] = field(default_factory=list)
    hash_type: str = ""
    cd_version: int = 0
    platform: int = 0
    cms_size: int = 0
    signer_hint: str = ""
    entitlement_keys: list[str] = field(default_factory=list)
    risky_entitlements: list[str] = field(default_factory=list)
    entitlements_error: str = ""
    ticket: bool = False


def _blob(sig: bytes, off: int, magic: int) -> bytes:
    if off + 8 > len(sig):
        raise SignatureError(f"blob offset {off} out of bounds")
    m, length = struct.unpack_from(">II", sig, off)
    if m != magic:
        raise SignatureError(f"blob magic {m:#x} != {magic:#x}")
    if length < 8 or off + length > len(sig):
        raise SignatureError(f"blob length {length} out of bounds")
    return sig[off : off + length]


def _cstr(blob: bytes, off: int) -> str:
    if not 0 < off < len(blob):
        return ""
    end = blob.find(b"\x00", off, off + 256)
    if end < 0:
        raise SignatureError("unterminated string in CodeDirectory")
    return blob[off:end].decode("ascii", "replace")


def _code_directory(cd: bytes, out: CodeSignature) -> None:
    if len(cd) < 44:
        raise SignatureError("CodeDirectory too short")
    version, flags, _, ident_off = struct.unpack_from(">IIII", cd, 8)
    out.cd_version = version
    out.flags = [n for bit, n in CS_FLAGS.items() if flags & bit]
    out.hash_type = HASH_TYPES.get(cd[37], f"type_{cd[37]}")
    out.platform = cd[38]
    out.identifier = _cstr(cd, ident_off)
    if version >= 0x20200 and len(cd) >= 52:
        out.team_id = _cstr(cd, struct.unpack_from(">I", cd, 48)[0])
    if version >= 0x20500 and len(cd) >= 92 and struct.unpack_from(">I", cd, 88)[0] and "runtime" not in out.flags:
        out.flags.append("runtime")


def _entitlements(blob: bytes, out: CodeSignature) -> None:
    try:
        data: Any = plistlib.loads(blob[8:])
        if not isinstance(data, dict):
            raise ValueError("entitlements root is not a dictionary")
    except Exception as exc:  # noqa: BLE001 - hostile XML; any parser failure is reported
        out.entitlements_error = str(exc)[:200]
        return
    keys = [str(k)[:200] for k in data]
    out.entitlement_keys = keys[:MAX_KEYS]
    out.risky_entitlements = [k for k in keys if k in RISKY_ENTITLEMENTS and data[k] not in (False, None)]


def parse_signature(sig: bytes) -> CodeSignature:
    """Parse an embedded signature SuperBlob (big-endian)."""
    if len(sig) > MAX_SIG:
        raise SignatureError(f"signature larger than {MAX_SIG} bytes")
    head = _blob(sig, 0, CSMAGIC_EMBEDDED)
    count = struct.unpack_from(">I", head, 8)[0] if len(head) >= 12 else 0
    if not 0 < count <= MAX_BLOBS or 12 + 8 * count > len(head):
        raise SignatureError(f"implausible blob count {count}")
    out = CodeSignature()
    seen_cd = False
    for i in range(count):
        slot, off = struct.unpack_from(">II", head, 12 + 8 * i)
        if slot == CSSLOT_CODEDIRECTORY:
            _code_directory(_blob(head, off, CSMAGIC_CODEDIRECTORY), out)
            seen_cd = True
        elif slot == 5:
            _entitlements(_blob(head, off, CSMAGIC_ENTITLEMENTS), out)
        elif slot == 0x10000:
            cms = _blob(head, off, CSMAGIC_BLOBWRAPPER)
            out.cms_size = len(cms) - 8
            m = _SIGNER_RE.search(cms)
            out.signer_hint = m.group(0).decode("ascii", "replace") if m else ""
        elif slot == CSSLOT_TICKET:
            out.ticket = True
    if not seen_cd:
        raise SignatureError("no CodeDirectory")
    return out
