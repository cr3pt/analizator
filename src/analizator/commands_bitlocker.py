# FILE: src/analizator/commands_bitlocker.py
"""CLI `bitlocker` (T-058e): BitLocker metadata and protectors (Identifiers) of one partition, no secret."""
import argparse
import json
from typing import Any

from analizator.commands_fs import opened, printable
from analizator.fsbackend import WorkerFs
from analizator.timeutil import to_iso

EXIT_OK = 0


def _times(d: dict[str, Any], tz: str | None) -> None:
    """created_ns / modified_ns -> created / modified (ISO, examiner's time zone)."""
    for obj, k in [(d, "created_ns"), *((p, "modified_ns") for p in d.get("protectors", []))]:
        ns = obj.pop(k, None)
        obj[k[:-3]] = to_iso(ns, tz) if type(ns) is int and ns > 0 else None


def cmd_bitlocker(a: argparse.Namespace) -> int:
    a.snapshot = None
    with opened(a) as (_, fs, _part):
        if not isinstance(fs, WorkerFs):
            raise ValueError("bitlocker needs the worker")
        info = fs.bitlocker_info()
    _times(info, a.tz)
    if a.json:
        print(json.dumps(info, ensure_ascii=False))
        return EXIT_OK
    kind = "BitLocker To Go" if info.get("to_go") else "BitLocker"
    print(f"{kind} volume {{{printable(str(info.get('volume_guid')))}}}")
    print(f"  cipher:      {printable(str(info.get('cipher')))} {info.get('key_bits')}-bit"
          + (" (used space only)" if info.get("used_space_only") else ""))
    print(f"  created:     {info.get('created') or '-'}")
    if info.get("description"):
        print(f"  description: {printable(str(info['description']))}")
    if not info.get("metadata_crc_ok", True):
        print("  warning:     FVE metadata CRC-32 does not match (Windows 7 or changed metadata)")
    print("  protectors:")
    for p in info.get("protectors", []):
        desc = f"  {printable(str(p['description']))}" if p.get("description") else ""
        print(f"    {printable(str(p.get('type'))):<18} Identifier {{{printable(str(p.get('identifier')))}}}"
              f"  modified {p.get('modified') or '-'}{desc}")
    return EXIT_OK
