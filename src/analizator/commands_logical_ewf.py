"""Explicit logical evidence operations; these files have no disk partitions."""
import argparse
import base64
import json
from dataclasses import asdict

from analizator.imageio.logical_ewf import MAX_DEPTH, MAX_ENTRIES, MAX_RANGE
from analizator.isolated_logical_ewf import IsolatedLogicalEwf


def _entry(raw: str) -> tuple[int, ...]:
    if len(raw) > MAX_DEPTH * 7:
        raise argparse.ArgumentTypeError("logical EWF ID is too long")
    pieces = raw.split(".")
    if len(pieces) > MAX_DEPTH or any(not part.isascii() or not part.isdecimal() or len(part) > 6 for part in pieces):
        raise argparse.ArgumentTypeError("expected an entry ID such as 0 or 2.0.4")
    result = tuple(int(part) for part in pieces)
    if any(n >= MAX_ENTRIES for n in result):
        raise argparse.ArgumentTypeError("logical EWF ID component is out of range")
    return result


def command(a: argparse.Namespace) -> int:
    with IsolatedLogicalEwf(a.image) as image:
        if a.operation == "ls":
            for entry in image.entries:
                print(json.dumps({**asdict(entry), "id": ".".join(map(str, entry.index))}, ensure_ascii=True))
        elif a.operation == "read":
            data = image.read_at(a.entry, a.offset, a.length)
            print(json.dumps({"offset": a.offset, "size": len(data), "base64": base64.b64encode(data).decode("ascii")}))
        else:
            print(json.dumps(asdict(image.digest(a.entry))))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("logical-ewf", help="read files in an EnCase L01/Lx01 logical image (sandboxed)")
    operations = parser.add_subparsers(dest="operation", required=True)
    for name in ("ls", "read", "hash"):
        action = operations.add_parser(name)
        action.add_argument("image", help="first L01 or Lx01 segment")
        if name != "ls":
            action.add_argument("--entry", required=True, type=_entry, help="numeric ID from logical-ewf ls")
        if name == "read":
            action.add_argument("--offset", type=int, default=0, help="read at this byte offset")
            action.add_argument("--length", type=int, default=MAX_RANGE, help="number of bytes (up to 512 KiB)")
        action.set_defaults(func=command)
