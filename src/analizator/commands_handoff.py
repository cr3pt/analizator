"""Integrity manifest for explicit, already-exported deliverables; not an evidence packer."""
import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from analizator.commands import EXIT_INTEGRITY, EXIT_OK
from analizator.ipc.frames import _no_duplicates, _reject_constant
from analizator.private_output import check_destination
from analizator.unpack.names import safe_parts
from analizator.unpack.writer import open_output_directory

MANIFEST = "handoff.json"
SCHEMA = "analizator.handoff"
MAX_MANIFEST = 512 << 10
MAX_FILES = 256
MAX_FILE = 256 << 20
MAX_TOTAL = 1 << 30
READ_SIZE = 1 << 20
RESULT_SUFFIXES = {".csv", ".html", ".json", ".md", ".pdf", ".tsv", ".txt"}
HEX = re.compile(r"[0-9a-f]{64}")
LIMITATION = "Byte integrity relative to this manifest only; authenticity and completeness are not verified."


def _name(value: str) -> str:
    if safe_parts(value) != (value,) or value.startswith(".") or value.casefold() == MANIFEST:
        raise ValueError("select plain result filenames from the chosen directory")
    if Path(value).suffix.casefold() not in RESULT_SUFFIXES:
        raise ValueError("only exported result formats CSV, TSV, HTML, JSON, Markdown, PDF and TXT are supported")
    return value


def _names(values: list[str]) -> list[str]:
    if not 0 < len(values) <= MAX_FILES:
        raise ValueError(f"select 1 to {MAX_FILES} result files")
    checked = [_name(value) for value in values]
    keys = [unicodedata.normalize("NFC", value).casefold() for value in checked]
    if len(set(keys)) != len(checked):
        raise ValueError("duplicate or portable filename collision in selected results")
    return checked


def _scope(text: str) -> str:
    if (type(text) is not str or not text or len(text) > 512 or text != text.strip()
            or any(not c.isprintable() for c in text)):
        raise ValueError("scope must be 1–512 printable characters with no surrounding whitespace")
    return text


@contextmanager
def _directory(path: str, *, write: bool = False) -> Iterator[int]:
    # Refuse traversal before abspath() can flatten it. Never call resolve().
    if ".." in Path(path).parts:
        raise ValueError("directory path must not contain '..'")
    if os.name == "posix":
        fd = open_output_directory(path, require_private=write)
        try:
            yield fd
        finally:
            os.close(fd)
    elif os.name == "nt":
        from analizator.unpack.windows_output import pin_output

        with pin_output(os.path.abspath(path)) as handle:
            yield handle
    else:
        raise RuntimeError("secure handoff is not supported on this platform")


@contextmanager
def _input(root: int, name: str) -> Iterator[int]:
    if os.name == "nt":
        from analizator.unpack.windows_output import open_input

        with open_input(root, name) as fd:
            yield fd
    else:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=root)
        try:
            yield fd
        finally:
            os.close(fd)


def _file_stat(fd: int) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise OSError("handoff requires a singly linked regular file")
    return st


def _stable(before: os.stat_result, after: os.stat_result) -> bool:
    return all(getattr(before, field) == getattr(after, field) for field in
               ("st_dev", "st_ino", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def _hash(fd: int, *, limit: int, expected: int | None = None) -> tuple[int, str] | None:
    start = _file_stat(fd)
    if expected is not None and start.st_size != expected:
        return None  # size mismatch; do not read a swapped oversized file
    if not 0 <= start.st_size <= limit:
        raise ValueError("selected file or total exceeds the handoff size limit")
    digest = hashlib.sha256()
    remaining = start.st_size
    while remaining:
        part = os.read(fd, min(READ_SIZE, remaining))
        if not part:
            raise OSError("short read while hashing handoff result")
        digest.update(part)
        remaining -= len(part)
    if os.read(fd, 1) or not _stable(start, _file_stat(fd)):
        raise OSError("file changed while hashing handoff result")
    return start.st_size, digest.hexdigest()


def _write_all(fd: int, body: bytes) -> None:
    remaining = memoryview(body)
    while remaining:
        count = os.write(fd, remaining)
        if count <= 0:
            raise OSError("short write while preparing handoff manifest")
        remaining = remaining[count:]


def _publish(root: int, body: bytes) -> None:
    if os.name == "nt":
        from analizator.unpack.windows_output import stage_output

        with stage_output(root, (MANIFEST,)) as staged:
            _write_all(staged.fd, body)
            staged.commit()
        return
    temporary = ".handoff-" + secrets.token_hex(16) + ".tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
    try:
        try:
            _write_all(fd, body)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(temporary, MANIFEST, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=root)
    os.fsync(root)


def _load(root: int) -> dict[str, Any]:
    with _input(root, MANIFEST) as fd:
        before = _file_stat(fd)
        if not 0 < before.st_size <= MAX_MANIFEST:
            raise ValueError("handoff manifest size is out of bounds")
        chunks = bytearray()
        while len(chunks) <= MAX_MANIFEST:
            part = os.read(fd, min(READ_SIZE, MAX_MANIFEST + 1 - len(chunks)))
            if not part:
                break
            chunks.extend(part)
        if len(chunks) != before.st_size or not _stable(before, _file_stat(fd)):
            raise ValueError("handoff manifest changed while reading")
    try:
        manifest = json.loads(chunks.decode("utf-8"), object_pairs_hook=_no_duplicates,
                              parse_constant=_reject_constant)
    except (RecursionError, ValueError) as exc:
        raise ValueError("invalid handoff manifest JSON") from exc
    if (type(manifest) is not dict or set(manifest) != {"schema", "version", "algorithm", "scope", "files"}
            or manifest["schema"] != SCHEMA or type(manifest["version"]) is not int or manifest["version"] != 1
            or manifest["algorithm"] != "sha256"):
        raise ValueError("unsupported handoff manifest schema or version")
    scope = manifest["scope"]
    if (type(scope) is not dict or set(scope) != {"kind", "description"} or scope["kind"] != "selected_results"):
        raise ValueError("invalid handoff scope")
    _scope(scope["description"])
    records = manifest["files"]
    if type(records) is not list or not 0 < len(records) <= MAX_FILES:
        raise ValueError("invalid handoff file list")
    for row in records:
        if (type(row) is not dict or set(row) != {"name", "bytes", "sha256"}
                or type(row["bytes"]) is not int or not 0 <= row["bytes"] <= MAX_FILE
                or type(row["sha256"]) is not str or HEX.fullmatch(row["sha256"]) is None):
            raise ValueError("invalid handoff file record")
    _names([row["name"] for row in records])
    if sum(row["bytes"] for row in records) > MAX_TOTAL:
        raise ValueError("handoff size exceeds the total limit")
    return manifest


def _verify(root: int, row: dict[str, Any]) -> dict[str, str]:
    name = row["name"]
    try:
        with _input(root, name) as fd:
            observed = _hash(fd, limit=MAX_FILE, expected=row["bytes"])
    except FileNotFoundError:
        status = "missing"
    except (OSError, ValueError):
        status = "unreadable"
    else:
        status = "match" if observed == (row["bytes"], row["sha256"]) else "mismatch"
    return {"name": name, "status": status}


def cmd_create(args: argparse.Namespace) -> int:
    if not args.reviewed:
        raise ValueError("review the selected exports for sensitive data, then confirm with --reviewed")
    names = _names(args.file)
    scope = _scope(args.scope)
    check_destination(os.path.join(args.directory, MANIFEST), args.allow_indexing)
    files = []
    remaining = MAX_TOTAL
    with _directory(args.directory, write=True) as root:
        for name in sorted(names):
            with _input(root, name) as fd:
                result = _hash(fd, limit=min(MAX_FILE, remaining))
            assert result is not None
            size, digest = result
            remaining -= size
            files.append({"name": name, "bytes": size, "sha256": digest})
        data = {"schema": SCHEMA, "version": 1, "algorithm": "sha256",
                "scope": {"kind": "selected_results", "description": scope}, "files": files}
        _publish(root, (json.dumps(data, ensure_ascii=True, indent=2) + "\n").encode())
    print(f"{MANIFEST}: {len(files)} selected result files. {LIMITATION}")
    return EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    with _directory(args.directory) as root:
        manifest = _load(root)
        rows = [_verify(root, row) for row in manifest["files"]]
    all_match = all(row["status"] == "match" for row in rows)
    if args.json:
        print(json.dumps({"schema": SCHEMA, "version": 1, "scope": manifest["scope"],
                          "files": rows, "all_match": all_match, "limitation": LIMITATION}, indent=2))
    else:
        for row in rows:
            print(f"{row['status']}: {row['name']}")
        print(LIMITATION)
    return EXIT_OK if all_match else EXIT_INTEGRITY


def add_parser(sub: Any) -> None:
    c = sub.add_parser("handoff-create", help="hash only explicitly selected, already exported result files")
    c.add_argument("directory", help="existing local result directory; manifest is created inside it")
    c.add_argument("--file", action="append", required=True, help="result basename only; repeat for each file")
    c.add_argument("--scope", required=True, help="brief scope of the selected results; no sensitive details")
    c.add_argument("--reviewed", action="store_true", help="confirm contents and names were reviewed for sensitive data")
    c.add_argument("--allow-indexing", action="store_true", help="on macOS allow a destination that Spotlight may index")
    c.set_defaults(func=cmd_create)
    v = sub.add_parser("handoff-verify", help="compare selected result bytes to a handoff manifest, read-only")
    v.add_argument("directory", help="directory containing handoff.json and selected results")
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=cmd_verify)
