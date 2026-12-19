"""Plan first, acquire offline devices or live RAM into a new evidence bundle."""

import argparse
import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
import uuid
from contextlib import ExitStack
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from analizator import __version__, acquire_memory, evidence_image, evidence_windows
from analizator.evidence_devices import Device, claim, describe, storage

CHUNK = 4 << 20


class IntegrityError(OSError):
    pass


def validate(mode: str, sources: list[Device], targets: list[Device], store: Device) -> None:
    if mode == "ram":
        if sources or targets or not store.usb:
            raise ValueError("RAM requires USB storage and no block arguments")
        return
    if (
        mode not in ("image", "clone")
        or not sources
        or len(targets) != (len(sources) if mode == "clone" else 0)
    ):
        raise ValueError("image needs sources only, clone needs one target per source")
    if len(sources) > 1 and not all(s.partition for s in sources):
        raise ValueError("select one disk or multiple partitions")
    devices = sources + targets
    if len({d.name for d in devices}) != len(devices):
        raise ValueError("repeated block device")
    for d in devices:
        if d.size <= 0 or d.sector <= 0 or d.size % d.sector:
            raise ValueError("invalid geometry")
        if d.disk == store.disk or d.serial == store.serial:
            raise ValueError("evidence directory must be on independent storage")
    if any(not s.readonly for s in sources):
        raise ValueError("source requires read-only protection")
    for s, t in zip(sources, targets, strict=False):
        if t.readonly or any(t.disk == x.disk or t.serial == x.serial for x in sources):
            raise ValueError("target must be writable and physically separate from all sources")
        if t.partition != s.partition or t.sector != s.sector:
            raise ValueError("device type or logical sector mismatch")
        if t.size < s.size or (s.partition and t.size == s.size):
            raise ValueError("disk must fit, partition must be strictly larger")


def blocks(fd: int, size: int):
    for offset in range(0, size, CHUNK):
        length = min(CHUNK, size - offset)
        data = os.pread(fd, length, offset)
        if len(data) != length:
            raise IntegrityError(f"short read at {offset}")
        yield data


def digest(fd: int, size: int) -> str:
    h = hashlib.sha256()
    for data in blocks(fd, size):
        h.update(data)
    return h.hexdigest()


def require_blank(fd: int, size: int) -> None:
    for data in blocks(fd, size):
        if data.count(0) != len(data):
            raise ValueError("clone target must be zeroed in advance")


def transfer(src: int, dst: int, size: int) -> str:
    h = hashlib.sha256()
    offset = 0
    for data in blocks(src, size):
        if os.pwrite(dst, data, offset) != len(data):
            raise IntegrityError(f"short write at {offset}")
        h.update(data)
        offset += len(data)
    os.fsync(dst)
    if digest(dst, size) != h.hexdigest():
        raise IntegrityError("target SHA-256 mismatch")
    if digest(src, size) != h.hexdigest():
        raise IntegrityError("source SHA-256 changed")
    return h.hexdigest()


def _sync(directory: Path) -> None:
    if sys.platform == "win32":
        return  # file handles flushed individually
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _encode(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class Journal:
    def __init__(self, path: Path):
        self.path = path
        self.head = ""

    def record(self, event: str, **fields: object) -> None:
        row = _encode(
            dict(event=event, utc=datetime.now(UTC).isoformat(), previous=self.head, **fields)
        )
        with self.path.open("ab") as f:
            f.write(row + b"\n")
            f.flush()
            os.fsync(f.fileno())
        self.head = hashlib.sha256(row).hexdigest()


def check_bundle(a: argparse.Namespace) -> int:
    folder = Path(a.directory)
    head = ""
    last = ""
    files: list[dict] = []
    with (folder / "events.jsonl").open("rb") as f:
        for line in f:
            if len(line) > 16 << 20 or not line.endswith(b"\n"):
                raise IntegrityError("invalid event record")
            row = json.loads(line)
            if not isinstance(row, dict) or row.get("previous") != head:
                raise IntegrityError("broken event chain")
            head = hashlib.sha256(line[:-1]).hexdigest()
            last = row.get("event", "")
            if last == "live_readback" or (
                last == "verified" and str(row.get("destination")).endswith(".dd")
            ):
                files.append(row)
                if row.get("report"):
                    files.append(
                        dict(
                            output=row["report"],
                            size=row["report_size"],
                            sha256=row["report_sha256"],
                        )
                    )
    if not head or head != a.expect or last != "complete":
        raise IntegrityError("unexpected journal hash or incomplete acquisition")
    for row in files:
        name = row.get("destination") or row["output"]
        if not isinstance(name, str) or Path(name).name != name:
            raise IntegrityError("invalid file name")
        path = folder / name
        if path.is_symlink() or not path.is_file():
            raise IntegrityError("expected regular evidence file")
        with path.open("rb") as f:
            st = os.fstat(f.fileno())
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_size != row["size"]
                or hashlib.file_digest(f, "sha256").hexdigest() != row["sha256"]
            ):
                raise IntegrityError("evidence file changed")
    print(f"Journal OK, verified files: {len(files)}. Physical clones require separate readback.")
    return 0


def verify_command(a: argparse.Namespace) -> int:
    try:
        return check_bundle(a)
    except IntegrityError as exc:
        print(str(exc), file=sys.stderr)
        return 3


def run_batch(folder: Path, plan: dict, sources: list[Device], targets: list[Device]) -> None:
    log = Journal(folder / "events.jsonl")
    log.record(
        "start", plan=plan, host=platform.node(), kernel=platform.release(), version=__version__
    )
    _sync(folder)
    try:
        with ExitStack() as stack:
            inputs = [claim(stack, s, write=False) for s in sources]
            outputs = [claim(stack, t, write=True) for t in targets]
            for fd, target in zip(outputs, targets, strict=True):
                require_blank(fd, target.size)
            for i, (src, source) in enumerate(zip(inputs, sources, strict=True)):
                path = folder / f"{source.name}.dd"
                partial = path.with_suffix(".dd.incomplete")
                name = targets[i].name if targets else path.name
                log.record("copy_start", source=source.name, destination=name, size=source.size)
                with ExitStack() as item:
                    if targets:
                        dst = outputs[i]
                    else:
                        dst = os.open(partial, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o400)
                        item.callback(os.close, dst)
                    sha = transfer(src, dst, source.size)
                if not targets:
                    os.link(partial, path)
                    partial.unlink()
                    _sync(folder)
                log.record(
                    "verified", source=source.name, destination=name, sha256=sha, size=source.size
                )
            if plan.get("physical_image"):
                evidence_image.acquire(folder, plan["physical_image"], log)
                _sync(folder)
            elif plan.get("winpmem"):
                log.record("live_start", source="WinPmem mini", atomic_snapshot=False)
                info = evidence_windows.capture(folder, plan)
                log.record("live_readback", **info)
                print(
                    "RAW file verified. Physical coverage unknown. Review winpmem.log.",
                    file=sys.stderr,
                )
            elif plan["mode"] == "ram":
                log.record("live_start", source="/proc/kcore", atomic_snapshot=False)
                result = acquire_memory.capture(str(folder / "ram.lime"))
                if result.unreadable_pages:
                    (folder / "ram.lime").rename(folder / "ram.lime.incomplete")
                    result.output = "ram.lime.incomplete"
                else:
                    result.output = "ram.lime"
                _sync(folder)
                log.record("live_readback", **asdict(result))
                if result.unreadable_pages:
                    raise IntegrityError("incomplete RAM capture, see unreadable_pages")
        log.record("complete")
    except BaseException as exc:
        log.record("failed", error=type(exc).__name__, detail=str(exc))
        raise
    finally:
        log.path.chmod(0o400)
        _sync(folder)
        print(f"events.jsonl final record SHA-256 {log.head}", file=sys.stderr)


def command(a: argparse.Namespace) -> int:
    if a.mode == "ram":
        print(acquire_memory.DISK_FIRST, file=sys.stderr)
    fields = {
        k: getattr(a, k).strip()
        for k in (
            "case_number",
            "examiner",
            "evidence_number",
            "authority",
            "location",
            "procedure",
        )
    }
    if not all(fields.values()):
        raise ValueError("complete all evidence fields")
    if sys.platform == "darwin" and a.mode == "ram":
        raise ValueError(
            "macOS: no validated live physical RAM provider. Do not restart or disable protections."
        )
    if sys.platform == "win32" and a.mode == "ram":
        if a.source or a.target or not a.winpmem or not a.tool_sha256:
            raise ValueError("Windows RAM requires --winpmem and --tool-sha256, no block arguments")
        root = Path(a.directory)
        try:
            details = evidence_windows.prepare(root, Path(a.winpmem), a.tool_sha256)
            return confirm(
                a, root, dict(fields, mode="ram", directory=str(root), **details), [], []
            )
        except subprocess.TimeoutExpired as exc:
            raise OSError("USB identification timed out") from exc
    if a.winpmem or a.tool_sha256:
        raise ValueError("WinPmem options only apply to Windows RAM")
    if sys.platform in ("win32", "darwin") and a.mode == "image":
        if a.target:
            raise ValueError("image uses --directory only")
        root = Path(a.directory).absolute()
        try:
            layout = evidence_image.prepare(root, a.source)
            return confirm(
                a,
                root,
                dict(fields, mode="image", directory=str(root), physical_image=layout),
                [],
                [],
            )
        except subprocess.TimeoutExpired as exc:
            raise OSError("disk identification timed out") from exc
    with storage(a.directory, external=a.mode == "ram") as (root, store):
        sources = [describe(p) for p in a.source]
        targets = [describe(p) for p in a.target]
        validate(a.mode, sources, targets, store)
        need = 0
        if a.mode == "image":
            need = sum(s.size for s in sources)
        elif a.mode == "ram":
            ranges = acquire_memory.system_ram(Path("/proc/iomem").read_text())
            if not ranges:
                raise ValueError("no visible physical RAM")
            need = sum(end - start + 33 for start, end in ranges)
        space = os.statvfs(root)
        if space.f_bavail * space.f_frsize < need + (1 << 20):
            raise ValueError("insufficient free space")
        plan = dict(
            fields,
            mode=a.mode,
            storage=asdict(store),
            directory=os.path.realpath(root),
            sources=[asdict(s) for s in sources],
            targets=[asdict(t) for t in targets],
        )
        return confirm(a, root, plan, sources, targets)


def confirm(
    a: argparse.Namespace, root: Path, plan: dict, sources: list[Device], targets: list[Device]
) -> int:
    if plan["mode"] == "ram":
        plan["sequence_advisory"] = acquire_memory.DISK_FIRST
    token = hashlib.sha256(_encode(plan)).hexdigest()
    if not a.execute:
        print(json.dumps(plan, indent=2))
        if targets:
            print("WARNING: clone will overwrite each target starting at byte zero.")
        print(f"Review all identifiers, then repeat with --execute {token}")
        return 0
    if a.execute != token:
        raise ValueError("plan changed or incorrect confirmation, review again")
    folder = root / uuid.uuid4().hex
    folder.mkdir(mode=0o700)
    _sync(root)
    print(f"Evidence bundle: {folder.name}", flush=True)
    try:
        run_batch(folder, dict(plan, confirmation=token, bundle=folder.name), sources, targets)
    except IntegrityError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    return 0


def register(sub) -> None:
    verify = sub.add_parser(
        "evidence-verify", help="check the externally recorded journal hash and file contents"
    )
    verify.add_argument("directory")
    verify.add_argument("--expect", required=True, help="trusted final event SHA-256")
    verify.set_defaults(func=verify_command)
    p = sub.add_parser(
        "evidence",
        allow_abbrev=False,
        help="RAW images on Linux, Windows and macOS, Linux clones, Linux and Windows RAM",
        epilog=acquire_memory.DISK_FIRST,
    )
    p.add_argument("mode", choices=["image", "clone", "ram"])
    p.add_argument(
        "--source",
        action="append",
        default=[],
        help="offline read-only disk or partition (repeatable)",
    )
    p.add_argument(
        "--target",
        action="append",
        default=[],
        help="zeroed clone destination in source order (repeatable)",
    )
    for field in (
        "directory",
        "case-number",
        "evidence-number",
        "examiner",
        "authority",
        "location",
        "procedure",
    ):
        p.add_argument("--" + field, required=True)
    p.add_argument(
        "--execute",
        metavar="PLAN_SHA256",
        help="confirm exact plan, including destructive clone targets",
    )
    p.add_argument("--winpmem", help="approved WinPmem mini executable on Windows")
    p.add_argument("--tool-sha256", help="independently trusted SHA-256 for WinPmem")
    p.set_defaults(func=command)
