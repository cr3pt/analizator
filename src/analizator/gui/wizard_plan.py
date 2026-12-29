# FILE: src/analizator/gui/wizard_plan.py
"""Qt-free model of the "Open evidence" wizard (T-040e): every value it collects, its checks, the plan.

Every check here is the same one the CLI makes, run early so the examiner fixes a field before any
command starts. Nothing reads evidence contents: only sniff() (container magic) and file metadata.
"""
import os
import shlex
import stat
import sys
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from analizator.commands_fs import _check_tz
from analizator.gui import jobs
from analizator.gui import memory_open as mo
from analizator.gui.case_key_file import CaseKeyFile
from analizator.gui.case_vault import VaultMount
from analizator.gui.i18n import tr
from analizator.imageio import check_not_archive, check_not_logical, sniff
from analizator.scan_scope import Scope

SOURCES = ("case", "image", "device")  # evidence already in the case | image file | device to acquire

MEMORY = "memory"  # Plan.source when the evidence picked is a memory dump (T-059h): no disk steps
ENCRYPTED = "encrypted-dmg"
FORMAT_NAMES = {
    "raw": "RAW / dd", "e01": "EnCase E01", "ex01": "EnCase Ex01", "dmg": "Apple DMG",
    ENCRYPTED: "Apple DMG (encrypted)", "sparseimage": "Apple sparse image", "sparsebundle": "Apple sparse bundle",
    "vdi": "VirtualBox VDI", "hds": "Parallels HDS",
    "vmdk": "VMware VMDK", "vmdk-descriptor": "VMware VMDK (descriptor)", "vhd": "Microsoft VHD",
    "vhdx": "Microsoft VHDX", "qcow2": "QEMU qcow2", "logical": "EnCase L01/Lx01", "ad1": "FTK AD1",
}
DEVICE_HINT = {
    "darwin": "macOS: /dev/rdiskN (diskutil list; Full Disk Access and sudo are needed)",
    "linux": "Linux: /dev/sdX or /dev/nvme0n1 (root or the disk group is needed)",
    "win32": "Windows: \\\\.\\PhysicalDriveN (Administrator is needed)",
}


def device_hint() -> str:
    return DEVICE_HINT.get(sys.platform, DEVICE_HINT["linux"])


def default_case_root() -> Path:
    """Where new cases go unless the examiner picks another folder: the same place on every OS."""
    return Path.home() / "analizator-cases"


def default_case_name(today: date | None = None) -> str:
    return f"case-{(today or datetime.now().astimezone().date()).isoformat()}"


def new_case_path(location: str, name: str) -> str:
    """Case directory from a parent folder and a case name (one path component, no separators)."""
    if not location.strip():
        raise ValueError("choose the folder that will hold the case")
    name = name.strip()
    if not name:
        raise ValueError("give the case a name")
    if name in (".", "..") or any(c in name for c in '/\\:*?"<>|') or any(ord(c) < 32 for c in name):
        raise ValueError(f"{name!r} cannot be a folder name: avoid / \\ : * ? \" < > |")
    return str(Path(location.strip()).expanduser() / name)


def existing_ancestor(path: str | Path) -> Path | None:
    p = Path(path).expanduser().absolute()
    for cand in (p, *p.parents):
        if cand.exists():
            return cand
    return None


def check_case(path: str, new: bool) -> str:
    """Case directory as the commands will use it; ValueError says what to fix."""
    if not path.strip():
        raise ValueError("choose a case directory")
    if new:
        directory = Path(jobs.case_dir(path.strip()))
        if (directory / "case.db").exists():
            raise ValueError(f"{directory} is already a case: choose 'Open existing case'")
        if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
            raise ValueError(f"{directory} exists and is not empty")
        base = existing_ancestor(directory.parent)
        if base is None or not base.is_dir():
            raise ValueError(f"{base or directory.parent} is not a folder: the case cannot be created there")
        return str(directory)
    directory = Path(path.strip()).expanduser()
    if not (directory / "case.db").is_file():
        raise ValueError(f"no case database in {directory}")
    if sys.platform == "darwin" and not directory.name.endswith(jobs.NOINDEX):
        raise ValueError(f"{directory.name} does not end with {jobs.NOINDEX}: Spotlight may index it. "
                         "Rename it (Finder or mv) and open it again.")
    return str(directory)


def check_examiner(name: str) -> str:
    if not name.strip():
        raise ValueError("the examiner's name is recorded in the audit log and cannot be empty")
    return name.strip()


def check_image(path: str) -> str:
    """Container format of an existing image file (sparse bundles are directories)."""
    if not path.strip():
        raise ValueError("choose an image file")
    p = Path(path.strip()).expanduser()
    if not p.exists():
        raise ValueError(f"{p} does not exist")
    if p.is_dir() and not p.name.endswith(".sparsebundle"):
        raise ValueError(f"{p} is a directory, not an image")
    if not p.is_dir() and p.stat().st_size == 0:
        raise ValueError(f"{p} is empty")
    try:
        kind = sniff(str(p))
    except OSError as exc:
        raise ValueError(f"cannot read {p}: {exc}") from exc
    if kind == "archive":
        check_not_archive(str(p))
    check_not_logical(kind)
    return kind


def check_memory(path: str) -> str:
    """Absolute path of a memory dump given next to a disk image; ValueError for a disk image."""
    p = Path(path.strip()).expanduser().absolute()
    if not p.is_file():
        raise ValueError(f"{p} is not a file")
    if p.stat().st_size == 0:
        raise ValueError(f"{p} is empty")
    if mo.dump_kind(str(p)) is None and not mo.maybe_memory(str(p)):
        raise ValueError(f"{p.name}: a partition table or file system starts in it, so it is not a memory dump; "
                         "give it as the disk image")
    return str(p)


def check_device(source: str, out: str, fmt: str) -> str:
    """Normalised output path for acquiring source; the source itself is only stat()ed."""
    if not source.strip():
        raise ValueError("choose the device (or file) to acquire")
    if not out.strip():
        raise ValueError("choose where to write the new image")
    if fmt not in ("raw", "e01"):
        raise ValueError("format must be raw or e01")
    if not sys.platform.startswith("win"):
        try:
            mode = os.stat(source.strip()).st_mode
        except OSError as exc:
            raise ValueError(f"cannot see {source}: {exc.strerror}") from exc
        if not (stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISREG(mode)):
            raise ValueError(f"{source} is not a block device or a file")
    o = Path(out.strip()).expanduser().absolute()
    if fmt == "e01" and o.suffix.lower() != ".e01":
        o = o.with_name(o.name + ".E01")
    if o.exists():
        raise ValueError(f"{o} exists: images are never overwritten")
    if not o.parent.is_dir():
        raise ValueError(f"directory {o.parent} does not exist")
    if Path(source.strip()).expanduser().resolve() == o.resolve():
        raise ValueError("the image cannot be written onto its source")
    return str(o)


def check_tz(tz: str) -> str | None:
    tz = tz.strip()
    if tz in ("", "UTC"):
        return None
    _check_tz(tz)
    return tz


@dataclass(slots=True)
class Plan:
    """Everything the wizard collected; jobs() is what the main window runs, in order."""
    case: str = ""
    new_case: bool = True
    examiner: str = ""
    source: str = "image"
    image: str = ""  # image to analyse (for "device": the image acquire writes)
    kind: str = ""  # sniff() result, "" for a device
    device: str = ""
    acq_format: str = "raw"
    e01_meta: dict[str, str] = field(default_factory=dict)
    unlock: jobs.Unlock | None = None
    locked: str = ""  # last "volume is locked" message (BitLocker Identifiers for the unlock page)
    partition: int | None = None
    auto_partition: bool = True  # largest partition, chosen after the image is read
    volume: int = 0
    detector_scope: Scope | None = None
    tz: str | None = None
    scan: bool = True
    disabled: list[str] = field(default_factory=list)
    hashdb: str | None = None
    yara: str | None = None
    clamav: str | None = None
    preliminary: bool = False
    hashdb_last: bool = False
    timeline: bool = False
    memory: str = ""  # memory dump: the evidence itself (source MEMORY) or one more next to the disk image

    preview_only: bool = False
    vault_mount: VaultMount | None = None
    key_file: CaseKeyFile | None = field(default=None, repr=False, compare=False)
    key_file_checked: Path | None = field(default=None, repr=False, compare=False)

    def saved_keys_ready(self) -> bool:
        return (not self.new_case and self.source == "case" and self.kind != ENCRYPTED
                and self.key_file is not None and self.key_file.directory == Path(self.case).resolve())

    def can_preview(self) -> bool:
        return self.vault_mount is None and self.source == "image" and not self.memory and not self.auto_partition

    def acquire_job(self) -> jobs.Job | None:
        if self.source != "device":
            return None
        return jobs.acquire_job(self.case, self.device, self.image, self.acq_format, self.examiner, self.e01_meta)

    def add_job(self) -> jobs.Job | None:
        if self.preview_only or self.source != "image":
            return None
        return jobs.hash_job(self.case, self.image, self.examiner, self.unlock)

    def target(self, partition: int | None = None) -> jobs.Target:
        part = partition if self.auto_partition else self.partition
        return jobs.Target(self.image, part, self.volume, self.unlock)

    def scan_job(self, partition: int | None = None) -> jobs.Job | None:
        if self.preview_only or not self.scan:
            return None
        return jobs.scan_job(self.case, self.target(partition), self.disabled, self.examiner,
                             self.hashdb, self.yara, self.tz, self.clamav, preliminary=self.preliminary,
                             hashdb_last=self.hashdb_last)

    def memory_job(self) -> jobs.Job | None:
        # The disk scan choices do not configure the separate memory job.
        return jobs.memory_scan_job(self.case, self.memory, self.examiner) if self.memory else None

    def summary(self) -> str:
        """What will happen, with the commands; the secret is never shown (it goes through the env)."""
        if self.preview_only:
            part = "whole image" if self.partition is None else f"partition {self.partition}"
            return "\n".join([tr("PREVIEW_ONLY"), tr("PREVIEW_NOTICE"), "",
                              self.image, f"{part}, APFS volume {self.volume}", f"Time zone: {self.tz or 'UTC'}"])
        if self.source == MEMORY:
            kind = mo.dump_kind(self.memory)
            job = self.memory_job()
            assert job is not None
            return "\n".join([f"Case: {self.case} ({'new' if self.new_case else 'existing'})",
                              *([tr("Case storage: encrypted volume")] if self.vault_mount else []),
                              f"Examiner: {self.examiner}",
                              f"Memory dump: {self.memory}" + (f" ({mo.kind_name(kind)})" if kind else ""),
                              f"Time zone: {self.tz or 'UTC'}", "", "Commands:",
                              "  analizator " + shlex.join(job.args)])
        lines = [f"Case: {self.case} ({'new' if self.new_case else 'existing'})", f"Examiner: {self.examiner}",
                 f"Evidence: {self.image}" + (f" ({FORMAT_NAMES.get(self.kind, self.kind)})" if self.kind else "")]
        if self.vault_mount is not None:
            lines.insert(1, tr("Case storage: encrypted volume"))
        if self.source == "device":
            lines.append(f"Acquire: {self.device} -> {self.image} ({self.acq_format.upper()}, verified)")
        if self.unlock:
            what = {"recovery": "recovery key", "bek": "BitLocker startup key file"}.get(self.unlock.kind, "password")
            if self.unlock.key_id:
                what += f" (Identifier {{{self.unlock.key_id}}})"
            lines.append(f"Unlock: {what}, legal basis: {self.unlock.legal_basis.strip()}")
        part = "largest partition (chosen after reading the image)" if self.auto_partition else (
            "whole image" if self.partition is None else f"partition {self.partition}")
        lines += [f"Partition: {part}, APFS volume {self.volume}", f"Time zone: {self.tz or 'UTC'}"]
        mode = "Quick preview" if not self.scan else ("Preliminary scan" if self.preliminary else "Full scan")
        lines.append(f"{tr('Analysis mode')}: {tr(mode)}")
        if self.scan and self.disabled:
            lines.append(tr("Disabled: {detectors}").format(detectors=", ".join(self.disabled)))
        lines.append(f"Timeline: {'on' if self.timeline else 'off'}")
        lines += ["", "Commands:"]
        part_arg = None if self.auto_partition else self.partition
        steps = [self.acquire_job(), self.add_job(), self.scan_job(part_arg)]
        lines += ["  analizator " + shlex.join(j.args) for j in steps if j is not None]
        if self.timeline:
            lines.append("  analizator timeline ... --format json (into the case's exports folder)")
        if (mem := self.memory_job()) is not None:
            lines.insert(lines.index("Commands:") - 1, f"Memory dump: {self.memory} (scanned, then linked with the disk)")
            lines += ["  analizator " + shlex.join(mem.args),
                      "  analizator memory correlate ... (the dump with the partition opened above)"]
        if self.auto_partition and self.scan:
            lines.append("  (--partition is filled in with the largest partition)")
        return "\n".join(lines)
