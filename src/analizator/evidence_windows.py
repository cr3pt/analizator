"""Windows physical-host acquisition using a lab-approved WinPmem mini executable."""

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import psutil


def tool_hash(tool: Path, expected: str) -> str:
    if (
        not tool.is_absolute()
        or tool.suffix.lower() != ".exe"
        or not re.fullmatch("[0-9a-fA-F]{64}", expected)
    ):
        raise ValueError("supply an absolute WinPmem mini path and approved SHA-256")
    with tool.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != expected.lower():
        raise ValueError("WinPmem does not match approved SHA-256")
    return actual


def usb(root: Path) -> dict:
    if not re.fullmatch(r"[a-zA-Z]:\\", str(root)):
        raise ValueError("select the root of a dedicated USB drive, e.g. E:\\")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = (
        """
    $ErrorActionPreference='Stop'
    [Console]::OutputEncoding=[Text.Encoding]::UTF8
    $p=Get-Partition -DriveLetter """
        + root.drive[0]
        + """
    $d=$p | Get-Disk
    $v=$p | Get-Volume
    if (@($d).Count -ne 1 -or $d.BusType -ne 'USB' -or $d.IsBoot -or $d.IsSystem -or
        $d.IsReadOnly -or $d.IsOffline -or $v.FileSystem -ne 'NTFS') { exit 1 }
    @{serial=$d.SerialNumber; id=$d.UniqueId; model=$d.FriendlyName; volume=$v.UniqueId;
      size=$d.Size; number=$d.Number; bus=$d.BusType.ToString()} | ConvertTo-Json -Compress
    """
    )
    result = subprocess.run(
        [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise ValueError("cannot confirm a dedicated non-system NTFS USB disk")
    info = json.loads(result.stdout.decode("utf-8-sig"))
    if (
        info.get("bus") != "USB"
        or not (info.get("serial") or info.get("id"))
        or not info.get("volume")
    ):
        raise ValueError("ambiguous USB identity")
    return info


def prepare(root: Path, tool: Path, expected: str) -> dict:
    storage = usb(root)
    ram = psutil.virtual_memory().total
    if shutil.disk_usage(root).free < ram + (1 << 20):
        raise ValueError("insufficient free space on USB drive")
    return dict(
        storage=storage, winpmem=str(tool), tool_sha256=tool_hash(tool, expected), usable_ram=ram
    )


def capture(folder: Path, plan: dict) -> dict:
    tool = Path(plan["winpmem"])
    if usb(folder.parent) != plan["storage"] or folder.is_symlink() or folder.is_junction():
        raise ValueError("USB destination changed")
    tool_hash(tool, plan["tool_sha256"])
    partial = folder / "ram.raw.incomplete"
    final = folder / "ram.raw"
    if os.path.lexists(partial) or os.path.lexists(final):
        raise FileExistsError("RAM output exists")
    report = folder / "winpmem.log"
    with report.open("xb") as log:
        proc = subprocess.run(
            [str(tool), str(partial)],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
        )
        log.flush()
        os.fsync(log.fileno())
    if proc.returncode:
        raise OSError(f"WinPmem exited with {proc.returncode}, see winpmem.log")
    if usb(folder.parent) != plan["storage"] or partial.is_symlink() or not partial.is_file():
        raise OSError("missing dump or changed storage")
    with partial.open("r+b") as f:
        os.fsync(f.fileno())
        size = os.fstat(f.fileno()).st_size
        if size < plan["usable_ram"]:
            raise OSError("RAW file shorter than OS-reported usable RAM")
        first = hashlib.file_digest(f, "sha256").hexdigest()
    with partial.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != first:
            raise OSError("RAW readback mismatch")
    with report.open("rb") as f:
        log_hash = hashlib.file_digest(f, "sha256").hexdigest()
    partial.rename(final)
    final.chmod(0o400)
    report.chmod(0o400)
    return dict(
        output=final.name,
        size=size,
        sha256=first,
        coverage="unknown",
        verified=True,
        report=report.name,
        report_size=report.stat().st_size,
        report_sha256=log_hash,
    )
